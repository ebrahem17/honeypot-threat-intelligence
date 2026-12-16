#!/usr/bin/env python3
"""
live_scorer.py
פותר את הבעיה: "אם מגיע אירוע חדש, לא צריך לחזור ולהריץ הכל מהתחלה (עשרות
אלפי/מיליוני שורות) כדי לדעת מה הוא — רק לשאול את המודל שכבר קיים".

המודל המאומן (models/rf_classifier.joblib, שנוצר ע"י ml_classifier.py) נטען
פעם אחת לזיכרון, ומשם כל אירוע חדש מסווג במילישניות בעזרת predict_proba —
בלי לגעת בכלל בדאטה ההיסטורי ובלי לאמן שום דבר מחדש. זה ה"מסלול המהיר"
(fast path) שרץ בכל מחזור של auto_retrain.py. האימון המלא מחדש (ה"מסלול
האיטי", ml_classifier.py) רץ בנפרד, לפי לוח זמנים, ולא בכל אירוע.

כל חלון חדש עובר בשני מסלולים, לפי הסדר:

    1. מסלול מהיר — מלאי הדפוסים (models/pattern_library.json): אם אותו דפוס בדיוק כבר
       נראה באימון עם תווית עקבית, והכלל על החלון הנוכחי מאשר את אותה תווית (בדיקת
       אימות) — מסווגים מיד, בחיפוש בטבלה, בלי להריץ מודל.
    2. מסלול איטי — דפוס שלא במלאי (או שהאימות לא עבר): שתי שיטות על אותם features:
       א. ביטחון RandomForest (predict_with_unknown) — מתחת לסף לא נכפית תווית.
       ב. מרחק מקלאסטרים (predict_by_cluster_distance): רחוק מכל
          הקבוצות — יותר מהנקודה הרחוקה ביותר שנראתה באימון — unknown.
       unknown רק אם אחת מהשתיים אמרה unknown — כלומר רק מה שבאמת לא הצלחנו לזהות.

שימוש כמודול (מיובא ע"י auto_retrain.py):
    from live_scorer import LiveScorer
    scorer = LiveScorer(models_dir="models")
    if scorer.is_ready:
        result = scorer.score_row_combined(feature_dict, pid=pattern_id, rule_label=row["label"])
        # result["decision_source"] (fast/slow/unknown), result["final_label"],
        # result["rf_label"], result["rf_confidence"], result["cluster_label"], ...

שימוש כ-CLI לבדיקה ידנית מהירה:
    python3 live_scorer.py --demo
"""

import argparse
import json
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

import ml_classifier  # שימוש חוזר ב-predict_with_unknown, predict_by_cluster_distance, UNKNOWN_LABEL

NON_FEATURE_COLUMNS = ml_classifier.NON_FEATURE_COLUMNS


class LiveScorer:
    """עוטף את שני המודלים שכבר מאומנים (RandomForest + מרכזי KMeans)
    וטעונים פעם אחת, לציון מהיר של אירועים בודדים חדשים. לא מאמן שום דבר —
    רק טוען + predict_proba / מרחק לצנטרואיד."""

    def __init__(self, models_dir="models", threshold=ml_classifier.DEFAULT_UNKNOWN_THRESHOLD):
        self.models_dir = Path(models_dir)
        self.threshold = threshold
        self.clf = None
        self.feature_cols = None
        self.scaler = None
        self.cluster_ref = None
        self.iso = None            # IsolationForest (אופציונלי — רק אם אומן בגרסה שתומכת בו)
        self.library = {}          # מלאי הדפוסים — המסלול המהיר (pattern_id -> [תווית, כמה פעמים])
        self.loaded_at = None
        self.model_mtime = None
        self.cluster_mtime = None
        self.reload()

    @property
    def is_ready(self):
        """False עד שרץ ml_classifier.py לפחות פעם אחת ונוצר מודל שמור.
        עד אז, אירועים חדשים נשארים עם התווית מבוססת-הכללים בלבד (label
        שחישבו attack_parser.py/feature_extractor.py), בלי חיזוי ML."""
        return self.clf is not None

    @property
    def cluster_distance_ready(self):
        """False עד שקיים models/cluster_distance_model.json (נוצר יחד עם
        rf_classifier.joblib בכל הרצה של ml_classifier.py). כשהוא לא זמין,
        score_row_combined() נופל בחזרה על שיטת הביטחון של RandomForest בלבד."""
        return self.cluster_ref is not None and self.scaler is not None

    def reload(self):
        """טוען (או טוען-מחדש) את המודלים מהדיסק. auto_retrain.py קורא לזה
        אחרי כל אימון מלא, כדי שה-scorer המהיר תמיד ישתמש בגרסה העדכנית."""
        clf_path = self.models_dir / "rf_classifier.joblib"
        cols_path = self.models_dir / "feature_columns.joblib"
        scaler_path = self.models_dir / "scaler.joblib"
        cluster_path = self.models_dir / "cluster_distance_model.json"
        iso_path = self.models_dir / "isolation_forest.joblib"
        lib_path = self.models_dir / "pattern_library.json"

        # ארבעת הקבצים הם תוצאה של אותו אימון — אם אחד מהם השתנה, טוענים את כולם
        # יחד, כדי ש-scaler ישן לא יישאר עם מרכזי קלאסטרים חדשים.
        paths = [clf_path, cols_path, scaler_path, cluster_path, iso_path, lib_path]
        if not (clf_path.exists() and cols_path.exists()):
            self.clf, self.feature_cols = None, None
            self.scaler, self.cluster_ref = None, None
            return False
        try:
            stamp = tuple(p.stat().st_mtime if p.exists() else None for p in paths)
        except OSError:
            return False
        if stamp == self.model_mtime:
            return False
        try:
            clf = joblib.load(clf_path)
            cols = joblib.load(cols_path)
            scaler = joblib.load(scaler_path) if scaler_path.exists() else None
            ref = json.loads(cluster_path.read_text(encoding="utf-8")) if cluster_path.exists() else None
            iso = joblib.load(iso_path) if iso_path.exists() else None
            library = (json.loads(lib_path.read_text(encoding="utf-8")).get("patterns", {})
                       if lib_path.exists() else {})
        except Exception as e:  # קובץ באמצע כתיבה / חלקי — נשארים עם המודל הקודם
            print(f"[!] טעינת המודל נכשלה ({type(e).__name__}) — ממשיכים עם המודל הקודם")
            return False
        # אם אימון חדש החליף קבצים בזמן שטענו — יכול להיות שיש לנו ערבוב של
        # שני אימונים (RF ישן + scaler חדש). לא מקבלים את הטעינה; בפעם הבאה נטען הכל מחדש.
        try:
            if tuple(p.stat().st_mtime if p.exists() else None for p in paths) != stamp:
                return False
        except OSError:
            return False
        self.clf, self.feature_cols, self.scaler, self.cluster_ref = clf, cols, scaler, ref
        self.iso = iso
        self.library = library
        self.model_mtime = stamp
        self.cluster_mtime = stamp
        self.loaded_at = time.time()
        return True

    def _row_to_X(self, feature_dict):
        """ממיר dict בודד (כמו שיוצאים compute_features / compute_*_features)
        לשורת DataFrame בדיוק באותו סדר עמודות שהמודל אומן עליו. עמודות
        חסרות (למשל has_network_capture בקטגוריה שלא כוללת אותה) מתמלאות 0,
        בדיוק כמו ב-build_feature_matrix של ml_classifier.py, כדי שהתחזית
        תהיה עקבית עם האימון."""
        row = {col: feature_dict.get(col, 0.0) for col in self.feature_cols}
        df = pd.DataFrame([row], columns=self.feature_cols)
        return df.apply(pd.to_numeric, errors="coerce").fillna(0.0)

    def anomaly(self, feature_dict):
        """ציון IsolationForest לשורה: (ציון, סף, חריג?). None אם אין מודל.
        מידע נוסף בלבד — לא משנה את final_label (ההחלטה נשארת RF + מרחק)."""
        if self.iso is None or self.scaler is None or not self.is_ready:
            return None
        xs = self.scaler.transform(self._row_to_X(feature_dict))
        score = float(self.iso["model"].score_samples(xs)[0])
        thr = float(self.iso["threshold"])
        return {"score": round(score, 4), "threshold": round(thr, 4), "is_anomaly": score < thr,
                "percentile": self.iso.get("percentile")}

    def score_row(self, feature_dict):
        """מחזיר (label, confidence) לשורת features בודדת. label יהיה אחת
        מ-5 הקטגוריות המוכרות, או ml_classifier.UNKNOWN_LABEL אם הביטחון
        נמוך מהסף. לא נוגע בדיסק, לא מאמן כלום — predict_proba בלבד."""
        if not self.is_ready:
            return None, 0.0
        X = self._row_to_X(feature_dict)
        labels, proba = ml_classifier.predict_with_unknown(self.clf, X, self.threshold)
        return str(labels[0]), round(float(proba[0]), 4)

    def score_rows(self, feature_dicts):
        """גרסה מרובת-שורות (יעילה יותר מלולאה על score_row כי predict_proba
        רץ פעם אחת על כל המטריצה). מחזיר רשימת (label, confidence)."""
        if not self.is_ready or not feature_dicts:
            return [(None, 0.0)] * len(feature_dicts)
        rows = [{col: fd.get(col, 0.0) for col in self.feature_cols} for fd in feature_dicts]
        X = pd.DataFrame(rows, columns=self.feature_cols).apply(pd.to_numeric, errors="coerce").fillna(0.0)
        labels, proba = ml_classifier.predict_with_unknown(self.clf, X, self.threshold)
        return list(zip((str(l) for l in labels), (round(float(p), 4) for p in proba)))

    def score_row_combined(self, feature_dict, pid=None, rule_label=None):
        """ההחלטה המלאה לחלון אחד, בשני מסלולים :

        1. מסלול מהיר — אם הדפוס (pid) נמצא במלאי הדפוסים, והכלל על החלון הזה (rule_label)
           נותן את אותה תווית (בדיקת אימות) — התווית מהמלאי, מיד. בלי RF ובלי מרחקים.
        2. מסלול איטי — RandomForest + מרחק ממרכזי KMeans. unknown רק אם ה-RF לא בטוח, הכלל
           והמודל חלוקים, או ששניהם "תקין" והחלון רחוק מכל הקבוצות (ml_classifier.slow_decision).

        מחזיר dict:
            decision_source                   — fast / slow / unknown
            library_label, library_seen       — מה במלאי (אם נמצא)
            rf_label, rf_confidence           — ביטחון RandomForest (רק במסלול האיטי)
            cluster_label, cluster_distance,
            cluster_id                        — מרחק מהמרכז הקרוב (רק במסלול האיטי)
            methods_agree                     — האם שתי השיטות הסכימו
            final_label                       — ההחלטה (אחת התוויות, או unknown)
       
        אם אין עדיין מודל בכלל (is_ready=False) — unknown.
        """
        UNK = ml_classifier.UNKNOWN_LABEL
        result = {
            "decision_source": ml_classifier.DECISION_UNKNOWN,
            "library_label": None, "library_seen": None,
            "rf_label": None, "rf_confidence": None,
            "cluster_label": None, "cluster_distance": None, "cluster_id": None,
            "methods_agree": None, "final_label": UNK, "reason": None,
        }
        if not self.is_ready:
            return result

        hit = self.library.get(pid) if (pid and self.library) else None
        if hit is not None:
            result["library_label"], result["library_seen"] = hit[0], hit[1]
        fast = ml_classifier.fast_path_label(self.library, pid, rule_label)
        if fast is not None:
            result["final_label"] = fast
            result["decision_source"] = ml_classifier.DECISION_FAST
            return result

        X = self._row_to_X(feature_dict)
        rf_label, rf_conf = self.score_row(feature_dict)
        result["rf_label"] = rf_label
        result["rf_confidence"] = rf_conf

        if self.cluster_distance_ready:
            X_scaled_row = self.scaler.transform(X)[0]
            cluster_label, cluster_id, cluster_dist = ml_classifier.predict_by_cluster_distance(
                self.cluster_ref, X_scaled_row
            )
            result["cluster_label"] = cluster_label
            result["cluster_distance"] = cluster_dist
            result["cluster_id"] = cluster_id
            result["methods_agree"] = (rf_label == cluster_label)
        else:
            cluster_label = None

        # unknown רק כשבאמת לא יודעים (ml_classifier.slow_decision): המודל לא בטוח, הכלל והמודל
        # חלוקים, או ששניהם אומרים "תקין" והחלון רחוק מכל הקבוצות
        final, reason = ml_classifier.slow_decision(rule_label, rf_label, cluster_label == UNK)
        result["final_label"], result["reason"] = final, reason
        result["decision_source"] = ml_classifier.DECISION_UNKNOWN if final == UNK else ml_classifier.DECISION_SLOW
        return result


    def score_rows_combined(self, feature_dicts, pids, rule_labels):
        """כמו score_row_combined לכמה שורות בבת אחת (RF רץ פעם אחת על כולן) — לבדיקה מחדש
        של יומן ה-unknown מול המודל הנוכחי. מחזיר רשימה של {decision_source, final_label}."""
        UNK = ml_classifier.UNKNOWN_LABEL
        n = len(feature_dicts)
        if not self.is_ready:
            return [{"decision_source": ml_classifier.DECISION_UNKNOWN, "final_label": UNK, "reason": None} for _ in range(n)]
        out = [None] * n
        slow = []
        for i in range(n):
            fast = ml_classifier.fast_path_label(self.library, pids[i], rule_labels[i])
            if fast is not None:
                out[i] = {"decision_source": ml_classifier.DECISION_FAST, "final_label": fast, "reason": None}
            else:
                slow.append(i)
        if slow:
            rows = [{col: feature_dicts[i].get(col, 0.0) for col in self.feature_cols} for i in slow]
            X = pd.DataFrame(rows, columns=self.feature_cols).apply(pd.to_numeric, errors="coerce").fillna(0.0)
            labels, _p = ml_classifier.predict_with_unknown(self.clf, X, self.threshold)
            far = [False] * len(slow)
            if self.cluster_distance_ready:
                Xs = self.scaler.transform(X)
                far = [ml_classifier.predict_by_cluster_distance(self.cluster_ref, row)[0] == UNK for row in Xs]
            for k, i in enumerate(slow):
                lab = str(labels[k])
                final, reason = ml_classifier.slow_decision(rule_labels[i], lab, far[k])
                out[i] = {"decision_source": ml_classifier.DECISION_UNKNOWN if final == UNK else ml_classifier.DECISION_SLOW,
                          "final_label": final, "reason": reason, "rf_label": lab}
        return out


def _demo():
    scorer = LiveScorer(models_dir="models")
    if not scorer.is_ready:
        print("אין עדיין מודל שמור ב-models/ — הריצו קודם: python3 ml_classifier.py --demo")
        return
    t0 = time.perf_counter()
    result = scorer.score_row_combined({
        "failed_logins_count": 45, "successful_logins_count": 0,
        "unique_usernames_count": 3, "unique_passwords_count": 40,
        "login_rate_per_sec": 3.2, "dict_word_ratio": 0.8,
        "avg_time_between_attempts": 0.3,
    })
    elapsed_ms = (time.perf_counter() - t0) * 1000
    print(f"RandomForest: {result['rf_label']} (ביטחון {result['rf_confidence']})")
    if scorer.cluster_distance_ready:
        print(f"מרחק-מקלאסטרים: {result['cluster_label']} (מרחק {result['cluster_distance']}, "
              f"cluster #{result['cluster_id']})")
        print(f"שתי השיטות מסכימות: {result['methods_agree']}")
    print(f"תווית סופית: {result['final_label']}  (זמן ציון: {elapsed_ms:.2f}ms, "
          f"בלי לגעת בדאטה ההיסטורי ובלי לאמן כלום)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--demo", action="store_true")
    parser.add_argument("--models-dir", default="models")
    args = parser.parse_args()
    if args.demo:
        _demo()
