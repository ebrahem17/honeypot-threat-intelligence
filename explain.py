#!/usr/bin/env python3
"""
explain.py — "למה?" לכל תצפית: למה המודל החליט מה שהחליט, ולמה שורה סומנה unknown.

1. RandomForest — פירוק התחזית לפי עצים (tree contributions / Saabas):
   בכל עץ, השורה עוברת מהשורש לעלה. בכל פיצול ההסתברות של כל סוג משתנה;
   את השינוי מייחסים ל-feature שעליו נשאל הפיצול. ממוצע על כל העצים נותן:
       הסתברות = בסיס (השורש) + סכום התרומות של כל ה-features
   זה פירוק מדויק של predict_proba של המודל עצמו (לא קירוב), ובלי ספריות נוספות.

2. KMeans — למה "רחוק מכל הקבוצות": המרחק לקבוצה הקרובה מול הסף שלה,
   ואילו features הכי תורמים למרחק (במרחב המנורמל, שבו נמדד המרחק).

המודלים נטענים דרך LiveScorer (אותה טעינה כמו בזמן אמת, נטען מחדש אחרי כל אימון).
"""

import numpy as np

import ml_classifier
from live_scorer import LiveScorer

# שמות מובנים לאנליסט (העמודות עצמן נשארות באנגלית בקבצים)
FEATURE_HE = {
    # brute_force
    "failed_logins_count": "ניסיונות כניסה שנכשלו",
    "successful_logins_count": "כניסות שהצליחו",
    "unique_usernames_count": "שמות משתמש שונים",
    "unique_passwords_count": "סיסמאות שונות",
    "login_rate_per_sec": "ניסיונות כניסה לשנייה",
    "dict_word_ratio": "שיעור סיסמאות ממילון נפוץ",
    "failed_ratio": "שיעור ניסיונות כניסה שנכשלו",   # הופיע באנגלית בגרף "על מה המודל מסתמך"
    "avg_time_between_attempts": "זמן ממוצע בין ניסיונות (שנ')",
    "bytes_in": "בתים נכנסים",
    "bytes_out": "בתים יוצאים",
    "is_known_bad_ip": "IP מדווח כזדוני (AbuseIPDB)",
    "has_network_capture": "יש הקלטת רשת",
    # ddos
    "req_per_sec": "בקשות לשנייה",
    "sync_score": "תיאום בין כתובות",
    "payload_size_variance": "שונות בגודל המידע שנשלח",
    "avg_bytes_per_packet": "ממוצע בתים לחבילה",
    "connection_timeout_rate": "שיעור חיבורים שנפלו (timeout)",
    "traffic_spike_ratio": "קפיצת תעבורה (מול 50 שנ' קודמות)",
    "repetitive_requests": "בקשות חוזרות",
    "geo_distribution_entropy": "פיזור גאוגרפי של התוקפים",
    "error_rate_generated": "שיעור שגיאות",
    "user_agent_entropy": "גיוון בגרסאות הלקוח",
    # port_scanning
    "unique_ports_accessed": "פורטים שונים",
    "scan_rate_per_sec": "קצב סריקה לשנייה",
    "failed_connections_count": "חיבורים שנכשלו",
    "avg_connection_duration": "משך חיבור ממוצע (שנ')",
    "sequential_port_pattern": "סריקת פורטים ברצף",
    "incomplete_tcp_sessions": "חיבורים לא גמורים",
    "bytes_transferred": "בתים שהועברו",
    "concurrent_port_connections": "חיבורים במקביל",
    "common_ports_ratio": "שיעור פורטים נפוצים",
    "unusual_flags_count": "דגלי TCP חריגים",
    # ip_anomalies
    "geo_risk_score": "ציון סיכון לפי מדינה",
    "is_tor_node": "יציאת Tor",
    "is_vpn_proxy": "VPN / Proxy",
    "commands_entropy": "גיוון בפקודות",
    "new_ip_seen": "IP חדש (לא נראה קודם)",
    "unusual_session_time": "שעה חריגה",
    "privilege_escalation_attempts": "ניסיונות העלאת הרשאות",
    "malware_download_attempts": "ניסיונות הורדת קבצים",
}

LABEL_HE = {
    "normal": "תקין (normal)",
    "brute_force": "Brute-Force",
    "ddos": "DDoS / Botnet",
    "port_scan": "Port Scan",
    "malicious": "IP חשוד / Malware",
    "unknown": "לא מזוהה",
}


def feature_he(name):
    return FEATURE_HE.get(name, name)


def label_he(label):
    return LABEL_HE.get(label, label)


def tree_contributions(clf, x):
    """x = שורה אחת (וקטור numpy באותו סדר עמודות כמו באימון).
    מחזיר (bias[n_classes], contrib[n_features, n_classes], proba[n_classes])
    כך ש-bias + contrib.sum(axis=0) == clf.predict_proba(x) (עד שגיאת עיגול)."""
    x = np.asarray(x, dtype=np.float32).reshape(1, -1)
    n_features = x.shape[1]
    n_classes = len(clf.classes_)
    bias = np.zeros(n_classes)
    contrib = np.zeros((n_features, n_classes))
    for est in clf.estimators_:
        tree = est.tree_
        values = tree.value[:, 0, :].astype(float)
        sums = values.sum(axis=1, keepdims=True)
        sums[sums == 0] = 1.0
        values = values / sums          # שיעור כל סוג בצומת (כמו predict_proba של העץ)
        path = est.decision_path(x).indices  # מהשורש לעלה
        bias += values[path[0]]
        for parent, child in zip(path[:-1], path[1:]):
            contrib[tree.feature[parent]] += values[child] - values[parent]
    n = len(clf.estimators_)
    bias /= n
    contrib /= n
    return bias, contrib, bias + contrib.sum(axis=0)


def _fmt(v):
    try:
        v = float(v)
    except (TypeError, ValueError):
        return str(v)
    if v != v:  # NaN
        return "—"
    if abs(v - round(v)) < 1e-9:
        return str(int(round(v)))
    return f"{v:.2f}" if abs(v) < 100 else f"{v:.0f}"


class Explainer:
    def __init__(self, models_dir="models", threshold=ml_classifier.DEFAULT_UNKNOWN_THRESHOLD):
        self.scorer = LiveScorer(models_dir=str(models_dir), threshold=threshold)
        self.threshold = threshold

    def explain(self, row, category_features, typical=None, top_n=3, constant_features=(), category=""):
        """row = dict של features (שורה מה-CSV). category_features = העמודות של
        הגלאי שממנו השורה הגיעה (שאר ה-features של המודל הם 0 בשורה הזו).
        typical = {label: {feature: חציון}} — לערך "רגיל" להשוואה.
        constant_features = features שהערך שלהם זהה בכל השורות של הגלאי הזה (למשל
        geo_risk_score=5 כשאין קובץ GeoLite2). הם לא "סיבה": כל מה שהם אומרים למודל
        הוא מאיזה גלאי השורה הגיעה — ולכן מוצגים בנפרד, כ"סוג הגלאי"."""
        self.scorer.reload()
        if not self.scorer.is_ready:
            return {"ok": False, "error": "אין עדיין מודל מאומן."}
        clf, cols = self.scorer.clf, list(self.scorer.feature_cols)
        X = self.scorer._row_to_X(row)
        x = X.iloc[0].to_numpy(dtype=float)
        bias, contrib, proba = tree_contributions(clf, x)
        classes = [str(c) for c in clf.classes_]
        order = np.argsort(-proba)
        k1 = int(order[0])
        k2 = int(order[1]) if len(order) > 1 else None
        top_label, top_p = classes[k1], float(proba[k1])

        typical = typical or {}
        own = set(category_features) & set(cols)
        constant = set(constant_features) & own
        reasons = []
        for j in np.argsort(-contrib[:, k1]):
            name = cols[j]
            c = float(contrib[j, k1])
            if name not in own or name in constant or c <= 0.005:
                continue
            reasons.append({
                "feature": name, "he": feature_he(name), "value": _fmt(x[j]), "contribution": round(c, 4),
                "typical_normal": _fmt(typical.get("normal", {}).get(name)) if typical.get("normal", {}).get(name) is not None else None,
                "typical_label": _fmt(typical.get(top_label, {}).get(name)) if top_label != "normal" and typical.get(top_label, {}).get(name) is not None else None,
            })
            if len(reasons) >= top_n:
                break
        other_share = float(sum(contrib[j, k1] for j in range(len(cols)) if cols[j] not in own))
        detector_share = float(sum(contrib[j, k1] for j in range(len(cols)) if cols[j] in constant))

        rf_unknown = top_p < self.threshold
        result = {
            "ok": True,
            "rf": {
                "label": top_label, "label_he": label_he(top_label), "confidence": round(top_p, 4),
                "second": ({"label": classes[k2], "label_he": label_he(classes[k2]), "confidence": round(float(proba[k2]), 4)}
                           if k2 is not None else None),
                "threshold": self.threshold, "below_threshold": rf_unknown,
                "base": round(float(bias[k1]), 4), "other_features": round(other_share, 4),
                "detector": category, "detector_share": round(detector_share, 4),
                "detector_features": [feature_he(f) for f in sorted(constant)],
                "reasons": reasons,
            },
            "cluster": None,
        }

        cluster_far = False
        if self.scorer.cluster_distance_ready:
            ref, scaler = self.scorer.cluster_ref, self.scorer.scaler
            xs = scaler.transform(X)[0]
            label, cid, dist = ml_classifier.predict_by_cluster_distance(ref, xs)
            if cid is not None:
                info = ref["clusters"][str(cid)] if str(cid) in ref["clusters"] else ref["clusters"][cid]
                center_s = np.asarray(info["centroid"], dtype=float)
                center_raw = scaler.inverse_transform(center_s.reshape(1, -1))[0]
                gaps = (xs - center_s) ** 2
                total = float(gaps.sum()) or 1.0
                diffs = []
                for j in np.argsort(-gaps):
                    if len(diffs) >= top_n or gaps[j] <= 0:
                        break
                    if cols[j] in constant or cols[j] not in own:
                        continue  # של גלאי אחר / קבוע בגלאי — "שונה" רק כי המרכז מערבב גלאים
                    diffs.append({"feature": cols[j], "he": feature_he(cols[j]), "value": _fmt(x[j]),
                                  "center": _fmt(center_raw[j]), "share": round(float(gaps[j]) / total, 3)})
                cluster_far = label == ml_classifier.UNKNOWN_LABEL
                result["cluster"] = {
                    "nearest_label": info["majority_label"], "nearest_label_he": label_he(info["majority_label"]),
                    "cluster_id": str(cid),   # הדשבורד מציג את שם הקבוצה (לפי הגלאי), לא את התווית הנפוצה בה
                    "distance": round(float(dist), 2), "threshold": round(float(info["distance_threshold"]), 2),
                    "far": cluster_far, "diffs": diffs,
                }

        result["anomaly"] = self.scorer.anomaly(row)   # IsolationForest — דעה שלישית, לא משנה את ההחלטה

        rule_label = str(row.get("rule_label", row.get("label")) or "")
        final, reason = ml_classifier.slow_decision(rule_label, ml_classifier.UNKNOWN_LABEL if rf_unknown else top_label,
                                                    cluster_far)
        result["rule_label"], result["rule_label_he"] = rule_label, label_he(rule_label)
        result["reason"] = reason
        result["decision_source"] = (ml_classifier.DECISION_UNKNOWN if final == ml_classifier.UNKNOWN_LABEL
                                     else ml_classifier.DECISION_SLOW)

        # המסלול המהיר: האם הדפוס במלאי, והאם הכלל על החלון הזה מאשר את התווית שלו
        result["fast_path"] = None
        if category and self.scorer.library:
            pid = ml_classifier.pattern_id(category, row)
            rule = row.get("rule_label", row.get("label"))
            hit = self.scorer.library.get(pid)
            if hit is not None:
                verified = ml_classifier.fast_path_label(self.scorer.library, pid, rule) is not None
                result["fast_path"] = {"label": hit[0], "label_he": label_he(hit[0]), "seen": hit[1],
                                       "rule_label": str(rule), "rule_label_he": label_he(str(rule)),
                                       "verified": verified}
                if verified:
                    final = hit[0]
                    result["decision_source"] = ml_classifier.DECISION_FAST
        result["final_label"] = final
        result["summary"] = self._summary(result)
        return result

    @staticmethod
    def _summary(r):
        rf, cl = r["rf"], r["cluster"]
        p = f"{rf['confidence']:.2f}"
        fp = r.get("fast_path")
        reason = r.get("reason")
        if fp and fp["verified"]:
            return (f"מסלול מהיר: הדפוס הזה כבר במלאי (נראה {fp['seen']} פעמים, תמיד {fp['label_he']}), והכלל על "
                    f"החלון הזה מאשר {fp['rule_label_he']} — ולכן סווג מיד, בלי להריץ את המודל. "
                    f"(לידיעה: RandomForest היה אומר {rf['label_he']} בביטחון {p}.)")
        prefix = ""
        if fp:
            prefix = (f"הדפוס במלאי כ-{fp['label_he']}, אבל הכלל על החלון הזה אומר {fp['rule_label_he']} — "
                      f"האימות לא עבר, ולכן המסלול האיטי: ")
        rule_known = reason is None and ml_classifier.is_attack_label(r.get("rule_label"))
        if rule_known and r.get("final_label") == rf["label"] and not rf["below_threshold"]:
            far_note = (f" הדפוס רחוק מהקבוצות המוכרות (מרחק {cl['distance']}), אבל כששתי הדרכים מסכימות — "
                        f"זו התווית, לא unknown." if cl and cl["far"] else "")
            return prefix + f"הכלל ו-RandomForest מסכימים: {rf['label_he']} (ביטחון {p}).{far_note}"
        if rule_known:
            return prefix + (f"הכלל מזהה {r['rule_label_he']} (חתימה ידועה), ולכן זו התווית. RandomForest אמר "
                             f"{rf['label_he']} בביטחון {p} — לא סוג תקיפה אחר, אז אין סתירה.")
        if reason == ml_classifier.REASON_DISAGREE:
            return prefix + (f"הכלל אומר {r['rule_label_he']}, אבל RandomForest אומר סוג תקיפה אחר — {rf['label_he']} "
                             f"בביטחון {p}. כששתי הדרכים חלוקות על סוג התקיפה — unknown, לאנליסט.")
        if rf["below_threshold"]:
            second = rf["second"] if rf["second"] and rf["second"]["confidence"] >= 0.05 else None
            s = (f"הכלל לא מזהה כלום, והמודל לא בטוח: הכי קרוב ל-{rf['label_he']} בביטחון {p}"
                 + (f", ואחריו {second['label_he']} בביטחון {second['confidence']:.2f}" if second else "")
                 + f" — מתחת לסף {rf['threshold']:.2f}, ולכן unknown.")
            s = prefix + s
            if cl and cl["far"]:
                s += f" בנוסף, הדפוס רחוק מכל הקבוצות המוכרות (מרחק {cl['distance']}, הסף {cl['threshold']})."
            return s
        if cl and cl["far"]:
            return prefix + (f"הכלל לא מזהה כלום, RandomForest אומר {rf['label_he']} בביטחון {p}, אבל הדפוס רחוק מכל "
                             f"הקבוצות המוכרות (מרחק {cl['distance']}, הסף {cl['threshold']}) — ולכן unknown: "
                             f"אולי סוג חדש.")
        return (prefix or "מסלול איטי: ") + (f"RandomForest אומר {rf['label_he']} בביטחון {p}, והדפוס בתוך התחום שהמודל "
                         f"ראה באימון — לכן לא unknown.")
