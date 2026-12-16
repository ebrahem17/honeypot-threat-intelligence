#!/usr/bin/env python3
"""
unknown_review.py — קריאה חוזרת של יומן ה-unknown אחרי כל אימון.

אירוע שהיה unknown כשנרשם לא נשאר unknown לנצח: אחרי שהמודל מתעדכן (או שמגיעים אירועים חדשים
דומים לו שכבר זוהו), בודקים אותו שוב. לכל דפוס ביומן נקבע מצב:

    open       — עדיין לא מזוהה (נשאר ברשימה של האנליסט)
    fast/slow  — המודל הנוכחי מזהה אותו (מסלול מהיר / איטי)
    explained  — "תקין אבל רחוק" בגלאי אחד, כשגלאי אחר באותו חלון זיהה תקיפה
    similar    — קרוב מאוד לחלון אחר שזוהה כתקיפה ("אירוע 2 שהגיע אחריו והתברר כ-DDoS")
    manual     — האנליסט תייג את הדפוס
    stale      — הדפוס כבר לא קיים בנתונים (נבנו מחדש עם features מתוקנים) — אי אפשר לבדוק שוב

כל שינוי ממצב "open" נרשם ב-data/corrections.csv (מה היה, מה נהיה, איך ולמה), והמצב הנוכחי של
כולם ב-data/unknown_review.json — הדשבורד קורא משם. התווית מבוססת-הכללים בקבצי ה-CSV (מה שהמודל
לומד ממנו) לא משתנה: זה תיקון של ההחלטה בלבד.

רץ אוטומטית מ-auto_retrain.py אחרי כל אימון מלא. ידנית:  python3 unknown_review.py
"""

import csv
import json
import os
import time
from pathlib import Path

import numpy as np
import pandas as pd

import ml_classifier as mc

BASE_DIR = Path(__file__).resolve().parent
UNKNOWN_LOG_PATH = BASE_DIR / "data" / "unknown_events.csv"
REVIEW_PATH = BASE_DIR / "data" / "unknown_review.json"
EXTERNAL_UNKNOWN_PATH = BASE_DIR / "data" / "external_unknown.csv"   # unknown מהבדיקה על לוגים אמיתיים
EXTERNAL_DIR = BASE_DIR / "external_replay"
CORRECTIONS_PATH = BASE_DIR / "data" / "corrections.csv"
CORRECTION_FIELDS = ["reviewed_at", "pattern_id", "src_category", "src_ip", "window", "event_time",
                     "from_status", "to_status", "to_label", "evidence"]
SIMILAR_PERCENTILE = 90   # "קרוב מאוד" = בתוך המרווח הרגיל בין שתי תקיפות מוכרות מאותו סוג (אחוזון 90)
RESOLVED = {"fast", "slow", "explained", "similar", "manual"}


def _read_csv(path):
    try:
        return pd.read_csv(path, on_bad_lines="skip")
    except Exception:
        return pd.DataFrame()


def _load_previous():
    try:
        return json.loads(REVIEW_PATH.read_text(encoding="utf-8")).get("patterns", {})
    except (OSError, ValueError):
        return {}


def _save_json(path, obj):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(obj, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    os.replace(tmp, path)


def _scaled(scorer, rows):
    X = pd.DataFrame([{c: r.get(c, 0.0) for c in scorer.feature_cols} for r in rows], columns=scorer.feature_cols)
    X = X.apply(pd.to_numeric, errors="coerce").fillna(0.0)
    return scorer.scaler.transform(X)


def run(scorer, manual_labels=None, verbose=True):
    """בודק מחדש את כל הדפוסים ביומן ה-unknown. מחזיר סיכום (dict)."""
    from sklearn.neighbors import NearestNeighbors
    scorer.reload()
    unk = _read_csv(UNKNOWN_LOG_PATH)
    if not scorer.is_ready:
        return {"patterns": 0}
    if unk.empty or "pattern_id" not in unk.columns:
        unk = pd.DataFrame(columns=["pattern_id", "src_category", "reason"])   # אין unknown מהשרת — עדיין בודקים את האמיתיים
    manual = manual_labels if manual_labels is not None else mc.load_manual_labels()
    unk["pattern_id"] = unk["pattern_id"].fillna("").astype(str)
    unk["src_category"] = unk["src_category"].fillna("").astype(str)
    status = {}

    # פעילות ש-4 הגלאים לא בודקים (ממסר): אין לה שורת features לבדוק שוב — היא נשארת
    # פתוחה עד שהאנליסט מתייג אותה (התיוג חל על כל החלונות מהסוג הזה).
    reason_col = unk["reason"].fillna("").astype(str) if "reason" in unk.columns else pd.Series("", index=unk.index)
    uninsp = reason_col.isin(mc.SPECIAL_UNKNOWN_REASONS)
    for pid, why in set(zip(unk.loc[uninsp & (unk["pattern_id"] != ""), "pattern_id"], reason_col[uninsp & (unk["pattern_id"] != "")])):
        status[pid] = ({"status": "manual", "label": manual[pid]} if pid in manual
                       else {"status": "open", "reason": why})

    for category, grp in unk[(unk["pattern_id"] != "") & ~uninsp].groupby("src_category"):
        want = set(grp["pattern_id"])
        for pid in [p for p in want if p in manual]:
            status[pid] = {"status": "manual", "label": manual[pid]}
            want.discard(pid)
        path = next((BASE_DIR / n for n in mc.DATASET_FILES.get(category, []) if (BASE_DIR / n).exists()), None)
        if not want:
            continue
        if path is None:
            for pid in want:
                status[pid] = {"status": "stale"}
            continue
        df = _read_csv(path)
        if df.empty:
            continue
        pids = mc.pattern_ids_for_frame(category, df).tolist()
        last = {}
        for i, p in enumerate(pids):
            if p in want:
                last[p] = i
        for pid in want - set(last):
            status[pid] = {"status": "stale"}
        if not last:
            continue
        keys, idx = list(last), list(last.values())
        rows = df.iloc[idx].to_dict("records")
        rule = df["label"].iloc[idx].astype(str).tolist()
        res = scorer.score_rows_combined(rows, keys, rule)

        # חלונות של שאר הגלאים — להסבר "תקין אבל רחוק" ע"י תקיפה בגלאי אחר באותו חלון
        explain = {}
        far_keys = [(k, r) for k, r, x in zip(keys, rows, res)
                    if x.get("reason") == mc.REASON_FAR and x.get("rf_label") == "normal"]
        if far_keys and "window" in df.columns:
            need = {(str(r.get("src_ip")), str(r.get("window"))) for _k, r in far_keys}
            for other in mc.DATASET_FILES:
                if other == category:
                    continue
                opath = next((BASE_DIR / n for n in mc.DATASET_FILES[other] if (BASE_DIR / n).exists()), None)
                odf = _read_csv(opath) if opath else pd.DataFrame()
                if odf.empty or "window" not in odf.columns:
                    continue
                okey = list(zip(odf["src_ip"].astype(str), odf["window"].astype(str)))
                sel = [i for i, k in enumerate(okey) if k in need]
                if not sel:
                    continue
                orows = odf.iloc[sel].to_dict("records")
                opids = mc.pattern_ids_for_frame(other, odf.iloc[sel]).tolist()
                ores = scorer.score_rows_combined(orows, opids, odf["label"].iloc[sel].astype(str).tolist())
                for i, op, x in zip(sel, opids, ores):
                    lab = manual.get(op) or x["final_label"]
                    if mc.is_attack_label(lab):
                        explain[okey[i]] = (other, lab)

        for k, r, x in zip(keys, rows, res):
            if x["final_label"] != mc.UNKNOWN_LABEL:
                status[k] = {"status": x["decision_source"], "label": x["final_label"]}
            elif (str(r.get("src_ip")), str(r.get("window"))) in explain and x.get("reason") == mc.REASON_FAR \
                    and x.get("rf_label") == "normal":
                det, lab = explain[(str(r.get("src_ip")), str(r.get("window")))]
                status[k] = {"status": "explained", "label": "normal",
                             "evidence": f"באותו חלון גלאי {det} זיהה {lab}"}
            else:
                status[k] = {"status": "open", "reason": x.get("reason"), "_row": r}

        # "דומה מאוד לתקיפה שזוהתה": השכן הקרוב ביותר מבין חלונות התקיפה של אותו גלאי
        open_keys = [k for k in keys if status[k]["status"] == "open"]
        attacks = df[df["label"].map(mc.is_attack_label)]
        if open_keys and len(attacks) >= 2:
            a_rows = attacks.drop_duplicates(subset=[c for c in attacks.columns
                                                     if c not in mc.PATTERN_EXCLUDE]).to_dict("records")
            if len(a_rows) >= 2:
                A = _scaled(scorer, a_rows)
                nn = NearestNeighbors(n_neighbors=2).fit(A)
                spacing = nn.kneighbors(A)[0][:, 1]
                radius = float(np.percentile(spacing, SIMILAR_PERCENTILE))
                Q = _scaled(scorer, [status[k]["_row"] for k in open_keys])
                dist, ind = nn.kneighbors(Q, n_neighbors=1)
                for k, d, j in zip(open_keys, dist[:, 0], ind[:, 0]):
                    if d <= radius and d > 0:
                        nb = a_rows[int(j)]
                        when = ""
                        try:
                            when = mc_window_time(nb.get("window"))
                        except Exception:
                            pass
                        status[k] = {"status": "similar", "label": str(nb.get("label")),
                                     "evidence": f"דומה לחלון של {nb.get('src_ip')} {when} שזוהה כ-{nb.get('label')} "
                                                 f"(מרחק {d:.2f}, סף {radius:.2f})"}
        for k in keys:
            status[k].pop("_row", None)

    # שורות ישנות בלי מזהה דפוס — אי אפשר לבדוק
    legacy = int((unk["pattern_id"] == "").sum())

    previous = _load_previous()
    first = unk.drop_duplicates("pattern_id", keep="last").set_index("pattern_id")
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    changes = []
    for pid, st in status.items():
        was = (previous.get(pid) or {}).get("status", "open")
        # מעבר ל"ישן" (הנתונים נבנו מחדש) הוא לא תיקון — לא נרשם
        if st["status"] != was and st["status"] != "stale" and (st["status"] in RESOLVED or was in RESOLVED):
            info = first.loc[pid] if pid in first.index else {}
            changes.append({"reviewed_at": now, "pattern_id": pid, "src_category": info.get("src_category", ""),
                            "src_ip": info.get("src_ip", ""), "window": info.get("window", ""),
                            "event_time": info.get("event_time", ""), "from_status": was,
                            "to_status": st["status"], "to_label": st.get("label", ""),
                            "evidence": st.get("evidence", "")})
        st["since"] = (previous.get(pid) or {}).get("since") if st["status"] == was else now
    if changes:
        new = not CORRECTIONS_PATH.exists() or CORRECTIONS_PATH.stat().st_size == 0
        with open(CORRECTIONS_PATH, "a", encoding="utf-8", newline="") as f:
            w = csv.DictWriter(f, fieldnames=CORRECTION_FIELDS, extrasaction="ignore")
            if new:
                w.writeheader()
            w.writerows(changes)

    counts = {}
    for st in status.values():
        counts[st["status"]] = counts.get(st["status"], 0) + 1
    conflicts = {}
    try:
        conflicts = json.loads((scorer.models_dir / "pattern_library.json").read_text(encoding="utf-8")).get("conflicts", {})
    except (OSError, ValueError):
        pass
    ext_status = review_external(scorer, manual)
    ext_counts = {}
    for st in ext_status.values():
        ext_counts[st["status"]] = ext_counts.get(st["status"], 0) + 1
    _save_json(REVIEW_PATH, {"reviewed_at": now, "patterns": status, "counts": counts,
                             "legacy_rows_without_id": legacy, "conflicts": conflicts,
                             "external_patterns": ext_status, "external_counts": ext_counts})
    summary = {"patterns": len(status), "counts": counts, "changes": len(changes)}
    if verbose:
        print(f"[*] בדיקה חוזרת של unknown: {len(status)} דפוסים · " +
              ", ".join(f"{k} {v}" for k, v in sorted(counts.items())) + f" · {len(changes)} שינויים חדשים")
        if ext_status:
            print(f"[*] לוגים אמיתיים: {len(ext_status)} דפוסים · " +
                  ", ".join(f"{k} {v}" for k, v in sorted(ext_counts.items())))
    return summary


def review_external(scorer, manual):
    """אותה בדיקה חוזרת לדפוסים מהלוגים האמיתיים: אחרי מודל חדש, דפוס שהמודל כבר מזהה יוצא מרשימת
    התיוג (כמו בשרת). ממסר / כניסה חוזרת: נשארים פתוחים עד שהאנליסט מתייג. לא נרשם ב-corrections.csv."""
    try:
        ext = pd.read_csv(EXTERNAL_UNKNOWN_PATH, dtype=str, on_bad_lines="skip")
    except Exception:
        return {}
    if ext.empty or "pattern_id" not in ext.columns:
        return {}
    ext["pattern_id"] = ext["pattern_id"].fillna("").astype(str)
    reason = ext["reason"].fillna("").astype(str) if "reason" in ext.columns else pd.Series("", index=ext.index)
    out = {}
    for pid, why in zip(ext["pattern_id"], reason):
        if pid and (why in mc.SPECIAL_UNKNOWN_REASONS or pid in manual):
            out[pid] = {"status": "manual", "label": manual[pid]} if pid in manual else {"status": "open", "reason": why}
    rest = ext[(ext["pattern_id"] != "") & ~ext["pattern_id"].isin(out)]
    # חלונות שבהם גלאי כלשהו (לפי הכלל) זיהה תקיפה — כמו "explained" בבדיקה של השרת: "תקין אבל רחוק"
    # בגלאי אחד מוסבר ע"י התקיפה בגלאי האחר באותו חלון
    attack_win = set()
    for day in sorted(d for d in EXTERNAL_DIR.glob("*/") if d.is_dir()):
        for cat, names in mc.DATASET_FILES.items():
            path = next((day / n for n in names if (day / n).exists()), None)
            df = _read_csv(path) if path else pd.DataFrame()
            if not df.empty and {"src_ip", "window", "label"} <= set(df.columns):
                hit = df[df["label"].map(mc.is_attack_label)]
                attack_win.update(zip(hit["src_ip"].astype(str), pd.to_numeric(hit["window"], errors="coerce")))
    for category, grp in rest.groupby(rest["src_category"].fillna("").astype(str)):
        want = set(grp["pattern_id"])
        last = {}
        frames = []
        for day in sorted(d for d in EXTERNAL_DIR.glob("*/") if d.is_dir()):
            path = next((day / n for n in mc.DATASET_FILES.get(category, []) if (day / n).exists()), None)
            df = _read_csv(path) if path else pd.DataFrame()
            if df.empty:
                continue
            pids = mc.pattern_ids_for_frame(category, df).tolist()
            for i, p in enumerate(pids):
                if p in want:
                    last[p] = (len(frames), i)
            frames.append(df)
        for pid in want - set(last):
            out[pid] = {"status": "stale"}
        if not last:
            continue
        keys = list(last)
        rows = [frames[f].iloc[i].to_dict() for f, i in last.values()]
        rule = [str(r.get("label", "normal")) for r in rows]
        for k, r, x in zip(keys, rows, scorer.score_rows_combined(rows, keys, rule)):
            if x["final_label"] != mc.UNKNOWN_LABEL:
                out[k] = {"status": x["decision_source"], "label": x["final_label"]}
            elif (x.get("reason") == mc.REASON_FAR and x.get("rf_label") == "normal"
                  and (str(r.get("src_ip")), pd.to_numeric(r.get("window"), errors="coerce")) in attack_win):
                out[k] = {"status": "explained", "label": "normal", "evidence": "גלאי אחר באותו חלון זיהה תקיפה"}
            else:
                out[k] = {"status": "open", "reason": x.get("reason")}
    return out


def mc_window_time(window):
    import cowrie_clock
    w = int(float(window))
    return cowrie_clock.local_str(w * (10 if w > 100_000_000 else 60), "%d.%m %H:%M")


if __name__ == "__main__":
    from live_scorer import LiveScorer
    run(LiveScorer(models_dir=str(BASE_DIR / "models")))
