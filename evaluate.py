#!/usr/bin/env python3
"""
evaluate.py — ניסויים שעונים על השאלות שוועדה תשאל, ושומר הכל ב-models/experiments.json
(הדשבורד מציג אותו בלשונית "ניסויים").

ml_classifier.py מודד כמה טוב המודל משחזר את התוויות. אבל התוויות עצמן נוצרו מכללים
(weak supervision) — אז צריך גם לבדוק דברים שהמדד הזה לא בודק:

1. ground_truth — מול האמת: overnight_diverse_run.py רושם איזה תרחיש הורץ, מאיזה IP
   ומתי (data/ground_truth.csv). לכל תרחיש: כמה מהחלונות שלו הכללים סימנו כתקיפה,
   כמה RandomForest (שאומן על נתונים מלפני הריצה), וכמה סומנו unknown.
   כך רואים מה הכללים מפספסים (למשל brute-force איטי) ואם המודל עושה טוב יותר.
   לכל חלון תקיפה גם לאן הגיע בדיוק: הסוג הנכון / סוג תקיפה אחר / unknown / פוספס בשקט,
   מה כל אחד לבד (כללים / RF), ומה המודל מוסיף מעבר לכללים (חלונות שהכללים פספסו).
2. leave_one_attack_out — האם unknown באמת תופס תקיפה חדשה? מאמנים בלי סוג תקיפה אחד
   (כאילו לא קיים עדיין) ובודקים: כמה מהשורות שלו סומנו unknown (לפי ביטחון / מרחק /
   אחד מהם), כמה "נבלעו" כתקין, ומה שיעור אזעקות השווא על תקין שלא נראה באימון.
3. threshold_sweep — סף הביטחון 0.5–0.9: כמה שורות מקבלות החלטה, ומה הדיוק עליהן.
   confidence_table — סף הביטחון 0.4–0.8 מול השאלות של unknown: סוג תקיפה חדש -> unknown,
   תקין שלא נראה / משתמש רגיל / תקיפות מוכרות -> unknown (כמו טבלת סף המרחק).
4. kmeans_k — מספר הקבוצות 2–10 לפי silhouette (למה בחרנו k).
5. per_detector + class_weight — F1 לכל גלאי בנפרד, ו-class_weight="balanced" מול בלי.
6. detector_inference — עד כמה המודל יכול לנחש מאיזה גלאי השורה הגיעה (מגבלה ידועה:
   כל גלאי ממלא רק את העמודות שלו). מדווח בגלוי.
7. features — טבלה: לאיזה גלאי שייך, האם קבוע בגלאי, האם נכנס לאימון, חשיבות במודל.

כל המדידות על "דפוסים שלא נראו" (כל ההעתקים של דפוס באותו צד) — לא חלוקה אקראית.

    python3 evaluate.py                # הכל (כמה דקות על 50 אלף שורות)
    python3 evaluate.py --quick        # בלי הניסויים הכבדים (k ו-class_weight)
"""

import argparse
import bisect
import json
import time
from collections import defaultdict
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.cluster import KMeans
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, f1_score
from sklearn.model_selection import GroupShuffleSplit
from sklearn.preprocessing import StandardScaler

import ml_classifier as mc

BASE_DIR = Path(__file__).resolve().parent
ATTACKS = ["brute_force", "ddos", "port_scan", "malicious"]
# ספי ביטחון של RandomForest שנבדקים (0.6 = בשימוש, mc.DEFAULT_UNKNOWN_THRESHOLD)
CONF_SWEEP = (0.4, 0.5, 0.6, 0.7, 0.8)

# איזה סוג "אמור" לצאת לכל תרחיש של overnight_diverse_run.py (None = אין תשובה אחת נכונה)
PROFILE_EXPECTED = {
    "benign": "normal",
    "brute_force_fast": "brute_force",
    "brute_force_boundary": "brute_force",
    "brute_force_slow": "brute_force",     # 1–3 ניסיונות בחלון של 10 שנ' — הכללים לא אמורים לתפוס
    "port_scan_fast": "port_scan",
    "port_scan_slow": "port_scan",         # חיבור כל 2–5 שנ' — מתחת לסף הקצב
    "ddos_burst": "ddos",
    "malware": "malicious",
    "multi_stage": None,                   # סריקה + brute-force קצר (+ לפעמים כניסה רגילה)
    "telnet_attempt": None,                # ניסיון כניסה אחד ב-telnet
    "anomalous_drop": None,                # כמה חיבורים שנופלים מיד
}
PROFILE_HE = {
    "benign": "משתמש רגיל", "brute_force_fast": "Brute-Force מהיר", "brute_force_boundary": "Brute-Force על הגבול",
    "brute_force_slow": "Brute-Force איטי", "port_scan_fast": "סריקה מהירה", "port_scan_slow": "סריקה איטית",
    "ddos_burst": "הצפת חיבורים (DDoS)", "malware": "הורדת נוזקה", "multi_stage": "רב-שלבי",
    "telnet_attempt": "ניסיון telnet", "anomalous_drop": "חיבורים שנופלים",
}


def _rf(class_weight=mc.CLASS_WEIGHT, n=200):   # כמו המודל שבשימוש
    return RandomForestClassifier(n_estimators=n, max_depth=12, random_state=42,
                                  class_weight=class_weight, n_jobs=-1)


def _groups(X):
    _, g = np.unique(np.ascontiguousarray(X.to_numpy(dtype=float)), axis=0, return_inverse=True)
    return np.asarray(g).ravel()


def _unseen_split(X, y, seed=42):
    g = _groups(X)
    tr, te = next(GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=seed).split(X, y, g))
    return tr, te


def _fit_unknown_models(X_train, y_train, pids_train=None):
    """אותו מתכון כמו ml_classifier.main: scaler + KMeans (k = מספר הסוגים) + סף מרחק + RF,
    ומלאי הדפוסים של צד האימון (המסלול המהיר). ref_old = הסף שהיה בשימוש לפני 2.10 (אחוזון 95),
    רק להשוואה "לפני / אחרי"."""
    scaler = StandardScaler().fit(X_train)
    Xs = scaler.transform(X_train)
    k = max(2, y_train.nunique())
    km = KMeans(n_clusters=k, n_init=10, random_state=42).fit(Xs)
    yy = y_train.reset_index(drop=True)
    refs = {p: mc.build_cluster_distance_reference(Xs, yy, km, km.labels_, threshold_percentile=p)
            for p in sorted(set(mc.THRESHOLD_SWEEP) | {mc.CLUSTER_THRESHOLD_PERCENTILE, 95})}
    clf = _rf().fit(X_train, y_train)
    lib = mc.build_pattern_library(pids_train, y_train) if pids_train is not None else {}
    return {"clf": clf, "scaler": scaler, "ref": refs[mc.CLUSTER_THRESHOLD_PERCENTILE], "ref_old": refs[95],
            "refs": refs, "lib": lib}


def _distance_labels(ref, Xs):
    """predict_by_cluster_distance לכל השורות בבת אחת (וקטורי)."""
    ids = list(ref["clusters"])
    C = np.array([ref["clusters"][i]["centroid"] for i in ids])
    thr = np.array([ref["clusters"][i]["distance_threshold"] for i in ids])
    lab = np.array([ref["clusters"][i]["majority_label"] for i in ids], dtype=object)
    D = np.sqrt(((Xs[:, None, :] - C[None, :, :]) ** 2).sum(axis=2))
    j = D.argmin(axis=1)
    near = D[np.arange(len(Xs)), j]
    return np.where(near <= thr[j], lab[j], mc.UNKNOWN_LABEL), near


def _decide(fast, fast_lab, pred, conf, far, rule, threshold):
    """אותה החלטה כמו live_scorer: מסלול מהיר, אחרת ml_classifier.slow_decision. מחזיר (final, reason)."""
    n = len(pred)
    final = np.empty(n, dtype=object)
    reason = np.empty(n, dtype=object)
    for i in range(n):
        if fast[i]:
            final[i], reason[i] = fast_lab[i], None
            continue
        rf = pred[i] if conf[i] >= threshold else mc.UNKNOWN_LABEL
        final[i], reason[i] = mc.slow_decision(None if rule is None else rule[i], rf, bool(far[i]))
    return final, reason


def explain_windows(final, reason, pred, keys):
    """כמו בזמן אמת: "תקין אבל רחוק" בגלאי אחד מוסבר כשגלאי אחר באותו (IP, חלון) זיהה תקיפה."""
    final, reason = final.copy(), reason.copy()
    attack_keys = {k for k, f in zip(keys, final) if k is not None and mc.is_attack_label(f)}
    for i, k in enumerate(keys):
        if k in attack_keys and reason[i] == mc.REASON_FAR and pred[i] == "normal":
            final[i], reason[i] = "normal", None
    return final, reason


def _score(m, X, threshold=mc.DEFAULT_UNKNOWN_THRESHOLD, pids=None, rule=None, keys=None, sweep_refs=True):
    """ההחלטה המלאה כמו ב-live_scorer: מסלול מהיר (מלאי + אימות מול הכלל), אחרת המסלול האיטי
    (slow_decision: unknown רק כשהמודל לא בטוח, כשהכלל והמודל חלוקים, או "תקין" שרחוק מהקבוצות).
    keys = (IP, חלון) לכל שורה -> גם ההסבר בין גלאים של אותו חלון. מחזיר dict של מערכים, ובהם
    old_unk = מה שהיה הולך ל-unknown לפני 2.10 (בלי מסלול מהיר, כל "רחוק" = unknown, אחוזון 95)."""
    clf = m["clf"]
    proba = clf.predict_proba(X)
    pred = clf.classes_[proba.argmax(axis=1)].astype(object)
    conf = proba.max(axis=1)
    Xs = m["scaler"].transform(X)
    far = _distance_labels(m["ref"], Xs)[0] == mc.UNKNOWN_LABEL
    far_old = _distance_labels(m["ref_old"], Xs)[0] == mc.UNKNOWN_LABEL
    rf_unk = conf < threshold
    fast = np.zeros(len(X), dtype=bool)
    fast_lab = np.empty(len(X), dtype=object)
    if pids is not None and m["lib"]:
        for i, (p, r) in enumerate(zip(pids, rule)):
            lab = mc.fast_path_label(m["lib"], p, r)
            if lab is not None:
                fast[i], fast_lab[i] = True, lab

    def decide(far_arr):
        f, rs = _decide(fast, fast_lab, pred, conf, far_arr, rule, threshold)
        if keys is not None:
            f, rs = explain_windows(f, rs, pred, keys)
        return f, rs
    final, reason = decide(far)
    unk = final == mc.UNKNOWN_LABEL
    unk_by = {}
    for p, ref in (m.get("refs", {}) if sweep_refs else {}).items():
        f_p, _r = decide(_distance_labels(ref, Xs)[0] == mc.UNKNOWN_LABEL)
        unk_by[p] = f_p == mc.UNKNOWN_LABEL
    return {"pred": pred, "conf": conf, "rf_unk": rf_unk, "far": far, "fast": fast, "final": final,
            "unk": unk, "reason": reason, "old_unk": rf_unk | far_old, "unk_by": unk_by}


def _pct(a):
    a = np.asarray(a, dtype=float)
    return round(100 * float(a.mean()), 1) if len(a) else None


def _types_pct(g, col):
    """לכל סוג תקיפה: באיזה אחוז מהחלונות (IP + חלון) הוא סומן לפחות בגלאי אחד."""
    win = g.groupby(["ip", "w"])[col].agg(lambda v: set(v) - {"normal"})
    n = len(win)
    counts = {}
    for types in win:
        for t in types:
            counts[t] = counts.get(t, 0) + 1
    return {t: round(100 * c / n, 1) for t, c in sorted(counts.items(), key=lambda kv: -kv[1])} if n else {}


# ---------------------------------------------------------------------------
# 1. מול האמת (ground truth)
# ---------------------------------------------------------------------------
def ground_truth(merged, X, y, gt_path):
    if not gt_path.exists():
        return {"available": False, "how": "להריץ: python3 overnight_diverse_run.py --hours 8 (בזמן ש-start_all רץ)"}
    gt = pd.read_csv(gt_path, on_bad_lines="skip")
    if gt.empty:
        return {"available": False, "how": "הקובץ ריק"}
    sessions = defaultdict(list)   # ip -> [(start, end, profile)] ממוין
    for r in gt.itertuples(index=False):
        sessions[str(r.src_ip)].append((float(r.start_clock), float(r.end_clock) + 2.0, str(r.profile)))  # +2: אירועים שנרשמים רגע אחרי
    for v in sessions.values():
        v.sort()
    starts = {ip: [s for s, _e, _p in v] for ip, v in sessions.items()}

    w = pd.to_numeric(merged.get("window"), errors="coerce")
    ip = merged["src_ip"].astype(str).to_numpy()
    profile = np.full(len(merged), None, dtype=object)
    for i in range(len(merged)):
        if ip[i] not in sessions or pd.isna(w.iat[i]) or w.iat[i] < 100_000_000:
            continue
        a, b = w.iat[i] * 10.0, w.iat[i] * 10.0 + 10.0
        v, st = sessions[ip[i]], starts[ip[i]]
        k = bisect.bisect_right(st, b)
        hits = {p for s, e, p in v[max(0, k - 3):k] if s < b and e > a}
        if len(hits) == 1:
            profile[i] = hits.pop()
        elif len(hits) > 1:
            profile[i] = "mixed"
    in_gt = np.array([p is not None and p != "mixed" for p in profile], dtype=bool)
    if not in_gt.any():
        return {"available": False, "how": "אין חלונות שחופפים לריצה (האם auto_retrain רץ בזמן הריצה?)",
                "rounds": int(len(gt))}

    # RandomForest + unknown שאומנו על נתונים *מלפני* ריצת האמת (כמו בשימוש אמיתי)
    t_start = float(gt["start_clock"].min())
    before = (w * 10.0 < t_start - 60).to_numpy() & ~in_gt
    train_note = "אומן על כל השורות שנרשמו לפני תחילת הריצה"
    if before.sum() < 200 or y.iloc[np.flatnonzero(before)].nunique() < 2:
        before = ~in_gt   # אין מספיק עבר — מאמנים על כל מה שמחוץ לריצה
        train_note = "אין מספיק נתונים מלפני הריצה — אומן על כל השורות שמחוץ לריצה"
    pids = merged["pattern_id"].to_numpy()
    tr_i, te_i = np.flatnonzero(before), np.flatnonzero(in_gt)
    m = _fit_unknown_models(X.iloc[tr_i], y.iloc[tr_i], pids[tr_i])
    keys = [(ip[i], w.iat[i]) for i in te_i]
    r = _score(m, X.iloc[te_i], pids=pids[te_i], rule=y.iloc[te_i].to_numpy(), keys=keys)

    rows = pd.DataFrame({"ip": ip[in_gt], "w": w.to_numpy()[in_gt], "profile": profile[in_gt],
                         "rule": y.iloc[te_i].to_numpy(), "rf": r["pred"], "final": r["final"],
                         "unk": r["unk"], "old_unk": r["old_unk"], "fast": r["fast"]})
    # סף המרחק: unknown לפי כל אחד מהספים — על משתמש רגיל ועל תקיפות מוכרות (שניהם: כמה שפחות)
    sweep_gt = {}
    for p, u in r["unk_by"].items():
        t = pd.DataFrame({"ip": rows["ip"], "w": rows["w"], "profile": rows["profile"], "u": u})
        win = t.groupby(["profile", "ip", "w"])["u"].any().reset_index()
        exp = win["profile"].map(PROFILE_EXPECTED)
        sweep_gt[p] = {"benign_unknown_pct": _pct(win.loc[exp == "normal", "u"]),
                       "known_attacks_unknown_pct": _pct(win.loc[exp.notna() & (exp != "normal"), "u"])}
    # אותו דבר לסף הביטחון של RandomForest (0.4–0.8), עם סף המרחק שבשימוש
    conf_gt = {}
    for t_conf in CONF_SWEEP:
        rt = _score(m, X.iloc[te_i], threshold=t_conf, pids=pids[te_i], rule=y.iloc[te_i].to_numpy(), keys=keys,
                    sweep_refs=False)
        t = pd.DataFrame({"ip": rows["ip"], "w": rows["w"], "profile": rows["profile"], "u": rt["unk"],
                          "a": [mc.is_attack_label(f) for f in rt["final"]]})
        win = t.groupby(["profile", "ip", "w"]).agg(u=("u", "any"), a=("a", "any")).reset_index()
        exp = win["profile"].map(PROFILE_EXPECTED)
        att = exp.notna() & (exp != "normal")
        conf_gt[t_conf] = {"benign_unknown_pct": _pct(win.loc[exp == "normal", "u"]),
                           "benign_false_alarm_pct": _pct(win.loc[exp == "normal", "a"]),
                           "known_attacks_unknown_pct": _pct(win.loc[att, "u"]),
                           "known_attacks_detected_pct": _pct(win.loc[att, "a"])}
    out = []
    for prof, g in rows.groupby("profile"):
        expected = PROFILE_EXPECTED.get(prof)
        win = g.groupby(["ip", "w"]).agg(
            rule_any=("rule", lambda s: (s != "normal").any()),
            rule_hit=("rule", lambda s, e=expected: e in set(s)),
            rf_any=("rf", lambda s: (s != "normal").any()),
            rf_hit=("rf", lambda s, e=expected: e in set(s)),
            sys_any=("final", lambda s: bool(set(s) - {"normal", mc.UNKNOWN_LABEL})),
            sys_hit=("final", lambda s, e=expected: e in set(s)),
            unk=("unk", "any"), old_unk=("old_unk", "any"), fast=("fast", "mean"))
        is_attack = expected not in (None, "normal")
        # לאן הגיע כל חלון — 4 אפשרויות שמסתכמות ל-100%: הסוג הנכון / סוג תקיפה אחר / unknown / פוספס
        right = win["sys_hit"]
        wrong = win["sys_any"] & ~win["sys_hit"]
        unk_only = ~win["sys_any"] & win["unk"]
        missed = ~win["sys_any"] & ~win["unk"]
        # מה המודל מוסיף מעבר לכללים: חלונות שהכללים לא סימנו בהם שום תקיפה
        rules_missed = ~win["rule_any"]
        out.append({
            "profile": prof, "he": PROFILE_HE.get(prof, prof), "expected": expected, "windows": int(len(win)),
            # תרחיש תקיפה: כמה חלונות זוהו. תרחיש תקין: כמה חלונות סומנו בטעות כתקיפה.
            "rules_flagged_pct": _pct(win["rule_any"]),
            "rules_right_type_pct": _pct(win["rule_hit"]) if is_attack else None,
            "rf_flagged_pct": _pct(win["rf_any"]),
            "rf_right_type_pct": _pct(win["rf_hit"]) if is_attack else None,
            "unknown_pct": _pct(win["unk"]),
            "unknown_before_pct": _pct(win["old_unk"]),     # הכלל שהיה עד 2.10 — להשוואה
            "fast_path_pct": _pct(win["fast"]),               # מההחלטות (4 גלאים לכל חלון) — כמה במסלול המהיר
            "system_flagged_pct": _pct(win["sys_any"]),       # ההחלטה הסופית (מהיר / איטי) — מה שהדשבורד מציג
            "system_right_type_pct": _pct(win["sys_hit"]) if is_attack else None,
            "missed_silently_pct": _pct(~win["sys_any"] & ~win["unk"]) if is_attack else None,
            "breakdown_pct": ({"right_type": _pct(right), "other_attack_type": _pct(wrong),
                               "unknown": _pct(unk_only), "missed": _pct(missed)} if is_attack else None),
            "rules_missed_windows": int(rules_missed.sum()),
            "model_caught_after_rules_missed": int((rules_missed & win["sys_any"]).sum()),
            "model_unknown_after_rules_missed": int((rules_missed & unk_only).sum()),
            "rules_caught_system_did_not": int((win["rule_any"] & ~win["sys_any"]).sum()),
            # איזה סוג בדיוק סומן — "סימן תקיפה" בלי הסוג מטעה (למשל אזעקת DDoS על Brute-Force איטי)
            "rule_types_pct": _types_pct(g, "rule"),
            "rf_types_pct": _types_pct(g, "rf"),
        })
    order = list(PROFILE_EXPECTED)
    out.sort(key=lambda r: order.index(r["profile"]) if r["profile"] in order else 99)

    # שורה אחת לסיכום: מכל חלונות התקיפה שבאמת הורצו — כמה זוהו. זה המספר "האמיתי"
    # (מול מה שהורץ, לא מול הכללים), ולצידו אזעקות השווא על משתמש רגיל.
    def _wsum(key, rows_):
        n = sum(r["windows"] for r in rows_)
        return round(sum((r[key] or 0) * r["windows"] for r in rows_) / n, 1) if n else None

    def _wsum_d(key, sub, rows_):
        n = sum(r["windows"] for r in rows_)
        return round(sum(((r[key] or {}).get(sub) or 0) * r["windows"] for r in rows_) / n, 1) if n else None
    attacks = [r for r in out if r["expected"] not in (None, "normal")]
    benign = [r for r in out if r["expected"] == "normal"]
    summary = {
        "attack_windows": int(sum(r["windows"] for r in attacks)),
        "rules_detected_pct": _wsum("rules_flagged_pct", attacks),
        "rf_detected_pct": _wsum("rf_flagged_pct", attacks),
        "system_detected_pct": _wsum("system_flagged_pct", attacks),
        "system_right_type_pct": _wsum("system_right_type_pct", attacks),
        "rules_right_type_pct": _wsum("rules_right_type_pct", attacks),
        "rf_right_type_pct": _wsum("rf_right_type_pct", attacks),
        # 4 האפשרויות לכל חלון תקיפה (מסתכמות ל-100%)
        "attack_breakdown_pct": {k: _wsum_d("breakdown_pct", k, attacks)
                                 for k in ("right_type", "other_attack_type", "unknown", "missed")},
        # מה המודל מוסיף מעבר לכללים — על חלונות תקיפה שהכללים לא סימנו
        "model_adds": {
            "rules_missed_windows": sum(r["rules_missed_windows"] for r in attacks),
            "model_caught": sum(r["model_caught_after_rules_missed"] for r in attacks),
            "model_unknown": sum(r["model_unknown_after_rules_missed"] for r in attacks),
            "rules_caught_system_did_not": sum(r["rules_caught_system_did_not"] for r in attacks),
            "benign_rules_flagged_pct": _wsum("rules_flagged_pct", benign),
        },
        "unknown_on_attacks_pct": _wsum("unknown_pct", attacks),
        "benign_windows": int(sum(r["windows"] for r in benign)),
        "benign_false_alarm_pct": _wsum("system_flagged_pct", benign),
        "benign_unknown_pct": _wsum("unknown_pct", benign),
        "benign_unknown_before_pct": _wsum("unknown_before_pct", benign),
        "unknown_by_reason": {k: int(v) for k, v in pd.Series(r["reason"][r["unk"]]).value_counts().items()},
        "without_slow": {   # בלי התרחישים האיטיים (1–3 ניסיונות בחלון — לא ניתנים לזיהוי בחלון של 10 שנ')
            "attack_windows": int(sum(r["windows"] for r in attacks if not r["profile"].endswith("_slow"))),
            "system_detected_pct": _wsum("system_flagged_pct", [r for r in attacks if not r["profile"].endswith("_slow")]),
        },
    }
    return {"available": True, "rounds": int(len(gt)), "runs": int(gt["run_id"].nunique()), "summary": summary,
            "threshold_sweep": sweep_gt, "confidence_sweep": conf_gt,
            "first": str(gt["start_local"].iloc[0]), "last": str(gt["end_local"].iloc[-1]),
            "windows_matched": int(pd.DataFrame({"ip": ip[in_gt], "w": w.to_numpy()[in_gt]}).drop_duplicates().shape[0]),
            "windows_mixed": int((profile == "mixed").sum()),
            "train_note": train_note, "profiles": out,
            "note": "חלון = 10 שניות של IP אחד (בכל אחד מ-4 הגלאים). 'זוהה' = לפחות גלאי אחד סימן תקיפה."}


# ---------------------------------------------------------------------------
# 2. סוג תקיפה שלא נראה באימון
# ---------------------------------------------------------------------------
def leave_one_attack_out(X, y, pids):
    out = []
    g = _groups(X)
    normal_idx = np.flatnonzero((y == "normal").to_numpy())
    # רבע מהדפוסים התקינים נשמרים בצד — לבדיקת אזעקות שווא על תקין שלא נראה
    tr_n, te_n = next(GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=7).split(
        normal_idx, groups=g[normal_idx]))
    held_normal = normal_idx[te_n]
    held_patterns = np.unique(g[held_normal])
    for attack in ATTACKS:
        is_attack = (y == attack).to_numpy()
        if is_attack.sum() < 10:
            continue
        train = ~is_attack
        # הדפוסים התקינים שנשמרו בצד יוצאים מהאימון בכל התוויות — אחרת חלק מה"תקין שלא נראה"
        # היה בעצם באימון (אותם features בדיוק, תחת תווית DDoS/סריקה)
        train[np.isin(g, held_patterns)] = False
        tr_i, at_i = np.flatnonzero(train), np.flatnonzero(is_attack)
        m = _fit_unknown_models(X.iloc[tr_i], y.iloc[tr_i], pids[tr_i])
        # סוג "חדש" = גם לכלל אין חתימה בשבילו: השורות שלו נבדקות כאילו הכלל אמר "תקין"
        r = _score(m, X.iloc[at_i], pids=pids[at_i], rule=np.full(len(at_i), "normal", dtype=object))
        n = _score(m, X.iloc[held_normal], pids=pids[held_normal], rule=y.iloc[held_normal].to_numpy())
        # אותו ניסוי לכל סף ביטחון של RandomForest (סף המרחק נשאר זה שבשימוש)
        conf_new, conf_norm = {}, {}
        for t_conf in CONF_SWEEP:
            conf_new[t_conf] = _pct(_score(m, X.iloc[at_i], threshold=t_conf, pids=pids[at_i],
                                           rule=np.full(len(at_i), "normal", dtype=object), sweep_refs=False)["unk"])
            conf_norm[t_conf] = _pct(_score(m, X.iloc[held_normal], threshold=t_conf, pids=pids[held_normal],
                                            rule=y.iloc[held_normal].to_numpy(), sweep_refs=False)["unk"])
        out.append({
            "held_out": attack, "rows": int(is_attack.sum()), "unique_patterns": int(len(np.unique(g[is_attack]))),
            "unknown_by_confidence_pct": _pct(r["rf_unk"] & ~r["fast"]), "unknown_by_distance_pct": _pct(r["far"] & ~r["fast"]),
            "unknown_either_pct": _pct(r["unk"]),
            "unknown_before_pct": _pct(r["old_unk"]),
            "called_normal_silently_pct": _pct(r["final"] == "normal"),
            "called_other_attack_pct": _pct(~np.isin(r["final"], ["normal", mc.UNKNOWN_LABEL])),
            "false_alarm_on_unseen_normal_pct": _pct(n["unk"]),
            "false_alarm_before_pct": _pct(n["old_unk"]),
            "unknown_by_threshold": {p: _pct(u) for p, u in r["unk_by"].items()},
            "normal_unknown_by_threshold": {p: _pct(u) for p, u in n["unk_by"].items()},
            "unknown_by_confidence": conf_new,
            "normal_unknown_by_confidence": conf_norm,
        })
    return {"held_out_normal_rows": int(len(held_normal)), "results": out,
            "note": "מאמנים בלי סוג תקיפה אחד ובודקים מה קורה לו. 'unknown' = מה שהיה נשלח לאנליסט. "
                    "'נבלע כתקין' = הפספוס המסוכן. 'סווג כתקיפה אחרת' = לא unknown, אבל כן התרעה."}


# ---------------------------------------------------------------------------
# 3. סף הביטחון
# ---------------------------------------------------------------------------
def threshold_sweep(X, y):
    tr, te = _unseen_split(X, y)
    r = _score(_fit_unknown_models(X.iloc[tr], y.iloc[tr]), X.iloc[te])
    pred, conf, far = r["pred"], r["conf"], r["far"]
    yt = y.iloc[te].to_numpy()
    wrong = pred != yt
    out = []
    for thr in (0.5, 0.55, 0.6, 0.65, 0.7, 0.75, 0.8, 0.85, 0.9):
        keep = conf >= thr
        both = keep & ~far   # הכלל המלא שבשימוש: ביטחון RF מעל הסף וגם קרוב לקבוצה מוכרת
        out.append({
            "threshold": thr, "decided_pct": _pct(keep),
            "accuracy_on_decided_pct": round(100 * float((pred[keep] == yt[keep]).mean()), 1) if keep.any() else None,
            "errors_sent_to_unknown_pct": _pct(~keep[wrong]) if wrong.any() else None,
            "combined_decided_pct": _pct(both),
            "combined_accuracy_pct": round(100 * float((pred[both] == yt[both]).mean()), 1) if both.any() else None,
        })
    return {"in_use": mc.DEFAULT_UNKNOWN_THRESHOLD, "test_rows": int(len(te)), "levels": out,
            "note": "על דפוסים שלא נראו באימון. סף גבוה = פחות החלטות אוטומטיות, אבל מדויקות יותר "
                    "ויותר מהטעויות נשלחות לבדיקה ידנית."}


# ---------------------------------------------------------------------------
# 4. מספר הקבוצות של KMeans
# ---------------------------------------------------------------------------
def kmeans_k(X, y):
    Xs = StandardScaler().fit_transform(X)
    uniq, _inv, counts = mc._unique_rows(Xs)
    out = []
    for k in range(2, 13):
        km = KMeans(n_clusters=k, n_init=10, random_state=42).fit(uniq, sample_weight=counts)
        out.append({"k": k, "silhouette": round(mc._weighted_silhouette(uniq, counts, km.labels_), 4)})
    best = max(out, key=lambda r: r["silhouette"])
    return {"in_use": max(2, y.nunique()), "best_k": best["k"], "levels": out,
            "note": "במודל: k = מספר הסוגים (כדי שלכל סוג תהיה לפחות קבוצה אחת). silhouette עולה כמעט תמיד "
                    "עם k (קבוצות קטנות יותר = הדוקות יותר), ולכן הוא לא בוחר כאן k אחד ברור — "
                    "הבחירה לפי מספר הסוגים היא החלטה מכוונת."}


# ---------------------------------------------------------------------------
# 5. לכל גלאי בנפרד + class_weight
# ---------------------------------------------------------------------------
def per_detector_and_weights(X, y, cat, splits=3):
    g = _groups(X)
    res = {"balanced": defaultdict(list), "none": defaultdict(list)}
    per_det = defaultdict(lambda: defaultdict(list))
    for tr, te in GroupShuffleSplit(n_splits=splits, test_size=0.25, random_state=42).split(X, y, g):
        yt = y.iloc[te].to_numpy()
        present = sorted(set(yt))
        for name, cw in (("balanced", "balanced"), ("none", None)):   # השוואה: שני המצבים, תמיד
            pred = _rf(cw).fit(X.iloc[tr], y.iloc[tr]).predict(X.iloc[te])
            r = res[name]
            r["accuracy"].append(accuracy_score(yt, pred))
            r["f1_macro"].append(f1_score(yt, pred, labels=present, average="macro", zero_division=0))
            for lab in present:
                m = yt == lab
                p = pred == lab
                r["recall:" + lab].append(float((pred[m] == lab).mean()))
                if p.any():
                    r["precision:" + lab].append(float((yt[p] == lab).mean()))
            if cw == mc.CLASS_WEIGHT:   # לכל גלאי: עם ההגדרה שבשימוש במודל (לא תמיד balanced)
                c = cat.iloc[te].to_numpy()
                for d in np.unique(c):
                    m = c == d
                    labs = sorted(set(yt[m]))
                    per_det[d]["f1_macro"].append(f1_score(yt[m], pred[m], labels=labs, average="macro", zero_division=0))
                    per_det[d]["accuracy"].append(accuracy_score(yt[m], pred[m]))
                    per_det[d]["rows"].append(int(m.sum()))
                    per_det[d]["labels"] = labs

    def avg(d):
        return {k: (round(float(np.mean(v)), 4) if k != "labels" else v) for k, v in d.items()}
    weights = {}
    for name, r in res.items():
        a = avg(r)
        weights[name] = {
            "accuracy": a.pop("accuracy"), "f1_macro": a.pop("f1_macro"),
            "precision": {k.split(":", 1)[1]: v for k, v in a.items() if k.startswith("precision:")},
            "recall": {k.split(":", 1)[1]: v for k, v in a.items() if k.startswith("recall:")},
        }
    return {"splits": splits, "per_detector": {d: avg(v) for d, v in per_det.items()},
            "class_weight": weights,
            "in_use": str(mc.CLASS_WEIGHT),
            "note": "class_weight='balanced' נותן משקל גבוה לסוגים נדירים: recall גבוה יותר עליהם, "
                    "במחיר precision נמוך יותר (יותר התרעות שווא על DDoS/Malware)."}


# ---------------------------------------------------------------------------
# 6. האם אפשר לנחש את הגלאי מה-features
# ---------------------------------------------------------------------------
def detector_inference(X, cat):
    g = _groups(X)
    tr, te = next(GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=42).split(X, cat, g))
    pred = _rf(None, 100).fit(X.iloc[tr], cat.iloc[tr]).predict(X.iloc[te])
    return {"accuracy_pct": round(100 * float(accuracy_score(cat.iloc[te], pred)), 1),
            "note": "כל גלאי ממלא רק את העמודות שלו (השאר 0), ולכן המודל יודע מאיזה גלאי הגיעה השורה. "
                    "זה לא מזייף את התוצאה (כל גלאי מכיל גם normal וגם תקיפה), אבל אומר שהמודל לומד "
                    "'בתוך כל גלאי' — ולכן מדווחים גם F1 לכל גלאי בנפרד."}


# ---------------------------------------------------------------------------
# 7. טבלת features
# ---------------------------------------------------------------------------
def feature_table(merged, feature_cols, models_dir):
    try:
        imp = json.loads((models_dir / "evaluation.json").read_text(encoding="utf-8"))["classification"]["feature_importance"]
    except (OSError, ValueError, KeyError):
        imp = {}
    rows = []
    all_cols = [c for c in merged.columns if c not in ("src_ip", "window", "label", "src_category")
                and not c.startswith(("ml_", "cluster_", "final_", "methods_"))]
    for col in all_cols:
        dets, const = [], []
        for d, part in merged.groupby("src_category"):
            if col in part.columns and part[col].notna().any():
                dets.append(d)
                const.append(part[col].nunique(dropna=True) <= 1)
        if not dets:
            continue
        rows.append({"feature": col, "detectors": dets, "constant_in_detector": bool(all(const)),
                     "in_training": col in feature_cols, "excluded_reason":
                         None if col in feature_cols else ("משתנה שהכלל מחושב ממנו (leakage)"
                                                           if col in mc.NON_FEATURE_COLUMNS else "לא מספרי"),
                     "importance": round(float(imp.get(col, 0.0)), 4) if col in feature_cols else None})
    rows.sort(key=lambda r: -(r["importance"] or -1))
    return rows


# ---------------------------------------------------------------------------
# 8. המסלול המהיר — כמה ממה שמגיע מוכרע בו, וכמה זמן זה חוסך
# ---------------------------------------------------------------------------
def fast_path(merged, X, y, cat):
    """כמו בשימוש אמיתי: המלאי והמודל נבנים מ-75% הישנים של כל גלאי, ובודקים על 25% החדשים."""
    position = cat.groupby(cat).cumcount() / cat.map(cat.value_counts())
    is_test = (position >= 0.75).to_numpy()
    tr_i, te_i = np.flatnonzero(~is_test), np.flatnonzero(is_test)
    pids = merged["pattern_id"].to_numpy()
    m = _fit_unknown_models(X.iloc[tr_i], y.iloc[tr_i], pids[tr_i])
    yt = y.iloc[te_i].to_numpy()
    r = _score(m, X.iloc[te_i], pids=pids[te_i], rule=yt)
    in_lib = np.array([p in m["lib"] for p in pids[te_i]])

    # זמן לחלון אחד, כמו ב-auto_retrain (שורה אחת בכל פעם): חיפוש במלאי מול RF + מרחק
    sample = te_i[:300]
    t = time.perf_counter()
    for i in sample:
        mc.fast_path_label(m["lib"], pids[i], y.iat[i])
    fast_ms = (time.perf_counter() - t) * 1000 / max(1, len(sample))
    t = time.perf_counter()
    for i in sample[:100]:
        xi = X.iloc[[i]]
        m["clf"].predict_proba(xi)
        _distance_labels(m["ref"], m["scaler"].transform(xi))
    slow_ms = (time.perf_counter() - t) * 1000 / max(1, min(100, len(sample)))

    slow = ~r["fast"] & ~r["unk"]
    per_label = {}
    for lab in sorted(set(yt)):
        k = yt == lab
        per_label[lab] = {"rows": int(k.sum()), "fast_pct": _pct(r["fast"][k]), "slow_pct": _pct(slow[k]),
                          "unknown_pct": _pct(r["unk"][k]), "unknown_before_pct": _pct(r["old_unk"][k])}
    return {
        "test_rows": int(len(te_i)), "library_patterns": int(len(m["lib"])),
        "in_library_pct": _pct(in_lib),
        "fast_pct": _pct(r["fast"]), "slow_pct": _pct(slow), "unknown_pct": _pct(r["unk"]),
        "unknown_before_pct": _pct(r["old_unk"]),
        "verification_failed_pct": _pct(in_lib & ~r["fast"]),
        "slow_accuracy_pct": round(100 * float((r["final"][slow] == yt[slow]).mean()), 1) if slow.any() else None,
        "fast_ms_per_window": round(fast_ms, 4), "slow_ms_per_window": round(slow_ms, 2),
        "per_label": per_label,
        "note": "מלאי ומודל מ-75% הישנים, בדיקה על 25% החדשים. 'מהיר' = הדפוס במלאי והכלל אישר — בלי מודל "
                "(ולכן התווית שלו תמיד זהה לכלל — הערך שלו הוא מהירות, לא דיוק). 'איטי' = RF + מרחק. "
                "'unknown לפני' = הכלל שהיה עד 2.10 (בלי מסלול מהיר, סף מרחק באחוזון 95).",
    }


# ---------------------------------------------------------------------------
# 9. בדיקת "העתקה של הכלל" (leakage) — feature אחד לבד מול התווית
# ---------------------------------------------------------------------------
def leakage_check(X, y, cat, feature_cols, flag_at=0.95):
    """לכל feature: עץ קטן (עומק 3) שמקבל רק אותו, בתוך הגלאי שלו, נבחן על דפוסים שלא ראה.
    F1 מעל flag_at = ה-feature כמעט "מכיל" את הכלל, והדיוק הגבוה של המודל בא ממנו.
    בסוף: המודל המלא עם ובלי ה-features המסומנים."""
    from sklearn.tree import DecisionTreeClassifier
    g = _groups(X)
    rows = []
    for d in sorted(cat.unique()):
        mask = (cat == d).to_numpy()
        yd = y[mask]
        if yd.nunique() < 2:
            continue
        Xd, gd = X[mask], g[mask]
        tr, te = next(GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=42).split(Xd, yd, gd))
        labs = sorted(set(yd.iloc[te]))
        for f in feature_cols:
            col = Xd[f]
            if col.nunique() <= 1:
                continue
            pred = DecisionTreeClassifier(max_depth=3, random_state=42).fit(col.iloc[tr].to_frame(), yd.iloc[tr]).predict(
                col.iloc[te].to_frame())
            rows.append({"detector": d, "feature": f,
                         "f1_macro_alone": round(float(f1_score(yd.iloc[te], pred, labels=labs, average="macro",
                                                                zero_division=0)), 4)})
    rows.sort(key=lambda r: -r["f1_macro_alone"])
    flagged = sorted({r["feature"] for r in rows if r["f1_macro_alone"] >= flag_at})

    def _f1(cols):
        vals, accs = [], []
        for tr, te in GroupShuffleSplit(n_splits=3, test_size=0.25, random_state=42).split(X, y, g):
            yt = y.iloc[te]
            pred = _rf().fit(X.iloc[tr][cols], y.iloc[tr]).predict(X.iloc[te][cols])
            labs = sorted(set(yt))
            vals.append(f1_score(yt, pred, labels=labs, average="macro", zero_division=0))
            accs.append(accuracy_score(yt, pred))
        return round(float(np.mean(vals)), 4), round(float(np.mean(accs)), 4)
    with_all = _f1(list(feature_cols))
    rest = [c for c in feature_cols if c not in flagged]
    without = _f1(rest) if flagged and rest else None
    return {"flag_at": flag_at, "features": rows[:25], "flagged": flagged,
            "f1_macro_all_features": with_all[0], "accuracy_all_features": with_all[1],
            "f1_macro_without_flagged": without[0] if without else None,
            "accuracy_without_flagged": without[1] if without else None,
            "note": "feature שלבד (עץ בעומק 3) כבר משחזר את התווית כמעט בלי טעויות — 'מעתיק' את הכלל. "
                    "אם המודל בלעדיהם יורד הרבה, חלק גדול מהדיוק הוא שחזור של הכלל ולא למידה."}


# ---------------------------------------------------------------------------
# 10. סף המרחק ל-unknown — טבלה אחת מתוך שני הניסויים
# ---------------------------------------------------------------------------
def threshold_table(out):
    """לכל סף: סוג תקיפה חדש -> unknown (רוצים גבוה), ומה שמוכר / תקין -> unknown (רוצים נמוך)."""
    lo = (out.get("leave_one_attack_out") or {}).get("results") or []
    gt = (out.get("ground_truth") or {}).get("threshold_sweep") or {}
    rows = []
    for p in sorted(mc.THRESHOLD_SWEEP):
        new_t = {r["held_out"]: r["unknown_by_threshold"].get(p) for r in lo if "unknown_by_threshold" in r}
        normal_t = [r["normal_unknown_by_threshold"].get(p) for r in lo if "normal_unknown_by_threshold" in r]
        vals = [v for v in new_t.values() if v is not None]
        rows.append({"percentile": p, "in_use": p == mc.CLUSTER_THRESHOLD_PERCENTILE,
                     "new_attack_unknown_pct": new_t,
                     "new_attack_unknown_avg_pct": round(float(np.mean(vals)), 1) if vals else None,
                     "unseen_normal_unknown_pct": round(float(np.mean([v for v in normal_t if v is not None])), 1)
                     if any(v is not None for v in normal_t) else None,
                     "gt_benign_unknown_pct": (gt.get(p) or {}).get("benign_unknown_pct"),
                     "gt_known_attacks_unknown_pct": (gt.get(p) or {}).get("known_attacks_unknown_pct")})
    return {"levels": rows, "in_use": mc.CLUSTER_THRESHOLD_PERCENTILE,
            "note": "סף המרחק (אחוזון של מרחקי האימון בכל קבוצה). 'סוג תקיפה חדש' — מהניסוי שמסתיר סוג שלם: "
                    "רוצים שיגיע ל-unknown. 'תקין שלא נראה' ו'מול האמת' — רוצים כמה שפחות unknown."}


def confidence_table(out):
    """כמו threshold_table, לסף הביטחון של RandomForest (0.4–0.8; 0.6 בשימוש)."""
    lo = (out.get("leave_one_attack_out") or {}).get("results") or []
    gt = (out.get("ground_truth") or {}).get("confidence_sweep") or {}
    rows = []
    for t in CONF_SWEEP:
        new_t = {r["held_out"]: r["unknown_by_confidence"].get(t) for r in lo if "unknown_by_confidence" in r}
        normal_t = [r["normal_unknown_by_confidence"].get(t) for r in lo if "normal_unknown_by_confidence" in r]
        vals = [v for v in new_t.values() if v is not None]
        nvals = [v for v in normal_t if v is not None]
        g = gt.get(t) or {}
        rows.append({"threshold": t, "in_use": t == mc.DEFAULT_UNKNOWN_THRESHOLD,
                     "new_attack_unknown_pct": new_t,
                     "new_attack_unknown_avg_pct": round(float(np.mean(vals)), 1) if vals else None,
                     "unseen_normal_unknown_pct": round(float(np.mean(nvals)), 1) if nvals else None,
                     "gt_benign_unknown_pct": g.get("benign_unknown_pct"),
                     "gt_benign_false_alarm_pct": g.get("benign_false_alarm_pct"),
                     "gt_known_attacks_unknown_pct": g.get("known_attacks_unknown_pct"),
                     "gt_known_attacks_detected_pct": g.get("known_attacks_detected_pct")})
    return {"levels": rows, "in_use": mc.DEFAULT_UNKNOWN_THRESHOLD,
            "note": "סף הביטחון של RandomForest: מתחתיו המודל 'לא בטוח' (unknown), כשהכלל לא זיהה תקיפה. "
                    "סף המרחק נשאר זה שבשימוש. רוצים: סוג חדש -> unknown גבוה, תקין ומוכר -> unknown נמוך."}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--datadir", default=str(BASE_DIR))
    ap.add_argument("--models", default=str(BASE_DIR / "models"))
    ap.add_argument("--ground-truth", default=str(BASE_DIR / "data" / "ground_truth.csv"))
    ap.add_argument("--quick", action="store_true", help="בלי k ו-class_weight (הכי איטיים)")
    args = ap.parse_args()
    t0 = time.time()

    manual = mc.load_manual_labels()
    merged = mc.load_datasets(args.datadir, manual_labels=manual)
    X, y, feature_cols = mc.build_feature_matrix(merged)
    const = [c for c in feature_cols if X[c].nunique(dropna=False) <= 1]   # כמו באימון: קבועים לא נכנסים
    X = X.drop(columns=const)
    feature_cols = [c for c in feature_cols if c not in const]
    small = [lab for lab, n in y.value_counts().items() if n < mc.MIN_CLASS_ROWS]
    keep = ~y.isin(small).to_numpy()
    merged, X, y = merged[keep].reset_index(drop=True), X[keep].reset_index(drop=True), y[keep].reset_index(drop=True)
    cat = merged["src_category"].reset_index(drop=True)
    print(f"{len(X)} שורות, {len(np.unique(_groups(X)))} דפוסים שונים, סוגים: {dict(y.value_counts())}")

    out = {"generated_at": time.strftime("%Y-%m-%d %H:%M:%S"), "rows": int(len(X)),
           "unique_patterns": int(len(np.unique(_groups(X)))), "labels": {k: int(v) for k, v in y.value_counts().items()}}
    steps = [("ground_truth", lambda: ground_truth(merged, X, y, Path(args.ground_truth))),
             ("leave_one_attack_out", lambda: leave_one_attack_out(X, y, merged["pattern_id"].to_numpy())),
             ("fast_path", lambda: fast_path(merged, X, y, cat)),
             ("threshold_sweep", lambda: threshold_sweep(X, y)),
             ("detector_inference", lambda: detector_inference(X, cat)),
             ("features", lambda: feature_table(merged, feature_cols, Path(args.models)))]
    if not args.quick:
        steps += [("leakage", lambda: leakage_check(X, y, cat, feature_cols)),
                  ("kmeans_k", lambda: kmeans_k(X, y)),
                  ("per_detector", lambda: per_detector_and_weights(X, y, cat))]
    for name, fn in steps:
        t = time.time()
        print(f"• {name} ...", flush=True)
        try:
            out[name] = fn()
        except Exception as e:   # ניסוי אחד שנכשל לא מפיל את השאר
            out[name] = {"error": f"{type(e).__name__}: {e}"}
            print(f"  [!] נכשל: {e}")
        print(f"  ({time.time() - t:.0f} שנ')")

    out["unknown_threshold"] = threshold_table(out)
    out["confidence_threshold"] = confidence_table(out)
    path = Path(args.models) / "experiments.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(out, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    tmp.replace(path)
    print(f"\nנשמר ב-{path} ({time.time() - t0:.0f} שנ'). מוצג בדשבורד, בלשונית 'ניסויים'.")

    fp = out.get("fast_path", {})
    if "fast_pct" in fp:
        print(f"\nמסלול מהיר: {fp['fast_pct']}% מהחלונות החדשים · איטי {fp['slow_pct']}% · unknown {fp['unknown_pct']}% "
              f"(לפני 2.10: {fp['unknown_before_pct']}%) · {fp['fast_ms_per_window']}ms מול {fp['slow_ms_per_window']}ms לחלון")
    lo = out.get("leave_one_attack_out", {}).get("results", [])
    if lo:
        print("\nסוג תקיפה שלא נראה באימון (unknown עכשיו / לפני):")
        for r in lo:
            print(f"  {r['held_out']:12s} unknown {r['unknown_either_pct']}% / {r['unknown_before_pct']}% · "
                  f"נבלע כתקין {r['called_normal_silently_pct']}% · unknown על תקין {r['false_alarm_on_unseen_normal_pct']}% "
                  f"/ {r['false_alarm_before_pct']}%")
    gt = out.get("ground_truth", {})
    if gt.get("available"):
        print("\nמול האמת (ground truth) — זוהה ע\"י: כללים / RF / המערכת · unknown עכשיו / לפני:")
        for r in gt["profiles"]:
            print(f"  {r['profile']:22s} {r['windows']:6d} חלונות · {r['rules_flagged_pct']}% / {r['rf_flagged_pct']}% / "
                  f"{r['system_flagged_pct']}% · unknown {r['unknown_pct']}% / {r['unknown_before_pct']}%")
        sm = gt["summary"]
        print(f"  סה\"כ: מתוך {sm['attack_windows']} חלונות תקיפה המערכת זיהתה {sm['system_detected_pct']}% "
              f"(בלי האיטיים: {sm['without_slow']['system_detected_pct']}%) · אזעקות שווא על רגיל "
              f"{sm['benign_false_alarm_pct']}% · unknown על רגיל {sm['benign_unknown_pct']}%")
        if sm.get("unknown_by_reason"):
            he = {"low_confidence": "המודל לא בטוח", "rule_model_disagree": "הכלל והמודל חלוקים",
                  "far_from_known": "תקין אבל רחוק", "uninspected_activity": "פעילות שהגלאים לא בודקים",
                  "repeated_login": "כניסה חוזרת"}
            print("  unknown לפי סיבה: " + " · ".join(f"{he.get(k, k)} {v}" for k, v in sm["unknown_by_reason"].items()))
        # המספרים "הנקיים": לאן הגיע כל חלון תקיפה, מה כל שיטה לבד, ומה המודל מוסיף מעבר לכללים
        bd = sm.get("attack_breakdown_pct") or {}
        if bd:
            print(f"  לאן הגיע כל חלון תקיפה: הסוג הנכון {bd.get('right_type')}% · סוג תקיפה אחר {bd.get('other_attack_type')}% "
                  f"· unknown {bd.get('unknown')}% · פוספס (נקרא תקין) {bd.get('missed')}%")
        print(f"  כל אחד לבד (זיהה תקיפה / הסוג הנכון): כללים {sm.get('rules_detected_pct')}% / {sm.get('rules_right_type_pct')}% · "
              f"RF {sm.get('rf_detected_pct')}% / {sm.get('rf_right_type_pct')}% · "
              f"המערכת {sm.get('system_detected_pct')}% / {sm.get('system_right_type_pct')}%")
        ma = sm.get("model_adds") or {}
        if ma:
            n = ma.get("rules_missed_windows") or 0
            pc = (lambda k: f"{round(100 * ma[k] / n, 1)}%") if n else (lambda k: "-")
            print(f"  מה המודל מוסיף מעבר לכללים: {n} חלונות תקיפה שהכללים פספסו -> המערכת זיהתה {ma.get('model_caught')} "
                  f"({pc('model_caught')}), unknown {ma.get('model_unknown')} ({pc('model_unknown')}) · "
                  f"ולהפך: {ma.get('rules_caught_system_did_not')} חלונות שהכללים זיהו והמערכת לא (unknown בגלל מחלוקת)")
    tt = out.get("unknown_threshold", {})
    if tt.get("levels"):
        print("\nסף המרחק ל-unknown (סוג חדש -> unknown: רוצים גבוה · תקין/מוכר -> unknown: רוצים נמוך):")
        for r in tt["levels"]:
            per = " ".join(f"{k[:5]} {v}%" for k, v in (r["new_attack_unknown_pct"] or {}).items())
            print(f"  {r['percentile']:>5}{' *' if r['in_use'] else '  '} סוג חדש: {r['new_attack_unknown_avg_pct']}% ({per}) · "
                  f"תקין חדש {r['unseen_normal_unknown_pct']}% · משתמש רגיל {r['gt_benign_unknown_pct']}% · "
                  f"תקיפות מוכרות {r['gt_known_attacks_unknown_pct']}%")
    ct = out.get("confidence_threshold", {})
    if ct.get("levels"):
        print("\nסף הביטחון של RandomForest (סוג חדש -> unknown: רוצים גבוה · תקין/מוכר -> unknown: רוצים נמוך):")
        for r in ct["levels"]:
            per = " ".join(f"{k[:5]} {v}%" for k, v in (r["new_attack_unknown_pct"] or {}).items())
            print(f"  {r['threshold']:>5}{' *' if r['in_use'] else '  '} סוג חדש: {r['new_attack_unknown_avg_pct']}% ({per}) · "
                  f"תקין חדש {r['unseen_normal_unknown_pct']}% · משתמש רגיל {r['gt_benign_unknown_pct']}% "
                  f"(אזעקת שווא {r['gt_benign_false_alarm_pct']}%) · תקיפות מוכרות: unknown "
                  f"{r['gt_known_attacks_unknown_pct']}%, זוהו {r['gt_known_attacks_detected_pct']}%")
    lk = out.get("leakage", {})
    if lk.get("features"):
        print(f"\nfeatures שלבד משחזרים את התווית (F1 ≥ {lk['flag_at']}): {', '.join(lk['flagged']) or 'אין'}")
        print(f"  המודל עם כולם: F1 {lk['f1_macro_all_features']} · בלעדיהם: {lk['f1_macro_without_flagged']}")


if __name__ == "__main__":
    main()
