#!/usr/bin/env python3
"""
label_sample.py — דיוק אמיתי על תקיפות מהאינטרנט: מדגם שאדם מתייג, מול החלטת המערכת.

ה-F1 בדשבורד נמדד מול התוויות של הכללים (weak supervision), ו-ground truth נמדד על תקיפות שהרצנו
בעצמנו. כאן בודקים את השאלה השלישית: על תקיפות אמיתיות שלא הכרנו (CyberLab), כמה המערכת צדקה?

שלב 1 — מדגם לתיוג (אחרי replay_external.py, שכותב external_replay/<יום>/windows.csv):
    python3 label_sample.py export              # 200 חלונות -> data/label_sample.csv
    python3 label_sample.py export --n 300

    המדגם מחולק שווה בין מה שהמערכת החליטה (תקין / unknown / כל סוג תקיפה), כדי שיהיו מספיק
    חלונות מכל סוג — ולכל שורה יש weight (כמה חלונות היא "מייצגת"), כדי שהסיכום הכללי לא יוטה.
    ההחלטה של המערכת (system / rules / reasons) נמצאת בעמודות האחרונות. לתייג לפי הראיות (חיבורים,
    ניסיונות כניסה, סיסמאות, פקודות) בלי להסתכל עליהן — כדי לא להיות מושפע.

שלב 2 — לפתוח את data/label_sample.csv (Excel) ולמלא את העמודה my_label בכל שורה:
    normal / brute_force / ddos / port_scan / malicious / other_attack / unsure

שלב 3 — הציון:
    python3 label_sample.py score               # -> מודפס + data/label_sample_score.json

לא נוגע בנתוני האימון, במודל או בדשבורד.
"""

import argparse
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

BASE_DIR = Path(__file__).resolve().parent
EXTERNAL_DIR = BASE_DIR / "external_replay"
SAMPLE_PATH = BASE_DIR / "data" / "label_sample.csv"
SCORE_PATH = BASE_DIR / "data" / "label_sample_score.json"
LABELS = ["normal", "brute_force", "ddos", "port_scan", "malicious", "other_attack", "unsure"]
ATTACKS = {"brute_force", "ddos", "port_scan", "malicious", "other_attack"}
COLUMNS = ["sample_id", "day", "ip", "time_utc", "connects", "login_attempts", "logins_ok", "distinct_passwords",
           "example_logins", "proxy_requests", "commands_n", "commands", "activity", "mitre",
           "my_label", "system", "rules", "reasons", "stratum", "weight", "window"]


def _stratum(system):
    s = str(system)
    if s in ("normal", "unknown"):
        return s
    return s.split("+")[0] if s else "normal"   # סוג התקיפה הראשון (חלון עם שני סוגים נספר בראשון)


def load_windows():
    frames = []
    for path in sorted(EXTERNAL_DIR.glob("*/windows.csv")):
        try:
            df = pd.read_csv(path, dtype=str, on_bad_lines="skip")
        except Exception:
            continue
        if not df.empty:
            frames.append(df)
    if not frames:
        return pd.DataFrame()
    df = pd.concat(frames, ignore_index=True, sort=False).fillna("")
    df["stratum"] = df["system"].map(_stratum)
    return df


def export(n, seed, force):
    if SAMPLE_PATH.exists() and not force:
        try:
            old = pd.read_csv(SAMPLE_PATH, dtype=str).fillna("")
            if (old.get("my_label", pd.Series(dtype=str)).str.strip() != "").any():
                print(f"[!] {SAMPLE_PATH} כבר קיים ויש בו תיוגים — לא דורס. (להתחיל מחדש: --force)")
                sys.exit(1)
        except Exception:
            pass
    df = load_windows()
    if df.empty:
        print("[!] אין external_replay/*/windows.csv — להריץ קודם replay_external.py על קבצי CyberLab.")
        sys.exit(1)
    rng = np.random.default_rng(seed)
    sizes = df["stratum"].value_counts()
    per = max(1, n // len(sizes))
    parts = []
    for st, total in sizes.items():
        take = min(per, int(total))
        idx = rng.choice(df.index[df["stratum"] == st].to_numpy(), size=take, replace=False)
        part = df.loc[idx].copy()
        part["weight"] = round(total / take, 4)   # כמה חלונות בסך הכל כל שורה במדגם מייצגת
        parts.append(part)
    out = pd.concat(parts).sample(frac=1.0, random_state=seed).reset_index(drop=True)   # ערבוב: לא לפי סוג
    out["sample_id"] = range(1, len(out) + 1)
    out["my_label"] = ""
    for c in COLUMNS:
        if c not in out.columns:
            out[c] = ""
    SAMPLE_PATH.parent.mkdir(parents=True, exist_ok=True)
    out[COLUMNS].to_csv(SAMPLE_PATH, index=False, encoding="utf-8-sig")   # utf-8-sig: עברית נפתחת נכון ב-Excel
    print(f"נכתבו {len(out)} חלונות ל-{SAMPLE_PATH}")
    print("  לפי מה שהמערכת החליטה (במדגם / בסך הכל): " +
          " · ".join(f"{st} {min(per, int(t))}/{int(t):,}" for st, t in sizes.items()))
    print("  למלא את העמודה my_label בכל שורה: " + " / ".join(LABELS))
    print("  לתייג לפי הראיות (חיבורים, כניסות, סיסמאות, פקודות) — בלי להסתכל על העמודות system / rules.")


def _system_is_attack(s):
    return any(p in ATTACKS for p in str(s).split("+"))


def score():
    try:
        df = pd.read_csv(SAMPLE_PATH, dtype=str).fillna("")
    except OSError:
        print(f"[!] אין {SAMPLE_PATH} — להריץ קודם: python3 label_sample.py export")
        sys.exit(1)
    df["my_label"] = df["my_label"].str.strip().str.lower()
    bad = df[(df["my_label"] != "") & ~df["my_label"].isin(LABELS)]
    if not bad.empty:
        print(f"[!] תוויות לא מוכרות בשורות {', '.join(bad['sample_id'].head(10))}: "
              f"{', '.join(sorted(set(bad['my_label'])))} — מותר: {' / '.join(LABELS)}")
    lab = df[df["my_label"].isin(LABELS) & (df["my_label"] != "unsure")].copy()
    if lab.empty:
        print("[!] עוד אין שורות מתויגות (העמודה my_label ריקה).")
        sys.exit(1)
    lab["w"] = pd.to_numeric(lab["weight"], errors="coerce").fillna(1.0)
    lab["human_attack"] = lab["my_label"].isin(ATTACKS)
    lab["sys_attack"] = lab["system"].map(_system_is_attack)
    lab["sys_unknown"] = lab["system"] == "unknown"
    lab["right_type"] = [m in str(s).split("+") for m, s in zip(lab["my_label"], lab["system"])]

    def wpct(mask, within):
        w = lab.loc[within, "w"]
        return round(100 * float(lab.loc[within & mask, "w"].sum() / w.sum()), 1) if w.sum() else None

    att, ben = lab["human_attack"], ~lab["human_attack"]
    overall = {
        "labeled": int(len(lab)), "unsure_or_empty": int(len(df) - len(lab)),
        "human_attack_windows": int(att.sum()), "human_normal_windows": int(ben.sum()),
        # מתוך החלונות שאדם אמר "תקיפה" (משוקלל לפי כמה חלונות כל שורה מייצגת):
        "attacks_detected_pct": wpct(lab["sys_attack"], att),
        "attacks_right_type_pct": wpct(lab["right_type"], att),
        "attacks_to_unknown_pct": wpct(lab["sys_unknown"], att),
        "attacks_missed_pct": wpct(~lab["sys_attack"] & ~lab["sys_unknown"], att),
        # מתוך החלונות שאדם אמר "תקין":
        "normal_false_alarm_pct": wpct(lab["sys_attack"], ben),
        "normal_to_unknown_pct": wpct(lab["sys_unknown"], ben),
    }
    # לכל החלטה של המערכת: מה אדם אמר (לא צריך משקל — כל השורות באותה קבוצה שוות משקל)
    by_system = {}
    for st, g in lab.groupby("stratum"):
        dist = g["my_label"].value_counts()
        entry = {"labeled": int(len(g)), "human_said": {k: int(v) for k, v in dist.items()}}
        if st == "normal":
            entry["correct_pct"] = round(100 * float((g["my_label"] == "normal").mean()), 1)
        elif st != "unknown":
            entry["precision_pct"] = round(100 * float(g["right_type"].mean()), 1)       # אמרה X — וזה באמת X
            entry["any_attack_pct"] = round(100 * float(g["human_attack"].mean()), 1)   # אמרה תקיפה — וזו באמת תקיפה
        else:
            entry["really_attack_pct"] = round(100 * float(g["human_attack"].mean()), 1)
        by_system[st] = entry
    result = {"overall": overall, "by_system_decision": by_system,
              "note": "מדגם מחלונות CyberLab (לוגים אמיתיים), מתויג ע\"י אדם. האחוזים הכלליים משוקללים לפי "
                      "גודל כל קבוצה (weight), כי המדגם נלקח שווה מכל סוג החלטה."}
    SCORE_PATH.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")

    o = overall
    print(f"תויגו {o['labeled']} חלונות ({o['human_attack_windows']} תקיפה, {o['human_normal_windows']} תקין) · "
          f"לא תויגו / unsure: {o['unsure_or_empty']}")
    print(f"  מתוך התקיפות (לפי האדם): המערכת זיהתה {o['attacks_detected_pct']}% · הסוג הנכון {o['attacks_right_type_pct']}% "
          f"· unknown {o['attacks_to_unknown_pct']}% · פוספס (נקרא תקין) {o['attacks_missed_pct']}%")
    print(f"  מתוך התקינים (לפי האדם): אזעקת שווא {o['normal_false_alarm_pct']}% · unknown {o['normal_to_unknown_pct']}%")
    print("  לפי מה שהמערכת החליטה:")
    for st, e in by_system.items():
        extra = (f"נכון {e['correct_pct']}%" if "correct_pct" in e else
                 f"באמת תקיפה {e['really_attack_pct']}%" if "really_attack_pct" in e else
                 f"הסוג נכון {e['precision_pct']}% · באמת תקיפה {e['any_attack_pct']}%")
        print(f"    {st:12s} {e['labeled']:4d} שורות · {extra} · אדם אמר: {e['human_said']}")
    print(f"\nנשמר ב-{SCORE_PATH}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("export", help="מדגם לתיוג -> data/label_sample.csv")
    e.add_argument("--n", type=int, default=200)
    e.add_argument("--seed", type=int, default=7)
    e.add_argument("--force", action="store_true", help="לדרוס קובץ שכבר יש בו תיוגים")
    sub.add_parser("score", help="הציון מול התיוג -> data/label_sample_score.json")
    args = ap.parse_args()
    if args.cmd == "export":
        export(args.n, args.seed, args.force)
    else:
        score()


if __name__ == "__main__":
    main()
