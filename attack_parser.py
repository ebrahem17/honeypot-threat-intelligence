#!/usr/bin/env python3
"""
attack_parser.py
"""

import argparse
import bisect
import csv
import json
import sys
from collections import defaultdict

import cowrie_clock
import enrichment
import packet_capture

COMMON_PASSWORDS = {
    "123456", "password", "admin", "root", "12345678",
    "qwerty", "letmein", "welcome", "admin123", "toor",
    "111111", "123123", "1234", "12345", "guest",
    # סיסמאות נפוצות מאוד ברשימות אמיתיות (כלי התקיפה בניסוי משתמש בחלק מהן).
    # במערכת אמיתית — רשימה גדולה (אלפי סיסמאות, למשל רשימות דליפה ידועות).
    "P@ssw0rd", "changeme", "welcome1", "pass", "1q2w3e4r", "abc123",
}

WINDOW_SECONDS = 10
BRUTE_FORCE_MIN_ATTEMPTS = 4  # ניסיונות התחברות (נכשלו + הצליחו) בחלון אחד
# Brute-Force איטי: ניסיון כל כמה שניות במקום 10 בשנייה — בחלון אחד יש 1–3 ניסיונות, והכלל
# למעלה פספס כמעט את כולם (ground truth: 7%). ב-Cowrie רוב הניסיונות ל-root *מצליחים*, ולכן לא סופרים
# כישלונות אלא את מה שמאפיין ניחוש: אותו IP ניסה בשעה האחרונה לפחות 10 פעמים סיסמאות מתוך מילון
# הסיסמאות הנפוצות, ולפחות 5 מהן שונות — והחלון הזה הוא עוד ניסיון כזה.
#   משתמש רגיל נכנס עם הסיסמה שלו (לא מהמילון) -> לא נספר.
#   בוט שנכנס שוב ושוב עם אותה סיסמה שעובדת (root/admin, מאות פעמים ביום) -> סיסמה אחת -> לא ניחוש.
# בדיקה מול ground truth: 1,638 מתוך 1,667 חלונות; אזעקות שווא על רגיל 14 מתוך 1,054 (לפני: 11).
SLOW_BF_HORIZON_SECONDS = 3600
SLOW_BF_MIN_ATTEMPTS = 10
SLOW_BF_MIN_DISTINCT = 5

_dict_attempts = defaultdict(list)   # ip -> [(זמן בשעון הפרויקט, סיסמה)] — רק סיסמאות מהמילון, ממוין
_recorded = set()                    # (ip, window) שכבר נספרו — חלון לא נספר פעמיים


def record_attempts(ip, window, attempts):
    """attempts = [(זמן, סיסמה)] של חלון אחד. נשמרים רק ניסיונות עם סיסמה מהמילון (פעם אחת לכל חלון)."""
    if (ip, window) in _recorded:
        return
    _recorded.add((ip, window))
    lst = _dict_attempts[ip]
    for t, pw in attempts:
        if pw in COMMON_PASSWORDS:
            bisect.insort(lst, (float(t), str(pw)))
    keep_from = (window + 1) * WINDOW_SECONDS - 2 * SLOW_BF_HORIZON_SECONDS
    if lst and lst[0][0] < keep_from:
        del lst[:bisect.bisect_left(lst, (keep_from, ""))]
    if len(_recorded) > 200_000:
        _recorded.clear()


# כניסה חוזרת: בוט שנכנס בהצלחה שוב ושוב עם אותו שם משתמש וסיסמה (בלוגים האמיתיים: root/admin,
# מאות פעמים ביום). בחלון של 10 שנ' זה נראה כמו משתמש רגיל שנכנס פעם אחת — אבל זה לא אחד מ-4 הסוגים,
# ולכן חלון כזה (כשאף גלאי לא זיהה בו תקיפה) הולך ל-unknown. לא תווית ולא feature: לא נכנס לאימון.
# בדיקה מול ground truth: 20+ בשעה = חלון אחד של משתמש רגיל מתוך 476 עם כניסה מוצלחת.
REPEATED_LOGIN_MIN = 20

_success_times = defaultdict(list)   # (ip, "user:password") -> זמני כניסות מוצלחות, ממוין
_success_recorded = set()
_repeated_windows = set()            # (ip, window) שבהם הייתה כניסה חוזרת


def record_successes(ip, window, successes):
    """successes = [(זמן, "user:password")] של חלון אחד. מחזיר True אם יש בחלון כניסה חוזרת."""
    if (ip, window) not in _success_recorded:
        _success_recorded.add((ip, window))
        keep_from = (window + 1) * WINDOW_SECONDS - 2 * SLOW_BF_HORIZON_SECONDS
        for t, cred in successes:
            lst = _success_times[(ip, cred)]
            bisect.insort(lst, float(t))
            if lst[0] < keep_from:
                del lst[:bisect.bisect_left(lst, keep_from)]
        end = (window + 1) * WINDOW_SECONDS
        for cred in {c for _t, c in successes}:
            lst = _success_times[(ip, cred)]
            if bisect.bisect_left(lst, end) - bisect.bisect_left(lst, end - SLOW_BF_HORIZON_SECONDS) >= REPEATED_LOGIN_MIN:
                _repeated_windows.add((ip, window))
                break
        if len(_success_recorded) > 200_000:
            _success_recorded.clear()       # (הדגלים עצמם נשמרים — replay שואל עליהם אחרי שכל החלונות נרשמו)
        if len(_repeated_windows) > 1_000_000:
            _repeated_windows.clear()
    return (ip, window) in _repeated_windows


def is_repeated_login(ip, window):
    return (ip, window) in _repeated_windows


def dict_attempts_last_hour(ip, window):
    """(כמה ניסיונות עם סיסמה מהמילון, כמה סיסמאות שונות) מה-IP בשעה שמסתיימת בסוף החלון."""
    lst = _dict_attempts.get(ip) or []
    end = (window + 1) * WINDOW_SECONDS
    sel = lst[bisect.bisect_left(lst, (end - SLOW_BF_HORIZON_SECONDS, "")):bisect.bisect_left(lst, (end, ""))]
    return len(sel), len({pw for _t, pw in sel})


RELEVANT_EVENTS = {
    "cowrie.login.failed",
    "cowrie.login.success",
    "cowrie.session.connect",
    "cowrie.session.closed",
}


def _to_epoch(ts):
    """timestamp של Cowrie -> "שעון הפרויקט" (ראה cowrie_clock.py: לא קופץ במעבר לשעון חורף)."""
    return cowrie_clock.ts_to_clock(ts, remember=False)   # רק הקריאה לפי הסדר (event_clock) מעדכנת את הרמז


def event_time(e):
    """זמן אירוע בשעון הפרויקט — בדיוק כמו cowrie_clock.event_clock (שממנו נגזר מספר החלון), בלי לשנות
    את הרמז לשעה הכפולה."""
    true = e.get("epoch")
    if isinstance(true, (int, float)) and true > 0:
        return (true / 1000.0 if true > 1e11 else float(true)) + cowrie_clock.OFFSET
    return _to_epoch(e["timestamp"])


def parse_events(json_path):
    events = []
    with open(json_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            if ev.get("eventid") in RELEVANT_EVENTS:
                events.append(ev)
    return events


def bucket_by_ip_and_window(events):
    buckets = defaultdict(list)
    for ev in events:
        ts = ev.get("timestamp")
        if ts is None:
            continue
        try:
            epoch = cowrie_clock.event_clock(ev)   # לפי סדר הלוג (מעדכן את הרמז לשעה הכפולה)
        except Exception:
            continue
        window = int(epoch // WINDOW_SECONDS)
        key = (ev.get("src_ip", "unknown"), window)
        buckets[key].append(ev)
    return buckets


def compute_features(ip, window_events, window_key, net_stats):
    login_events = [e for e in window_events if e["eventid"] in ("cowrie.login.failed", "cowrie.login.success")]
    failed = [e for e in login_events if e["eventid"] == "cowrie.login.failed"]
    success = [e for e in login_events if e["eventid"] == "cowrie.login.success"]
    all_ev = sorted(login_events, key=lambda e: e.get("timestamp", 0))

    usernames = {e.get("username", "") for e in login_events}
    passwords = [e.get("password", "") for e in login_events]
    unique_passwords = set(passwords)

    dict_hits = sum(1 for p in passwords if p in COMMON_PASSWORDS)
    dict_ratio = dict_hits / len(passwords) if passwords else 0.0

    if len(all_ev) >= 2:
        t0 = _to_epoch(all_ev[0]["timestamp"])
        t1 = _to_epoch(all_ev[-1]["timestamp"])
        duration = max(t1 - t0, 1)
    else:
        duration = WINDOW_SECONDS
    login_rate = len(login_events) / duration

    gaps = []
    for i in range(1, len(all_ev)):
        try:
            gaps.append(_to_epoch(all_ev[i]["timestamp"]) - _to_epoch(all_ev[i - 1]["timestamp"]))
        except Exception:
            continue
    # ניסיון אחד בחלון: אין "זמן בין ניסיונות" — מסמנים כאורך החלון (הכי פחות דומה
    # לתקיפה), ולא 0 (שזה בדיוק הערך של התקיפה המהירה ביותר).
    avg_gap = sum(gaps) / len(gaps) if gaps else float(WINDOW_SECONDS)

    connects = [e for e in window_events if e["eventid"] == "cowrie.session.connect"]
    closed = [e for e in window_events if e["eventid"] == "cowrie.session.closed"]
    simultaneous_connections = max(len(connects) - len(closed), 0)

    net = net_stats.get(window_key, {})
    has_capture = bool(net)
    bytes_in = net.get("bytes_transferred", 0)

    is_known_bad_ip = enrichment.is_blacklisted(ip)

    window = window_key[1] if isinstance(window_key, tuple) and len(window_key) == 2 else None
    slow_guessing = 0
    if isinstance(window, int):
        attempts = []
        for e in login_events:
            try:
                attempts.append((event_time(e), str(e.get("password", ""))))
            except Exception:
                continue
        record_attempts(ip, window, attempts)
        successes = []
        for e in success:
            try:
                successes.append((event_time(e), f"{e.get('username', '')}:{e.get('password', '')}"))
            except Exception:
                continue
        record_successes(ip, window, successes)
        if any(pw in COMMON_PASSWORDS for _t, pw in attempts):
            n, distinct = dict_attempts_last_hour(ip, window)
            slow_guessing = int(n >= SLOW_BF_MIN_ATTEMPTS and distinct >= SLOW_BF_MIN_DISTINCT)

    # Brute-Force = 4+ ניסיונות התחברות (שנכשלו או שהצליחו) מאותו IP בחלון אחד.
    # סופרים גם ניסיונות שהצליחו: Cowrie מקבל בכוונה כמעט כל סיסמה ל-root, כדי לראות מה התוקף
    # עושה אחרי שנכנס, ולכן ספירה של ניסיונות שנכשלו בלבד מפספסת את רוב מתקפות ה-Brute-Force.
    label = "brute_force" if len(login_events) >= BRUTE_FORCE_MIN_ATTEMPTS or slow_guessing else "normal"

    return {
        "src_ip": ip,
        "failed_logins_count": len(failed),
        "successful_logins_count": len(success),
        "unique_usernames_count": len(usernames),
        "unique_passwords_count": len(unique_passwords),
        "login_rate_per_sec": round(login_rate, 3),
        "dict_word_ratio": round(dict_ratio, 3),
        "avg_time_between_attempts": round(avg_gap, 3),
        "bytes_in": bytes_in,
        "bytes_out": "N/A",
        "simultaneous_connections": simultaneous_connections,
        "is_known_bad_ip": is_known_bad_ip,
        "has_network_capture": int(has_capture),
        "slow_guessing_last_hour": slow_guessing,   # Brute-Force איטי — ראה SLOW_BF_*
        # איזה חלק מהניסיונות נכשל. המודל לא רואה את מספר הניסיונות (זה הכלל עצמו — leakage),
        # ובלי זה הוא גם לא ידע אם הכניסה הצליחה: בוטים אמיתיים שנכנסים שוב ושוב עם אותה סיסמה
        # שעובדת (root/admin, מאות פעמים ביום) נראו לו כמו ניחוש סיסמאות איטי.
        "failed_ratio": round(len(failed) / len(login_events), 3) if login_events else 0.0,
        "label": label,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("json_path")
    parser.add_argument("--pcap")
    parser.add_argument("--outdir", default=".")
    args = parser.parse_args()

    events = parse_events(args.json_path)
    print(f"נטען {len(events)} אירועים רלוונטיים מתוך {args.json_path}")
    if not events:
        print("לא נמצאו אירועים.")
        sys.exit(0)

    net_stats = {}
    if args.pcap:
        net_stats = packet_capture.extract_network_stats(args.pcap)
    else:
        print("לא סופק --pcap: bytes_in יחושב כ-0.")

    buckets = bucket_by_ip_and_window(events)
    rows = [
        compute_features(ip, evs, (ip, window), net_stats)
        for (ip, window), evs in sorted(buckets.items(), key=lambda kv: kv[0][1])   # לפי הזמן (Brute-Force איטי)
        if any(e["eventid"] in ("cowrie.login.failed", "cowrie.login.success") for e in evs)
    ]

    out_path = f"{args.outdir}/brute_force_dataset.csv"
    if rows:
        with open(out_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            writer.writeheader()
            writer.writerows(rows)
        print(f"נכתבו {len(rows)} שורות ל-{out_path}")
    else:
        print("לא נמצאו אירועי login.")


if __name__ == "__main__":
    main()
