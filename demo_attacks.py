#!/usr/bin/env python3
"""
demo_attacks.py — הדגמה מסודרת לסרטון / להצגה.

מריץ כל סוג תקיפה פעם אחת, לפי הסדר, כל אחד מכתובת IP משלו (127.0.0.50-57),
עם הפסקה ביניהם כדי שיהיה זמן לראות אותו מופיע בדשבורד:
    1. משתמש רגיל (normal)          4. DDoS מ-3 כתובות במקביל (בוטנט)
    2. Brute-Force                  5. Malware (הורדה והרצה אחרי כניסה)
    3. Port Scan                    6. דפוס חריג (מועמד ל-unknown)

דורש: Cowrie + auto_retrain.py + הדשבורד רצים. אין צורך לעצור אותם.
שימוש:
    python3 demo_attacks.py              # הפסקה של 25 שניות בין שלב לשלב
    python3 demo_attacks.py --pause 40   # יותר זמן להסביר בכל שלב
    python3 demo_attacks.py --only 5     # רק שלב אחד
"""

import argparse
import threading
import time

import overnight_diverse_run as gen

STEPS = [
    ("משתמש רגיל נכנס ומריץ פקודות רגילות", "127.0.0.50",
     lambda ip: gen.session_benign(ip),
     "Live Feed: חיבור + כניסה מוצלחת + פקודות (ls / whoami). בטבלאות: normal."),
    ("Brute-Force — עשרות ניסיונות סיסמה ברצף", "127.0.0.51",
     lambda ip: gen.session_brute_force_fast(ip),
     "Live Feed: עשרות ניסיונות התחברות ברצף מאותה כתובת — רובם 🟢 'מצליחים', כי Cowrie מכניס בכוונה "
     "כדי לראות מה התוקף עושה. אחרי ~20 שניות: Brute-Force בגרף ובשעה האחרונה."),
    ("Port Scan — חיבורים מהירים לפורטים של השרת", "127.0.0.52",
     lambda ip: gen.session_port_scan_fast(ip),
     "Live Feed: 🔵 הרבה חיבורים חדשים בלי כניסה. בטבלאות: Port Scan."),
    ("DDoS — 3 כתובות תוקפות באותו זמן (בוטנט)", "127.0.0.53,127.0.0.54,127.0.0.55",
     None,
     "Live Feed: 3 כתובות במקביל. בטבלאות: DDoS / Botnet (גם sync_score עולה — תיאום בין כתובות)."),
    ("Malware — נכנס, מוריד קובץ ומנסה להריץ אותו", "127.0.0.56",
     lambda ip: gen.session_malware(ip),
     "Live Feed: ⌨️ פקודות wget / chmod / sudo. בטבלאות: IP חשוד / Malware."),
    ("דפוס חריג — שילוב לא שגרתי של סריקה, ניסיונות כניסה וחיבורים שנופלים", "127.0.0.57",
     None,
     "אם המודל לא בטוח — יופיע ב'לא מזוהים', ואפשר לתייג אותו שם ידנית."),
]


def run_ddos(ips):
    threads = [threading.Thread(target=gen.session_ddos_burst, args=(ip,)) for ip in ips]
    for t in threads:
        t.start()
    for t in threads:
        t.join()


def run_odd(ip):
    gen.session_anomalous_drop(ip)
    gen.session_telnet_attempt(ip)
    gen.session_port_scan_slow(ip)
    gen.session_multi_stage(ip)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--pause", type=int, default=25, help="שניות בין שלב לשלב")
    parser.add_argument("--only", type=int, choices=range(1, len(STEPS) + 1), help="להריץ רק שלב אחד")
    args = parser.parse_args()

    if not gen.check_cowrie_reachable():
        print("!!! Cowrie לא מגיב על 127.0.0.1:2222 — הפעל אותו קודם.")
        return

    for i, (title, ips, fn, look_for) in enumerate(STEPS, start=1):
        if args.only and i != args.only:
            continue
        print(f"\n=== שלב {i}/{len(STEPS)}: {title} ===")
        print(f"    מקור: {ips}")
        started = time.time()
        if i == 4:
            run_ddos(ips.split(","))
        elif i == 6:
            run_odd(ips)
        else:
            fn(ips)
        print(f"    הסתיים אחרי {time.time() - started:.0f} שניות.")
        print(f"    מה רואים בדשבורד: {look_for}")
        if not args.only and i < len(STEPS):
            print(f"    ממתין {args.pause} שניות...")
            time.sleep(args.pause)
    print("\n=== סוף ההדגמה ===")


if __name__ == "__main__":
    main()
