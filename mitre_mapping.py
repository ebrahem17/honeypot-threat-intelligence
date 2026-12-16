#!/usr/bin/env python3
"""
mitre_mapping.py
מיפוי של מה שהתוקף עשה בפועל (אירועי Cowrie: פקודות, הורדות, ניסיונות כניסה,
חיבורים) לטכניקות של MITRE ATT&CK — הרשימה העולמית של טכניקות תקיפה
(https://attack.mitre.org). כך האנליסט מקבל הצעה "על מה זה דומה" גם כשהוא לא
מכיר את סוג התקיפה, יחד עם הראיה (הפקודה עצמה).

עובד בלי אינטרנט ובלי מפתחות: טבלה קבועה של כ-20 טכניקות נפוצות מול
honeypot של SSH/Telnet. טכניקה שלא בטבלה לא תוצע.

שימוש:
    from mitre_mapping import suggest_techniques, summarize
    techs = suggest_techniques(events)          # רשימת dict-ים
    text_he, slug, existing = summarize([t["id"] for t in techs])
"""

import re

# (מזהה, שם באנגלית, שם בעברית, ביטוי רגולרי על פקודות)
# הביטויים מחפשים את שם הפקודה רק במקום של פקודה (תחילת שורה, אחרי ; & | או אחרי sudo/nohup),
# כדי ש-"which wget", "cd ./tmp" או "curl --version" לא ייחשבו תקיפה. ושמות/מזהים לפי ATT&CK Enterprise.
_CMD = r"(?:^|[;&|`(]\s*|\$\(\s*|\bsudo\s+(?:-\S+\s+)*|\bnohup\s+)"

COMMAND_TECHNIQUES = [
    ("T1105", "Ingress Tool Transfer", "הורדת כלי תקיפה",
     _CMD + r"(wget|curl)\b[^;&|]*(\w+://|\s-[oO]\s)|" + _CMD + r"(tftp|ftpget)\b|" + _CMD + r"scp\b[^;&|]*:"),
    ("T1059.004", "Unix Shell", "הרצת סקריפט / קובץ",
     r"\|\s*(ba)?sh\b|" + _CMD + r"(ba)?sh\s+(-c\b|\S+\.sh\b)|" + _CMD + r"\./\S+"),
    ("T1222.002", "Linux and Mac File and Directory Permissions Modification", "שינוי הרשאות קובץ",
     _CMD + r"(chmod|chown|chattr)\b"),
    ("T1548.003", "Sudo and Sudo Caching", "העלאת הרשאות (sudo)",
     r"(^|[;&|`(]\s*)sudo\b"),
    ("T1548", "Abuse Elevation Control Mechanism", "העלאת הרשאות (su)",
     r"(^|[;&|]\s*)su(\s|$)"),
    ("T1003.008", "/etc/passwd and /etc/shadow", "גניבת סיסמאות מוצפנות (shadow)",
     r"/etc/shadow|" + _CMD + r"unshadow\b"),
    ("T1087.001", "Local Account Discovery", "רשימת המשתמשים במערכת",
     r"/etc/passwd|" + _CMD + r"getent\s+passwd"),
    ("T1082", "System Information Discovery", "איסוף מידע על המערכת",
     _CMD + r"(uname|lscpu|hostnamectl|nproc)\b|/proc/(cpuinfo|meminfo|version)|" + _CMD + r"free(\s|$)"),
    ("T1033", "System Owner/User Discovery", "בדיקת משתמש נוכחי",
     _CMD + r"(whoami|id|who|last)(\s|$)"),
    ("T1057", "Process Discovery", "בדיקת תהליכים רצים",
     _CMD + r"(ps|top|htop|pgrep)(\s|$)"),
    ("T1016", "System Network Configuration Discovery", "בדיקת הגדרות רשת",
     _CMD + r"(ifconfig|netstat|route|arp|ss)(\s|$)|" + _CMD + r"ip\s+(a|addr|r|route)\b"),
    ("T1083", "File and Directory Discovery", "סיור בקבצים ותיקיות",
     _CMD + r"(ls|find|locate|tree)(\s|$)"),
    ("T1053.003", "Cron", "השתלה קבועה (cron)",
     _CMD + r"crontab\b|/etc/cron"),
    ("T1098.004", "SSH Authorized Keys", "השתלת מפתח SSH",
     r"(>>?|\btee\b(\s+-a)?)\s*\S*authorized_keys"),
    ("T1136.001", "Local Account", "יצירת משתמש חדש",
     _CMD + r"(useradd|adduser)\b"),
    ("T1552.003", "Bash History", "קריאת היסטוריית פקודות (סיסמאות)",
     _CMD + r"(cat|less|more|head|tail|grep)\b[^;&|]*\.bash_history"),
    ("T1070.003", "Clear Command History", "מחיקת עקבות (history)",
     r"history\s+-c|unset\s+HISTFILE|HISTSIZE=0|" + _CMD + r"rm\b[^;&|]*\.bash_history|>\s*\S*\.bash_history"),
    ("T1562.004", "Disable or Modify System Firewall", "נטרול חומת אש",
     r"iptables\s+-F|ufw\s+disable|(systemctl|service)\s+(stop|disable)\s+\S*(firewall|ufw|iptables)"),
    ("T1562.001", "Disable or Modify Tools", "נטרול כלי הגנה",
     r"setenforce\s+0|(systemctl|service)\s+(stop|disable)\s+\S*(apparmor|auditd|selinux)"),
    ("T1496", "Resource Hijacking", "כריית מטבעות (גניבת משאבים)",
     r"xmrig|minerd|cpuminer|stratum\+tcp|monero|\bxmr\b"),
    ("T1489", "Service Stop", "עצירת שירותים",
     _CMD + r"(systemctl|service)\s+stop\b|" + _CMD + r"(killall|pkill)\b"),
]
_COMPILED = [(tid, en, he, re.compile(rx, re.IGNORECASE)) for tid, en, he, rx in COMMAND_TECHNIQUES]

# טכניקות שמזוהות מכמויות, לא מפקודות
COUNT_TECHNIQUES = {
    "T1110": ("Brute Force", "ניחוש סיסמאות (Brute Force)"),
    "T1110.003": ("Password Spraying", "ריסוס סיסמאות (הרבה משתמשים)"),
    "T1046": ("Network Service Discovery", "סריקת שירותים / פורטים"),
    "T1499": ("Endpoint Denial of Service", "הצפה (DoS)"),
}

NAMES = {tid: (en, he) for tid, en, he, _ in COMMAND_TECHNIQUES}
NAMES.update(COUNT_TECHNIQUES)
NAMES["T1105"] = ("Ingress Tool Transfer", "הורדת כלי תקיפה")
NAMES["T1090"] = ("Proxy", "שימוש בשרת כממסר (Proxy)")
NAMES["T1078"] = ("Valid Accounts", "כניסה חוזרת עם סיסמה שעובדת (חשבון תקף)")   # נקבע לפי השעה האחרונה   # בקשות direct-tcpip — 4 הגלאים לא בודקים את זה
# מזהים ישנים שאולי שמורים ב-unknown_events.csv מלפני 2.10 — שיוצגו עם שם
NAMES.setdefault("T1136", ("Create Account", "יצירת משתמש חדש"))


def suggest_techniques(events):
    """events = אירועי Cowrie (dict) של IP אחד בחלון זמן. מחזיר רשימה מסודרת
    של {"id", "name", "he", "evidence"} — בלי כפילויות."""
    found = {}
    commands = [str(e.get("input", "")) for e in events if e.get("eventid") == "cowrie.command.input"]
    for cmd in commands:
        for tid, en, he, rx in _COMPILED:
            if tid not in found and rx.search(cmd):
                found[tid] = {"id": tid, "name": en, "he": he, "evidence": cmd[:80]}

    if any(e.get("eventid") == "cowrie.session.file_download" for e in events) and "T1105" not in found:
        url = next((e.get("url", "") for e in events if e.get("eventid") == "cowrie.session.file_download"), "")
        found["T1105"] = {"id": "T1105", "name": NAMES["T1105"][0], "he": NAMES["T1105"][1],
                          "evidence": f"file_download {url}"[:80]}

    logins = [e for e in events if e.get("eventid") in ("cowrie.login.failed", "cowrie.login.success")]
    connects = [e for e in events if e.get("eventid") == "cowrie.session.connect"]
    if len(logins) >= 4:
        users = {e.get("username") for e in logins}
        passwords = {e.get("password") for e in logins}
        tid = "T1110.003" if len(users) >= 3 and len(passwords) <= 2 else "T1110"
        found[tid] = {"id": tid, "name": NAMES[tid][0], "he": NAMES[tid][1],
                      "evidence": f"{len(logins)} ניסיונות כניסה, {len(passwords)} סיסמאות שונות"}
    if len(connects) >= 40:
        found["T1499"] = {"id": "T1499", "name": NAMES["T1499"][0], "he": NAMES["T1499"][1],
                          "evidence": f"{len(connects)} חיבורים בחלון של 10 שניות"}
    elif len(connects) >= 10 and not logins:
        found["T1046"] = {"id": "T1046", "name": NAMES["T1046"][0], "he": NAMES["T1046"][1],
                          "evidence": f"{len(connects)} חיבורים בלי ניסיון כניסה"}
    proxy = [e for e in events if e.get("eventid") == "cowrie.direct-tcpip.request"]
    if proxy:
        dst = next((f"{e.get('dst_ip', '')}:{e.get('dst_port', '')}" for e in proxy if e.get("dst_ip")), "")
        found["T1090"] = {"id": "T1090", "name": NAMES["T1090"][0], "he": NAMES["T1090"][1],
                          "evidence": f"{len(proxy)} בקשות לפתוח חיבור דרך השרת {dst}".strip()[:80]}
    return list(found.values())


# סדר עדיפויות לסיכום: הטכניקה "החזקה" ביותר קובעת את ההצעה
_SUMMARY_RULES = [
    ({"T1496"}, "כריית מטבעות על השרת (Resource Hijacking)", "crypto_mining", None),
    ({"T1105"}, "הורדה והרצה של קוד זדוני (Malware dropper)", None, "malicious"),
    ({"T1003.008", "T1552.003"}, "גניבת פרטי הזדהות (Credential Access)", "credential_access", None),
    ({"T1053.003", "T1098.004", "T1136.001", "T1136"}, "השתלה לטווח ארוך (Persistence)", "persistence", None),
    ({"T1562.001", "T1562.004", "T1070.003"}, "נטרול הגנות ומחיקת עקבות (Defense Evasion)", "defense_evasion", None),
    ({"T1489"}, "עצירת שירותים (Impact)", "service_stop", None),
    ({"T1090"}, "שימוש בשרת כממסר לתקיפות/גלישה אחרות (Proxy)", "proxy_abuse", None),
    ({"T1078"}, "בוט שנכנס שוב ושוב עם אותה סיסמה (Valid Accounts)", "credential_reuse", None),
    ({"T1548.003", "T1548", "T1222.002"}, "ניסיון להעלות הרשאות (Privilege Escalation)", None, "malicious"),
    ({"T1499"}, "הצפה (DoS)", None, "ddos"),
    ({"T1110", "T1110.003"}, "ניחוש סיסמאות (Brute Force)", None, "brute_force"),
    ({"T1046"}, "סריקת שירותים (Port Scan)", None, "port_scan"),
    ({"T1082", "T1033", "T1057", "T1016", "T1083", "T1087.001", "T1059.004"},
     "סיור: איסוף מידע על המערכת אחרי כניסה (Discovery)", "reconnaissance", None),
]


# פקודות שגם משתמש רגיל מריץ (ls, whoami) — לבד הן לא מספיקות כדי לקרוא לזה סיור
_WEAK_ONLY = {"T1083", "T1033"}


def summarize(technique_ids):
    """מחזיר (טקסט בעברית, שם מוצע לסוג חדש או None, סוג קיים מתאים או None)."""
    ids = set(technique_ids)
    if ids and ids <= _WEAK_ONLY:
        return "פקודות בסיסיות בלבד (ls / whoami) — יכול להיות משתמש רגיל או תחילת סיור", None, None
    for keys, text, slug, existing in _SUMMARY_RULES:
        if ids & keys:
            return text, slug, existing
    return None, None, None


def activity_summary(events):
    """תקציר קצר של מה שקרה בחלון — מוצג לאנליסט גם כשלא זוהתה שום טכניקה."""
    connects = sum(1 for e in events if e.get("eventid") == "cowrie.session.connect")
    ok = sum(1 for e in events if e.get("eventid") == "cowrie.login.success")
    failed = sum(1 for e in events if e.get("eventid") == "cowrie.login.failed")
    commands = sum(1 for e in events if e.get("eventid") == "cowrie.command.input")
    downloads = sum(1 for e in events if e.get("eventid") == "cowrie.session.file_download")
    proxy = sum(1 for e in events if e.get("eventid") == "cowrie.direct-tcpip.request")
    parts = []
    if connects:
        parts.append(f"{connects} חיבורים" if connects != 1 else "חיבור 1")
    if ok or failed:
        logins = ok + failed
        parts.append((f"{logins} כניסות" if logins != 1 else "כניסה 1")
                     + (f" ({ok} הצליחו)" if ok and failed else (" (הצליחו)" if ok and logins > 1 else "")))
    if commands:
        parts.append(f"{commands} פקודות" if commands != 1 else "פקודה 1")
    if downloads:
        parts.append(f"{downloads} הורדות קבצים")
    if proxy:
        parts.append(f"{proxy} בקשות ממסר (proxy)")
    return " · ".join(parts)


# טקטיקות (העמודות של מטריצת ATT&CK) — לפי הסדר שלהן ב-attack.mitre.org.
# משמש רק לתצוגת "מפת ATT&CK" בדשבורד; לא משפיע על הזיהוי.
TACTICS = [
    ("execution", "Execution", "הרצה", ["T1059.004"]),
    ("persistence", "Persistence", "השתלה", ["T1053.003", "T1098.004", "T1136.001", "T1078"]),
    ("privilege_escalation", "Privilege Escalation", "העלאת הרשאות", ["T1548.003", "T1548"]),
    ("defense_evasion", "Defense Evasion", "התחמקות מהגנות", ["T1222.002", "T1070.003", "T1562.001", "T1562.004"]),
    ("credential_access", "Credential Access", "גניבת הרשאות", ["T1110", "T1110.003", "T1003.008", "T1552.003"]),
    ("discovery", "Discovery", "סיור", ["T1082", "T1033", "T1057", "T1016", "T1083", "T1087.001", "T1046"]),
    ("command_and_control", "Command and Control", "שליטה ובקרה", ["T1105", "T1090"]),
    ("impact", "Impact", "השפעה / נזק", ["T1499", "T1496", "T1489"]),
]
