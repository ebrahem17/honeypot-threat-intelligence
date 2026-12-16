#!/usr/bin/env python3
"""
ip_profile.py — "כרטיס תוקף": כל מה שידוע על כתובת IP אחת, במקום אחד.

שני מקורות:
1. לוג Cowrie (cowrie.json + הארכיונים cowrie.json.YYYY-MM-DD) — מה התוקף עשה
   בפועל: ניסיונות כניסה (שמות משתמש/סיסמאות), פקודות, הורדות, פורטים.
   נבנה אינדקס אחד לכל הכתובות (מעבר אחד על הלוגים), ומאז רק השורות החדשות
   של cowrie.json נקראות. ארכיון שלא השתנה לא נקרא שוב.
2. ה-CSV-ים וה-unknown (מגיעים מהדשבורד) — איך המערכת סיווגה אותו לאורך זמן.

ציון הסיכון (0–100) מחושב מכללים פשוטים וגלויים — כל נקודה מוסברת בכרטיס.
"""

import ipaddress
import json
import re
import threading
from collections import Counter, deque
from pathlib import Path

import cowrie_clock
import mitre_mapping

MAX_COUNTER = 2000          # תקרה למונים (שמות משתמש/סיסמאות) לכל כתובת
KEEP_COMMANDS = 30
KEEP_DOWNLOADS = 20

_CMD_RX = [(tid, re.compile(rx, re.IGNORECASE)) for tid, _en, _he, rx in mitre_mapping.COMMAND_TECHNIQUES]


_BIDI_CONTROL = re.compile("[\u061c\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")


def _clean(v):
    """מוחק תווי כיווניות (RLO וכו') שתוקף יכול לשתול כדי לבלבל את התצוגה."""
    return _BIDI_CONTROL.sub("", str(v))


def _short_ts(ts):
    """'2026-10-01T13:34:30.123456Z' -> '2026-10-01 13:34:30' (Cowrie כותב שעה מקומית)."""
    return str(ts or "").replace("T", " ").split(".")[0].rstrip("Z")


def _prune(counter):
    if len(counter) > MAX_COUNTER:
        keep = counter.most_common(MAX_COUNTER // 2)
        counter.clear()
        counter.update(dict(keep))


class _IpAgg:
    __slots__ = ("events", "by_event", "first", "last", "usernames", "passwords", "creds", "login_ok",
                 "login_fail", "commands", "cmd_counts", "downloads", "dst_ports", "clients", "techniques", "tech_counts", "tech_last",
                 "last_login_ok", "last_command", "last_download")

    def __init__(self):
        self.events = 0
        self.by_event = Counter()
        self.first = ""
        self.last = ""
        self.usernames = Counter()
        self.passwords = Counter()
        self.creds = Counter()
        self.login_ok = 0
        self.login_fail = 0
        self.commands = deque(maxlen=KEEP_COMMANDS)
        self.cmd_counts = Counter()
        self.downloads = deque(maxlen=KEEP_DOWNLOADS)
        self.dst_ports = Counter()
        self.clients = Counter()
        self.techniques = {}
        self.tech_counts = Counter()   # כמה פעמים כל טכניקה נראתה (לכל הפקודות, לא רק הראשונה)
        self.tech_last = {}            # טכניקה -> מתי נראתה לאחרונה (בשביל ציון הסיכון)
        self.last_login_ok = ""
        self.last_command = ""
        self.last_download = ""

    def add(self, ev):
        eid = ev.get("eventid", "")
        ts = ev.get("timestamp", "")
        self.events += 1
        self.by_event[eid] += 1
        if ts and (not self.first or ts < self.first):
            self.first = ts
        if ts and ts > self.last:
            self.last = ts
        if eid in ("cowrie.login.success", "cowrie.login.failed"):
            u, p = str(ev.get("username", "")), str(ev.get("password", ""))
            self.usernames[u] += 1
            self.passwords[p] += 1
            self.creds[(u, p)] += 1
            if eid == "cowrie.login.success":
                self.login_ok += 1
                self.last_login_ok = max(self.last_login_ok, ts)
            else:
                self.login_fail += 1
            if len(self.creds) > MAX_COUNTER:
                _prune(self.usernames), _prune(self.passwords), _prune(self.creds)
        elif eid == "cowrie.command.input":
            cmd = str(ev.get("input", ""))
            self.last_command = max(self.last_command, ts)
            if not self.commands or self.commands[-1][1] != cmd[:300]:
                self.commands.append((ts, cmd[:300]))   # פקודה שחוזרת ברצף נשמרת פעם אחת (עם מונה)
            self.cmd_counts[cmd[:300]] += 1
            _prune(self.cmd_counts)
            for tid, rx in _CMD_RX:
                if rx.search(cmd):
                    self.tech_counts[tid] += 1
                    self.tech_last[tid] = max(self.tech_last.get(tid, ""), ts)
                    self.techniques.setdefault(tid, cmd[:120])
        elif eid == "cowrie.session.file_download":
            url = str(ev.get("url", "") or ev.get("outfile", ""))
            self.downloads.append((ts, url[:300]))
            self.techniques.setdefault("T1105", f"file_download {url}"[:120])
            # לא מוסיפים ל-tech_counts: אותה הורדה כבר נספרה מפקודת ה-wget/curl. הספירה של
            # T1105 = המקסימום בין פקודות הורדה לאירועי הורדה (download_count) — בלי ספירה כפולה.
            self.tech_last["T1105"] = max(self.tech_last.get("T1105", ""), ts)
            self.last_download = max(self.last_download, ts)
        elif eid == "cowrie.session.connect":
            if ev.get("dst_port") is not None:
                self.dst_ports[str(ev.get("dst_port"))] += 1
        elif eid == "cowrie.client.version":
            self.clients[str(ev.get("version", ""))[:80]] += 1

    def merge_into(self, other):
        other.events += self.events
        other.by_event.update(self.by_event)
        if self.first and (not other.first or self.first < other.first):
            other.first = self.first
        if self.last > other.last:
            other.last = self.last
        other.usernames.update(self.usernames)
        other.passwords.update(self.passwords)
        other.creds.update(self.creds)
        other.login_ok += self.login_ok
        other.login_fail += self.login_fail
        for c in self.commands:
            if not other.commands or other.commands[-1][1] != c[1]:
                other.commands.append(c)
        other.cmd_counts.update(self.cmd_counts)
        for d in self.downloads:
            other.downloads.append(d)
        other.dst_ports.update(self.dst_ports)
        other.clients.update(self.clients)
        for k, v in self.techniques.items():
            other.techniques.setdefault(k, v)
        other.tech_counts.update(self.tech_counts)
        for k, v in self.tech_last.items():
            other.tech_last[k] = max(other.tech_last.get(k, ""), v)
        other.last_login_ok = max(other.last_login_ok, self.last_login_ok)
        other.last_command = max(other.last_command, self.last_command)
        other.last_download = max(other.last_download, self.last_download)


def download_count(agg):
    """כמה הורדות: פקודות wget/curl/tftp או אירועי file_download — המקסימום, לא הסכום."""
    return max(agg.tech_counts.get("T1105", 0), agg.by_event.get("cowrie.session.file_download", 0))


class CowrieIndex:
    """אינדקס של כל הכתובות בלוגים של Cowrie. ארכיון = נקרא פעם אחת;
    cowrie.json = נקרא רק מהמקום שבו עצרנו (ומההתחלה אם הוחלף ב-rotate).

    הקריאה מהדיסק רצה בלי להחזיק את מנעול הקריאה: שורות חדשות נאספות
    לאינדקס זמני ורק בסוף מתמזגות (רגע קצר). כך בקשות מהדשבורד לא נתקעות בזמן שהאינדקס
    נבנה בהפעלה (לוג גדול = עשרות שניות) — הן מקבלות את מה שכבר יש, עם ready=False."""

    def __init__(self, current_log):
        self.current = Path(current_log)
        self.logdir = self.current.parent
        self._files = {}   # path -> {"stamp", "offset", "inode", "ips": {ip: _IpAgg}}
        self._lock = threading.Lock()         # קריאה/מיזוג — מוחזק לרגע קצר בלבד
        self._build_lock = threading.Lock()   # רק רענון אחד בכל רגע
        self.ready = False

    def _log_files(self):
        try:
            archives = sorted(p for p in self.logdir.glob("cowrie.json.*")
                              if p.is_file() and not p.name.endswith((".gz", ".bak", ".tmp")))
        except OSError:
            archives = []
        return archives + ([self.current] if self.current.exists() else [])

    @staticmethod
    def _read_new(path, offset):
        """קורא שורות שלמות מ-offset. מחזיר ({ip: _IpAgg} של השורות החדשות בלבד, offset חדש)."""
        ips = {}
        with open(path, "rb") as f:
            f.seek(offset)
            for raw in f:
                if not raw.endswith(b"\n"):
                    break          # שורה שעוד נכתבת — בפעם הבאה
                offset += len(raw)
                try:
                    ev = json.loads(raw)
                except (json.JSONDecodeError, UnicodeDecodeError):
                    continue
                if not isinstance(ev, dict):
                    continue
                ip = ev.get("src_ip")
                if ip:
                    agg = ips.get(ip)
                    if agg is None:
                        agg = ips[ip] = _IpAgg()
                    agg.add(ev)
        return ips, offset

    def refresh(self):
        if not self._build_lock.acquire(blocking=False):
            return   # רענון אחר כבר רץ — משתמשים במה שיש
        try:
            files = self._log_files()
            alive = {str(p) for p in files}
            with self._lock:
                for key in list(self._files):
                    if key not in alive:
                        del self._files[key]
            for path in files:
                key = str(path)
                try:
                    st = path.stat()
                except OSError:
                    continue
                with self._lock:
                    old = self._files.get(key, {})
                    if old.get("stamp") == (st.st_mtime, st.st_size):
                        continue
                    restart = old.get("inode") not in (None, st.st_ino) or st.st_size < old.get("offset", 0)
                    offset = 0 if restart else old.get("offset", 0)
                try:
                    new_ips, new_offset = self._read_new(path, offset)   # בלי מנעול — יכול לקחת זמן
                except OSError:
                    continue
                with self._lock:
                    entry = {} if restart or key not in self._files else self._files[key]
                    ips = entry.setdefault("ips", {})
                    for ip, agg in new_ips.items():
                        if ip in ips:
                            agg.merge_into(ips[ip])
                        else:
                            ips[ip] = agg
                    entry.update(offset=new_offset, inode=st.st_ino, stamp=(st.st_mtime, st.st_size))
                    self._files[key] = entry
            self.ready = True
        finally:
            self._build_lock.release()

    def technique_totals(self):
        """לכל טכניקה: {ip: כמה פעמים} — בשביל מפת ATT&CK."""
        self.refresh()
        out = {}
        with self._lock:
            for entry in self._files.values():
                for ip, agg in entry.get("ips", {}).items():
                    for tid, n in agg.tech_counts.items():
                        if tid != "T1105":
                            out.setdefault(tid, Counter())[ip] += n
                    n_dl = download_count(agg)
                    if n_dl:
                        out.setdefault("T1105", Counter())[ip] += n_dl
        return out

    def get(self, ip):
        self.refresh()
        total = _IpAgg()
        found = False
        with self._lock:
            for entry in self._files.values():
                agg = entry.get("ips", {}).get(ip)
                if agg is not None:
                    agg.merge_into(total)
                    found = True
        return total if found else None


LABEL_TECHNIQUE = {"brute_force": "T1110", "ddos": "T1499", "port_scan": "T1046"}
_PRIV_PERSIST = {"T1548", "T1548.003", "T1222.002", "T1053.003", "T1098.004", "T1136", "T1136.001",
                 "T1562.001", "T1562.004", "T1070.003", "T1003.008", "T1552.003", "T1496", "T1489"}


def is_local(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_loopback or a.is_link_local or a.is_reserved
    except ValueError:
        return False


# ציון הסיכון: לכל סוג התנהגות — משקל מקסימלי, כמה פעמים עד שמקבלים את כולו (רוויה),
# ודעיכה לפי הזמן: פעילות מ-24 השעות האחרונות נספרת במלואה, ומשם המשקל נחצה כל 7 ימים.
# כך הציון עונה על "כמה מסוכנת הכתובת הזו עכשיו", ומבדיל בין מי שעשה משהו פעם אחת לפני
# שבוע לבין מי שעושה אותו כל הזמן. (לפני 1.10: כן/לא בלבד — כל כתובת פעילה קיבלה 100.)
RISK_RULES = [
    # key, סיבה, משקל, רוויה (כמה פעמים = מלוא המשקל)
    ("download", "הורדת קובץ / כלי תקיפה", 30, 3),
    ("priv", "העלאת הרשאות / השתלה / נטרול הגנות", 20, 5),
    ("malicious", "סווג כ-IP חשוד (כללים: הורדה / העלאת הרשאות / רשימה שחורה)", 10, 10),
    ("login_ok", "הצליח להיכנס", 15, 10),
    ("commands", "הריץ פקודות", 10, 30),
    ("brute_force", "Brute-Force", 15, 50),
    ("ddos", "DDoS", 10, 50),
    ("port_scan", "סריקת פורטים", 10, 50),
    ("custom", "סוג תקיפה שהאנליסט הגדיר", 10, 10),
    ("unknown", "דפוסים לא מזוהים", 5, 20),
]
HALF_LIFE_DAYS = 7.0


def _ts_epoch(ts):
    """timestamp של Cowrie ('...Z', שעה מקומית) -> שניות, באותו שעון כמו החלונות (cowrie_clock.py)."""
    if not ts:
        return None
    if isinstance(ts, (int, float)):
        return float(ts)
    try:
        return cowrie_clock.ts_to_clock(ts, remember=False)
    except ValueError:
        return None


def _now_local():
    return cowrie_clock.now_clock()   # "עכשיו" באותו שעון של החלונות


def _intensity(count, saturation):
    import math
    if count <= 0:
        return 0.0
    return min(1.0, math.log1p(count) / math.log1p(saturation))


def _decay(last_epoch, now):
    if last_epoch is None:
        return 1.0
    age_days = max(0.0, (now - last_epoch) / 86400.0)
    return 1.0 if age_days <= 1 else 0.5 ** ((age_days - 1) / HALF_LIFE_DAYS)


def _ago_he(last_epoch, now):
    if last_epoch is None:
        return ""
    sec = max(0, now - last_epoch)
    if sec < 3600:
        return f"לפני {max(1, int(sec // 60))} דק'"
    if sec < 86400:
        return f"לפני {int(sec // 3600)} שע'"
    days = int(sec // 86400)
    return "לפני יום" if days == 1 else f"לפני {days} ימים"


def risk_score(label_counts, agg, n_unknown, intel, label_last=None, unknown_last=None, now=None):
    """ציון 0–100 מכללים גלויים, לפי כמות ועדכניות. מחזיר (ציון, [{reason, points, count, ago}])."""
    now = now if now is not None else _now_local()
    label_last = label_last or {}
    signals = {}   # key -> (count, last_epoch)
    if agg:
        # T1105 נספר גם על wget/curl בפקודות וגם על אירועי file_download
        n_dl = download_count(agg)
        signals["download"] = (n_dl, _ts_epoch(agg.tech_last.get("T1105") or agg.last_download))
        priv_count = sum(agg.tech_counts.get(t, 0) for t in _PRIV_PERSIST)
        priv_last = max([agg.tech_last.get(t, "") for t in _PRIV_PERSIST] or [""])
        signals["priv"] = (priv_count, _ts_epoch(priv_last))
        signals["login_ok"] = (agg.login_ok, _ts_epoch(agg.last_login_ok))
        signals["commands"] = (agg.by_event.get("cowrie.command.input", 0), _ts_epoch(agg.last_command))
    if label_counts.get("malicious"):
        # סיבה נפרדת, במשקל נמוך: "malicious" נקבע ע"י הכללים בעיקר בגלל הורדה /
        # העלאת הרשאות — שכבר נספרו למעלה מהלוג, ולכן לא מוסיפים אותו שוב למונה של העלאת הרשאות.
        signals["malicious"] = (label_counts["malicious"], label_last.get("malicious"))
    for lab in ("brute_force", "ddos", "port_scan"):
        if label_counts.get(lab):
            signals[lab] = (label_counts[lab], label_last.get(lab))
    logins = (agg.login_ok + agg.login_fail) if agg else 0
    # בלי שורות מסווגות בכלל (הכתובת עוד לא הגיעה ל-CSV): לפי הלוג. רק כשאין אף שורה:
    # כתובת שכל השורות שלה "תקין" (למשל משתמש רגיל שנכנס 20 פעמים בלילה) לא מקבלת נקודות Brute-Force.
    if not any(label_counts.values()) and logins >= 20:
        signals["brute_force"] = (logins / 20.0, _ts_epoch(agg.last))
    custom = [lab for lab in label_counts if lab not in ("normal", "brute_force", "ddos", "port_scan", "malicious")]
    if custom:
        signals["custom"] = (sum(label_counts[lab] for lab in custom),
                             max(filter(None, (label_last.get(lab) for lab in custom)), default=None))
    if n_unknown:
        signals["unknown"] = (n_unknown, unknown_last)

    parts = []
    for key, reason, weight, sat in RISK_RULES:
        count, last = signals.get(key, (0, None))
        pts = weight * _intensity(count, sat) * _decay(last, now)
        if pts >= 0.5:
            parts.append({"reason": reason, "points": int(round(pts)), "max": weight,
                          "count": int(round(count)) if key != "brute_force" or label_counts.get("brute_force") else logins,
                          "ago": _ago_he(last, now)})
    if intel.get("abuseipdb"):
        parts.append({"reason": "מדווח כזדוני ב-AbuseIPDB", "points": 15, "max": 15, "count": None, "ago": ""})
    if intel.get("tor") or intel.get("vpn"):
        parts.append({"reason": "Tor / VPN", "points": 5, "max": 5, "count": None, "ago": ""})
    return min(100, sum(p["points"] for p in parts)), parts


def risk_level(score):
    if score >= 60:
        return "high", "סיכון גבוה"
    if score >= 30:
        return "medium", "סיכון בינוני"
    if score > 0:
        return "low", "סיכון נמוך"
    return "none", "לא נראתה פעילות זדונית"


def intel_for(ip, enrichment_cache_path):
    """מה שכבר נשמר ב-enrichment_cache.json (בלי קריאות רשת). לכתובת מקומית —
    אין מודיעין (בסביבת בדיקה הערכים שם יכולים להיות מדומים)."""
    if is_local(ip):
        return {"local": True}
    out = {"local": False}
    try:
        cache = json.loads(Path(enrichment_cache_path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        cache = {}
    if f"abuseipdb:{ip}" in cache:
        out["abuseipdb"] = bool(cache[f"abuseipdb:{ip}"])
    if f"ipqs:{ip}" in cache:
        out["vpn"] = bool(cache[f"ipqs:{ip}"])
    # Tor — מרשימת יציאות ה-Tor שכבר הורדה
    try:
        tor_list = Path(enrichment_cache_path).with_name("tor_exit_nodes.txt")
        if tor_list.exists():
            out["tor"] = ip in set(tor_list.read_text(encoding="utf-8").split())
    except OSError:
        pass
    return out


def _distinct_recent(agg, n=10):
    """10 הפקודות השונות האחרונות (מהחדשה), כל אחת עם כמה פעמים הורצה."""
    out, seen = [], set()
    for t, c in reversed(agg.commands):
        if c in seen:
            continue
        seen.add(c)
        out.append({"time": _short_ts(t), "cmd": _clean(c), "count": agg.cmd_counts.get(c, 1)})
        if len(out) >= n:
            break
    return out


def agg_to_json(agg):
    if agg is None:
        return None
    techniques = [{"id": t, "name": mitre_mapping.NAMES.get(t, (t, t))[0], "he": mitre_mapping.NAMES.get(t, (t, t))[1],
                   "evidence": _clean(ev)} for t, ev in agg.techniques.items()]
    return {
        "events": agg.events,
        "first_seen": _short_ts(agg.first),
        "last_seen": _short_ts(agg.last),
        "sessions": agg.by_event.get("cowrie.session.connect", 0),
        "login_ok": agg.login_ok,
        "login_fail": agg.login_fail,
        "top_creds": [{"username": _clean(u), "password": _clean(p), "count": n} for (u, p), n in agg.creds.most_common(5)],
        "n_usernames": len(agg.usernames),
        "n_passwords": len(agg.passwords),
        "commands": _distinct_recent(agg),
        "n_commands": agg.by_event.get("cowrie.command.input", 0),
        "downloads": [{"time": _short_ts(t), "url": _clean(u)} for t, u in list(agg.downloads)[-10:]][::-1],
        "dst_ports": dict(agg.dst_ports.most_common(5)),
        "clients": [_clean(v) for v, _n in agg.clients.most_common(3)],
        "techniques": techniques,
    }
