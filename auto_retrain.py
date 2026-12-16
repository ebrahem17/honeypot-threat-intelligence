#!/usr/bin/env python3
"""
auto_retrain.py
סיווג בזמן אמת ואימון מחדש, בשני "מסלולים" נפרדים (בלי אימון מלא בכל מחזור):

    1. מסלול מהיר (fast path)   — כל FAST_INTERVAL_SECONDS שניות: קורא רק
       את השורות *החדשות* מ-cowrie.json (tail לפי byte offset, לא קורא את
       כל הקובץ מחדש), מחשב features לחלונות שנסגרו, ו**מסווג אותן מיידית
       מול המודל הקיים** (live_scorer.py — predict_proba בלבד, בלי לאמן
       כלום). זה מה שהופך את המערכת למהירה גם כשיש כבר מיליוני שורות
       בהיסטוריה: הציון של אירוע חדש לא תלוי בכמות הדאטה שכבר נאסף.
       אירוע שהמודל לא בטוח לגביו מסומן "unknown" ונכתב בנפרד ל-
       data/unknown_events.csv לבדיקה ידנית — לא נכפה עליו normal או כל
       תווית אחרת.

    2. מסלול איטי (slow path)   — רק כל FULL_RETRAIN_INTERVAL_SECONDS שניות,
       או אחרי שהצטברו FULL_RETRAIN_MIN_NEW_ROWS שורות חדשות (המוקדם
       מביניהם): מריץ את ml_classifier.py המלא (RandomForest +
       KMeans + DBSCAN על כל הדאטה שהצטבר), ושומר מודל מעודכן. ה-live_scorer
       טוען את הגרסה החדשה אוטומטית (בודק mtime) במחזור המהיר הבא — בלי
       להפעיל אותו ידנית.

המעקב
אחרי מה שכבר נקרא מ-cowrie.json מבוסס byte offset בקובץ ה-live בלבד
(var/log/cowrie/cowrie.json). Cowrie מבצע rotate ע"י שינוי שם הקובץ
ל-cowrie.json.YYYY-MM-DD ופתיחת cowrie.json חדש וריק — מזוהה כאן לפי
שגודל הקובץ קטן מה-offset השמור (הקובץ "התכווץ"/הוחלף), ואז ה-offset
מתאפס ל-0 והקריאה ממשיכה מההתחלה של הקובץ החדש. אין צורך לסרוק ארכיונים
ישנים (cowrie.json.*) בכלל — הם כבר נקראו בזמנו דרך אותו tail, לפני ה-rotate.

הרצה (משאירים רץ ברקע, לדוגמה עם nohup / tmux):
    python3 auto_retrain.py
"""

import argparse
import csv
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path

import attack_parser
import cowrie_clock
import enrichment
import feature_extractor
import mitre_mapping
import unknown_review
from live_scorer import LiveScorer
from ml_classifier import (
    DECISION_MANUAL, DECISION_SLOW, DECISION_UNKNOWN, MANUAL_LABELS_PATH, REASON_FAR, REASON_REPEATED_LOGIN,
    REASON_UNINSPECTED,
    UNINSPECTED_EVENTS, UNKNOWN_LABEL, is_attack_label, load_manual_labels, pattern_id, pattern_ids_for_frame,
)

# ---------------------------------------------------------------------------
# הגדרות — שנו COWRIE_JSON_PATH לנתיב האמיתי אצלכם (ראו 01_הקמת_honeypot.md)
# ---------------------------------------------------------------------------

COWRIE_JSON_PATH = Path("/home/cowrie/cowrie/var/log/cowrie/cowrie.json")
PROJECT_DIR = Path(__file__).parent
STATE_DIR = PROJECT_DIR / "state"
DATA_DIR = PROJECT_DIR / "data"
MODELS_DIR = PROJECT_DIR / "models"

WINDOW_SECONDS = attack_parser.WINDOW_SECONDS  # 10 שניות (כמו attack_parser.py)
CLOSE_GRACE_WINDOWS = 1          # חלון נסגר (מסוכם) רק אחרי שעבר עוד חלון שלם אחריו
FAST_INTERVAL_SECONDS = 20       # תדירות המסלול המהיר (tail + score)
FULL_RETRAIN_INTERVAL_SECONDS = 30 * 60   # תקרת זמן למסלול האיטי (30 דק')
FULL_RETRAIN_MIN_NEW_ROWS = 2000  # או אחרי שהצטברו כל כך הרבה שורות חדשות — המוקדם מביניהם
                                  # (היה 200: עם ~50 אלף שורות האימון לוקח ~4 דק', ו-200 שורות
                                  #  הצטברו תוך כ-2 דק' — כך שהמערכת כמעט רק התאמנה)

TAIL_STATE_PATH = STATE_DIR / "tail_offset.json"
PENDING_STATE_PATH = STATE_DIR / "pending_buckets.json"
RETRAIN_STATE_PATH = STATE_DIR / "retrain_state.json"
UNKNOWN_LOG_PATH = DATA_DIR / "unknown_events.csv"
RETRAIN_SNAPSHOT_DIR = STATE_DIR / "retrain_snapshot"
RETRAIN_STDERR_PATH = STATE_DIR / "last_retrain_stderr.log"
# יומן "מה כבר נכתב" — שורה לכל (קטגוריה, IP, חלון) לפני שהיא נכתבת ל-CSV.
# אם הסקריפט נעצר באמצע (סגירת חלון / Ctrl+C / נפילה) והוא קורא שוב את אותם
# אירועים אחרי הפעלה מחדש, שורה שכבר נכתבה לא תיכתב פעם שנייה (מקור ה-33
# הכפילויות). נשמרות רק הרשומות של היממה האחרונה.
WRITTEN_JOURNAL_PATH = STATE_DIR / "written_rows.log"
JOURNAL_KEEP_WINDOWS = 24 * 3600 // WINDOW_SECONDS

# סדר עמודות קבוע לכל קטגוריה — תואם בדיוק למה שמחזירות compute_features /
# compute_ddos_features / compute_port_scanning_features / compute_ip_anomalies_features,
# כדי שקבצי ה-CSV שהמסלול המהיר כותב אליהם יתאימו לאלה שכותב attack_parser.py /
# feature_extractor.py (ואפשר לשרשר/למזג בלי בעיה ב-ml_classifier.py).
# "label" נשאר תמיד התווית מבוססת-הכללים (ground truth), בדיוק כמו
# attack_parser.py/feature_extractor.py הרגילים — כדי שהאימון המלא הבא
# (המסלול האיטי) ימשיך ללמוד מהתוויות ה"אמיתיות" בלבד. תחזית ה-ML של
# המסלול המהיר נשמרת בנפרד ב-ml_predicted_label/ml_confidence, ולעולם לא
# דורסת את label — אחרת "unknown" היה הופך בטעות לקטגוריה חמישית-עשרה
# שהמודל "לומד לחזות" בסבב האימון הבא, במקום להישאר מדד ביטחון.
_EXTRA_FIELDS = [
    "ml_predicted_label", "ml_confidence",          # ביטחון RandomForest
    "cluster_predicted_label", "cluster_distance",  # מרחק ממרכזי KMeans
    "methods_agree",
    "final_label",  # unknown אם אחת מהשיטות (או שתיהן) אמרה unknown — זה מה שהדשבורד מציג בפועל
    "decision_source",  # fast = מלאי הדפוסים · slow = RF + מרחק · unknown · manual = תיוג ידני
]

CATEGORY_FIELDS = {
    "brute_force": [
        "src_ip", "window", "failed_logins_count", "successful_logins_count",
        "unique_usernames_count", "unique_passwords_count", "login_rate_per_sec",
        "dict_word_ratio", "avg_time_between_attempts", "bytes_in", "bytes_out",
        "simultaneous_connections", "is_known_bad_ip", "has_network_capture",
        "slow_guessing_last_hour", "failed_ratio", "label",
    ] + _EXTRA_FIELDS,
    "ddos": [
        "src_ip", "window", "req_per_sec", "payload_size_variance", "sync_score",
        "avg_bytes_per_packet", "connection_timeout_rate", "traffic_spike_ratio",
        "repetitive_requests", "geo_distribution_entropy", "error_rate_generated",
        "user_agent_entropy", "has_network_capture", "label",
    ] + _EXTRA_FIELDS,
    "port_scanning": [
        "src_ip", "window", "unique_ports_accessed", "failed_connections_count",
        "avg_connection_duration", "scan_rate_per_sec", "sequential_port_pattern",
        "incomplete_tcp_sessions", "bytes_transferred", "concurrent_port_connections",
        "common_ports_ratio", "unusual_flags_count", "has_network_capture",
        "slow_probing_last_hour", "label",
    ] + _EXTRA_FIELDS,
    "ip_anomalies": [
        "src_ip", "window", "geo_risk_score", "is_blacklisted", "is_tor_node", "is_vpn_proxy",
        "privilege_escalation_attempts", "malware_download_attempts",
        "known_malware_hashes", "commands_entropy", "new_ip_seen",
        "unusual_session_time", "label",
    ] + _EXTRA_FIELDS,
}
CATEGORY_CSV_FILE = {
    "brute_force": PROJECT_DIR / "brute_force_dataset.csv",
    "ddos": PROJECT_DIR / "ddos.csv",
    "port_scanning": PROJECT_DIR / "port_scanning.csv",
    "ip_anomalies": PROJECT_DIR / "ip_anomalies.csv",
}

ALL_RELEVANT_EVENTS = attack_parser.RELEVANT_EVENTS | feature_extractor.RELEVANT_EVENTS
# נקראים מהלוג גם אירועים ש-4 הגלאים לא בודקים (direct-tcpip = שימוש בשרת כממסר). הם לא
# נכנסים לגלאים ולא לנתוני האימון — רק קובעים שחלון בלי תקיפה מזוהה הוא unknown ולא "תקין".
LIVE_EVENTS = ALL_RELEVANT_EVENTS | UNINSPECTED_EVENTS


# ---------------------------------------------------------------------------
# מצב (state) — נשמר בדיסק כדי לשרוד הפעלה מחדש של הסקריפט בלי לאבד/לכפול נתונים
# ---------------------------------------------------------------------------

def _load_json(path, default):
    if path.exists():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return default
    return default


def _save_json(path, data):
    """כתיבה אטומית: לקובץ זמני ואז החלפה — קובץ מצב לא נשאר חצי כתוב אם התהליך נהרג."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
    os.replace(tmp, path)


# המיקום בקובץ + החלונות הפתוחים נשמרים יחד בקובץ אחד (אטומי): אם נשמרו בנפרד
# והתהליך נהרג בין שתי הכתיבות, אירועים היו הולכים לאיבוד או נספרים פעמיים.
LIVE_STATE_PATH = STATE_DIR / "live_state.json"
HEARTBEAT_PATH = STATE_DIR / "heartbeat.json"   # הדשבורד בודק ממנו ש-auto_retrain חי


def load_state():
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    combined = _load_json(LIVE_STATE_PATH, None)
    if combined and "tail" in combined and "pending" in combined:
        tail, pending_raw = combined["tail"], combined["pending"]
    else:  # קבצים מגרסה קודמת / מ-rebuild_dataset.py
        tail = _load_json(TAIL_STATE_PATH, {"path": str(COWRIE_JSON_PATH), "offset": 0})
        pending_raw = _load_json(PENDING_STATE_PATH, {})
    # מפתחות pending נשמרים כ-"ip|window" (מחרוזת, כי JSON לא תומך ב-tuple keys)
    pending = defaultdict(list)
    for key, events in pending_raw.items():
        pending[key] = events
    retrain = _load_json(RETRAIN_STATE_PATH, {
        "rows_since_full_retrain": 0, "last_full_retrain_ts": 0, "total_rows_scored": 0,
    })
    # ההקשר של DDoS (כמה אירועים היו ב-6 החלונות האחרונים לכל IP) נשמר בין הפעלות, כדי
    # שהחלונות הראשונים אחרי restart יקבלו את אותם features כמו ב-rebuild.
    global _recent_closed
    recent = (combined or {}).get("recent") or {}
    _recent_closed = {_parse_bucket_key(k): [None] * int(n) for k, n in recent.items()}
    return tail, pending, retrain


def save_state(tail, pending, retrain):
    # להקשר נשמר רק מספר האירועים בכל חלון (זה כל מה ש-compute_ddos_features צריך)
    recent = {_bucket_key(ip, w): len(evs) for (ip, w), evs in _recent_closed.items()}
    _save_json(LIVE_STATE_PATH, {"tail": tail, "pending": dict(pending), "recent": recent})
    _save_json(RETRAIN_STATE_PATH, retrain)


_written = set()       # "קטגוריה|IP|חלון" שכבר נכתבו (מתוך היומן)
_journal_file = None


def load_written_journal():
    """טוען את יומן השורות שנכתבו, ומשאיר בו רק את היממה האחרונה."""
    global _written, _journal_file
    entries = []
    if WRITTEN_JOURNAL_PATH.exists():
        entries = [l.strip() for l in WRITTEN_JOURNAL_PATH.read_text(encoding="utf-8", errors="ignore").splitlines() if l.strip()]

    def _win(entry):
        try:
            return int(entry.rsplit("|", 1)[1])
        except (IndexError, ValueError):
            return None

    # שורה שמתחילה ב"-" = ביטול (הכתיבה ל-CSV נכשלה ותנוסה שוב)
    current = {}
    for e in entries:
        if e.startswith("-"):
            current.pop(e[1:], None)
        else:
            current[e] = True
    entries = list(current)
    windows = [w for w in (_win(e) for e in entries) if w is not None]
    if windows:
        newest = max(windows)
        entries = [e for e in entries if (_win(e) or 0) >= newest - JOURNAL_KEEP_WINDOWS]
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    tmp = WRITTEN_JOURNAL_PATH.with_suffix(".tmp")
    tmp.write_text("".join(e + "\n" for e in entries), encoding="utf-8")
    os.replace(tmp, WRITTEN_JOURNAL_PATH)
    _written = set(entries)
    _journal_file = open(WRITTEN_JOURNAL_PATH, "a", encoding="utf-8")


def _claim_row(category, ip, window):
    """True = השורה עוד לא נכתבה, ונרשמה עכשיו ביומן (לפני הכתיבה ל-CSV).
    False = כבר נכתבה בעבר (למשל לפני הפעלה מחדש) — לא כותבים שוב."""
    entry = f"{category}|{ip}|{window}"
    if entry in _written:
        return False
    if _journal_file is not None:
        _journal_file.write(entry + "\n")
        _journal_file.flush()
    _written.add(entry)
    return True


def _unclaim_row(category, ip, window):
    """הכתיבה ל-CSV נכשלה (למשל הקובץ פתוח ב-Excel) — מבטלים את הרישום ביומן כדי
    שהשורה תיכתב בניסיון הבא, ולא "תדולג" כאילו כבר נכתבה."""
    entry = f"{category}|{ip}|{window}"
    _written.discard(entry)
    if _journal_file is not None:
        _journal_file.write("-" + entry + "\n")
        _journal_file.flush()


# ---------------------------------------------------------------------------
# תיוג ידני מהדשבורד (data/manual_labels.csv): דפוס שהאנליסט תייג מקבל את
# התווית שלו מיד, בלי לחכות לאימון — ובאימון הבא גם המודל לומד אותו.
# ---------------------------------------------------------------------------

_manual_labels = {}
_manual_labels_mtime = None


def refresh_manual_labels():
    """טוען מחדש אם הקובץ השתנה. מחזיר True אם השתנה מאז הפעם הקודמת."""
    global _manual_labels, _manual_labels_mtime
    try:
        mtime = MANUAL_LABELS_PATH.stat().st_mtime
    except FileNotFoundError:
        mtime = None
    if mtime == _manual_labels_mtime:
        return False
    _manual_labels = load_manual_labels()
    _manual_labels_mtime = mtime
    return True


def _bucket_key(ip, window):
    return f"{ip}|{window}"


def _parse_bucket_key(key):
    ip, window = key.rsplit("|", 1)
    return ip, int(window)


# ---------------------------------------------------------------------------
# מסלול מהיר: tail + bucket + score (בלי לאמן כלום)
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# שעון: Cowrie כותב ב-"timestamp" את השעה המקומית אבל מסמן אותה ב-Z (UTC).
# כל החלונות מחושבים ב"שעון הפרויקט" (cowrie_clock.py) = הזמן האמיתי + 3 שעות קבועות.
# בקיץ זה בדיוק השעה המקומית כמו ש-Cowrie כותב (כל הנתונים הקיימים לא משתנים),
# ובמעבר לשעון חורף השעון לא חוזר אחורה ואין שעה כפולה. "עכשיו" חייב
# להיות באותו שעון — אחרת חלון נראה "בעתיד" ונסגר באיחור.
# ---------------------------------------------------------------------------


def _now_like_cowrie():
    """'עכשיו' באותו שעון שבו מחושבים החלונות."""
    return cowrie_clock.now_clock()


def _read_complete_lines(path, offset):
    """שורות שלמות בלבד מ-offset (שורה אחרונה שעוד נכתבת נשארת לפעם הבאה)."""
    lines = []
    with open(path, "rb") as f:
        f.seek(offset)
        for raw in f:
            if not raw.endswith(b"\n"):
                break
            offset += len(raw)
            lines.append(raw)
    return lines, offset


def tail_new_events(tail_state):
    """קורא רק את הבתים החדשים מאז הקריאה הקודמת.

    rotate של Cowrie (כל לילה cowrie.json הופך ל-cowrie.json.YYYY-MM-DD ונפתח
    קובץ חדש) מזוהה לפי "זהות" הקובץ (inode), לא רק לפי גודל. כשזה קורה: קודם
    מסיימים לקרוא את הקובץ הישן (מאיפה שעצרנו) וכל ארכיון שנוצר אחריו — למשל
    אם auto_retrain היה כבוי כמה ימים — ורק אז ממשיכים בקובץ החדש מההתחלה."""
    if not COWRIE_JSON_PATH.exists():
        return [], tail_state

    st = COWRIE_JSON_PATH.stat()
    offset = tail_state.get("offset", 0)
    inode = tail_state.get("inode")
    raw_lines = []
    rotated = (inode and st.st_ino and inode != st.st_ino) or st.st_size < offset
    if rotated:
        archives = sorted(p for p in COWRIE_JSON_PATH.parent.glob(COWRIE_JSON_PATH.name + ".*") if p.is_file())
        old = None
        if inode:
            old = next((p for p in archives if p.stat().st_ino == inode), None)
        if old is not None:
            lines, _ = _read_complete_lines(old, offset)
            raw_lines += lines
            newer = [p for p in archives if p.name > old.name]
            for p in newer:
                lines, _ = _read_complete_lines(p, 0)
                raw_lines += lines
            print(f"[*] rotate של cowrie.json — הושלמה הקריאה של {old.name}"
                  + (f" ועוד {len(newer)} קבצים אחריו" if newer else "") + ", ממשיכים בקובץ החדש.")
        else:
            print("[!] זוהה rotate של cowrie.json והקובץ הקודם לא נמצא — ממשיכים מתחילת הקובץ החדש.")
        offset = 0

    lines, offset = _read_complete_lines(COWRIE_JSON_PATH, offset)
    raw_lines += lines
    tail_state["offset"] = offset
    tail_state["inode"] = st.st_ino
    tail_state["path"] = str(COWRIE_JSON_PATH)

    events = []
    for raw in raw_lines:
        line = raw.decode("utf-8", errors="ignore").strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        if ev.get("eventid") in LIVE_EVENTS:
            events.append(ev)
    return events, tail_state


def add_events_to_pending(events, pending):
    for ev in events:
        ts = ev.get("timestamp")
        if ts is None:
            continue
        try:
            epoch = cowrie_clock.event_clock(ev)
        except Exception:
            continue
        window = int(epoch // WINDOW_SECONDS)
        key = _bucket_key(ev.get("src_ip", "unknown"), window)
        pending[key].append(ev)
    return pending


def pop_closed_windows(pending):
    """חלון נחשב 'סגור' רק אחרי שעבר עוד חלון-זמן שלם מעבר לסיומו — כדי
    לא לחשב features על חלון בזמן שהוא עדיין מקבל אירועים (undercounting).
    חלונות עדיין-פתוחים נשארים ב-pending ונבדקים שוב במחזור הבא."""
    current_window = int(_now_like_cowrie() // WINDOW_SECONDS)
    closed_keys = [
        key for key in pending
        if _parse_bucket_key(key)[1] < current_window - CLOSE_GRACE_WINDOWS
    ]
    closed = {key: pending.pop(key) for key in closed_keys}
    return closed, pending


def _repair_partial_tail(path):
    """אם התהליך נהרג באמצע כתיבת שורה (למשל wsl --shutdown), נשארת בסוף
    הקובץ שורה חלקית בלי ירידת שורה — והשורה הבאה הייתה נדבקת אליה לשורה פגומה אחת.
    מוחקים את השארית החלקית (היא ממילא לא שלמה) לפני שמוסיפים שורות."""
    try:
        size = path.stat().st_size
    except OSError:
        return
    if size == 0:
        return
    with open(path, "rb+") as f:
        f.seek(size - 1)
        if f.read(1) == b"\n":
            return
        back = min(size, 1 << 20)
        f.seek(size - back)
        chunk = f.read(back)
        cut = chunk.rfind(b"\n")
        f.truncate(size - back + cut + 1 if cut >= 0 else 0)
        print(f"[!] {path.name}: נמחקה שורה חלקית בסוף הקובץ (כתיבה שנקטעה)")


_upgraded_categories = set()


def _upgrade_category_header(category, path):
    """קובץ CSV מלפני שנוספו עמודות (slow_guessing_last_hour, failed_ratio, slow_probing_last_hour):
    נכתב מחדש פעם אחת עם הכותרת המלאה. בלי זה השורות החדשות נכתבות לפי הכותרת הישנה, העמודות החדשות
    נעלמות, ומזהה הדפוס בזמן אמת לא תואם לשורה בקובץ (התיוג הידני והבדיקה החוזרת מפספסים אותה).
    בשורות הישנות: failed_ratio מחושב מהספירות; שאר העמודות החדשות = 0."""
    if category in _upgraded_categories:
        return
    _upgraded_categories.add(category)
    try:
        with open(path, "r", encoding="utf-8", newline="") as f:
            header = next(csv.reader(f), None)
    except OSError:
        return
    fields = CATEGORY_FIELDS[category]
    if not header:
        return
    missing = [c for c in fields if c not in header]
    if not missing:
        return
    out_fields = [c for c in fields] + [c for c in header if c not in fields]
    tmp = path.with_suffix(".upgrade.tmp")
    with open(path, "r", encoding="utf-8", newline="") as src, open(tmp, "w", encoding="utf-8", newline="") as dst:
        w = csv.DictWriter(dst, fieldnames=out_fields, extrasaction="ignore", restval="")
        w.writeheader()
        for r in csv.DictReader(src):
            for c in missing:
                r[c] = 0
            if "failed_ratio" in missing:
                try:
                    nf, ns = float(r.get("failed_logins_count") or 0), float(r.get("successful_logins_count") or 0)
                    r["failed_ratio"] = round(nf / (nf + ns), 3) if nf + ns else 0.0
                except ValueError:
                    r["failed_ratio"] = 0.0
            w.writerow(r)
    os.replace(tmp, path)
    print(f"[*] {path.name}: נוספו עמודות חדשות לכותרת ({', '.join(missing)}) — מומלץ בכל זאת rebuild_dataset.py")


def _append_rows(category, rows):
    """מוסיף שורות לקובץ ה-CSV. אם הקובץ כבר קיים עם header ישן (בלי
    ml_predicted_label/ml_confidence), ממשיך לכתוב לפי ה-header הקיים שלו
    (לא דורס קבצים קיימים)."""
    if not rows:
        return
    path = CATEGORY_CSV_FILE[category]
    if path.exists():
        _repair_partial_tail(path)
        _upgrade_category_header(category, path)
    is_new = not path.exists() or path.stat().st_size == 0  # קובץ ריק = חדש (צריך כותרת)
    if is_new:
        fieldnames = CATEGORY_FIELDS[category]
    else:
        with open(path, "r", encoding="utf-8", newline="") as f:
            existing_header = next(csv.reader(f), None)
        fieldnames = existing_header or CATEGORY_FIELDS[category]
    with open(path, "a", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore", restval="")
        if is_new:
            writer.writeheader()
        writer.writerows(rows)


UNKNOWN_LOG_FIELDS = [
    "logged_at", "event_time", "src_category", "src_ip", "window", "pattern_id",
    "rf_label", "rf_confidence", "cluster_label", "cluster_distance", "methods_agree",
    "mitre", "commands",  # טכניקות MITRE ATT&CK שזוהו + דוגמה לפקודות שהתוקף הקליד (mitre_mapping.py)
    "activity",           # תקציר: כמה חיבורים / כניסות / פקודות היו בחלון
    "reason",             # למה unknown: low_confidence / rule_model_disagree / far_from_known
]


def _window_to_time(window):
    """מספר חלון -> שעת האירוע. חלונות של 10 שניות הם מספרים מעל 100 מיליון,
    חלונות ישנים של 60 שניות (feature_extractor.py) מתחת. מוצג בשעה המקומית
    האמיתית (קיץ או חורף) — ראה cowrie_clock.py."""
    try:
        w = int(float(window))
    except (TypeError, ValueError):
        return ""
    seconds = w * (10 if w > 100_000_000 else 60)
    return cowrie_clock.local_str(seconds)


def migrate_unknown_log():
    """חד-פעמי: קובץ unknown_events.csv מגרסה קודמת (בלי event_time /
    pattern_id) מומר לסכימה החדשה. השורות הישנות נשמרות כולן; event_time
    מחושב מה-window (כשיש), ו-pattern_id נמצא מתוך ddos.csv / port_scanning.csv
    לפי (IP, חלון). גיבוי של הקובץ המקורי נשמר לידו."""
    if not UNKNOWN_LOG_PATH.exists():
        return
    with open(UNKNOWN_LOG_PATH, "r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        header = reader.fieldnames or []
        if header == UNKNOWN_LOG_FIELDS:
            return
        old_rows = list(reader)

    lookup = {}
    import pandas as pd
    for category in ("ddos", "port_scanning"):
        wanted = {(r.get("src_ip"), str(r.get("window"))) for r in old_rows
                  if r.get("src_category") == category and r.get("window")}
        path = CATEGORY_CSV_FILE[category]
        if not wanted or not path.exists():
            continue
        df = pd.read_csv(path)
        keys = list(zip(df["src_ip"].astype(str), df["window"].astype(str)))
        mask = pd.Series([k in wanted for k in keys], index=df.index)
        if mask.any():
            sub = df[mask]
            pids = pattern_ids_for_frame(category, sub)
            for (ip, w), pid in zip(zip(sub["src_ip"].astype(str), sub["window"].astype(str)), pids):
                lookup[(category, ip, w)] = pid

    backup = UNKNOWN_LOG_PATH.with_name(f"unknown_events.before_migration_{time.strftime('%Y%m%d_%H%M%S')}.csv")
    shutil.copy2(UNKNOWN_LOG_PATH, backup)
    tmp = UNKNOWN_LOG_PATH.with_suffix(".tmp")
    with open(tmp, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=UNKNOWN_LOG_FIELDS, extrasaction="ignore", restval="")
        writer.writeheader()
        for r in old_rows:
            r = dict(r)
            if not r.get("event_time"):
                r["event_time"] = _window_to_time(r.get("window"))
            if not r.get("pattern_id"):
                r["pattern_id"] = lookup.get((r.get("src_category"), r.get("src_ip"), str(r.get("window"))), "")
            writer.writerow(r)
    os.replace(tmp, UNKNOWN_LOG_PATH)
    print(f"[*] unknown_events.csv עודכן לסכימה החדשה ({len(old_rows)} שורות נשמרו, "
          f"ל-{sum(1 for r in old_rows if (r.get('src_category'), r.get('src_ip'), str(r.get('window'))) in lookup)} "
          f"מהן נמצא מזהה דפוס). גיבוי: {backup.name}")


def backfill_unknown_evidence():
    """חד-פעמי: לשורות unknown שנרשמו לפני שנשמרו הראיות (טכניקות MITRE, פקודות,
    תקציר פעילות) — מוצאים את האירועים המקוריים שלהן בלוגים של Cowrie לפי
    (IP, חלון זמן), ומשלימים. שורה שנבדקה מסומנת, כך שזה לא רץ שוב."""
    if not UNKNOWN_LOG_PATH.exists():
        return
    with open(UNKNOWN_LOG_PATH, "r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        header = reader.fieldnames or []
        rows = list(reader)
    need = defaultdict(list)
    for i, r in enumerate(rows):
        if r.get("activity"):
            continue
        try:
            w = int(float(r.get("window") or ""))
        except ValueError:
            continue
        need[(r.get("src_ip"), w)].append(i)
    if not need:
        return

    started = time.time()
    dates = set()
    for _ip, w in need:
        secs = w * (10 if w > 100_000_000 else 60)
        for extra in (0, 86400):  # rotate בחצות: אירוע יכול להיות גם בקובץ של היום שאחרי
            dates.add(cowrie_clock.local_str(secs + extra, "%Y-%m-%d"))
    files = [COWRIE_JSON_PATH.parent / f"{COWRIE_JSON_PATH.name}.{d}" for d in sorted(dates)] + [COWRIE_JSON_PATH]
    files = [p for p in files if p.exists()]
    print(f"[*] משלים ראיות ל-{sum(len(v) for v in need.values())} שורות unknown ישנות "
          f"מתוך {len(files)} קבצי לוג (חד-פעמי, יכול לקחת דקה)...")
    ips = {ip for ip, _w in need}
    found = defaultdict(list)
    for path in files:
        with open(path, "rb") as fh:
            for raw in fh:
                try:
                    ev = json.loads(raw)
                except (json.JSONDecodeError, UnicodeDecodeError):
                    continue
                if ev.get("src_ip") not in ips or ev.get("eventid") not in ALL_RELEVANT_EVENTS:
                    continue
                try:
                    epoch = cowrie_clock.event_clock(ev)
                except Exception:
                    continue
                for key in ((ev["src_ip"], int(epoch // 10)), (ev["src_ip"], int(epoch // 60))):
                    if key in need:
                        found[key].append(ev)

    filled = 0
    for key, idxs in need.items():
        evs = found.get(key, [])
        techs = ";".join(t["id"] for t in mitre_mapping.suggest_techniques(evs)) or "-"
        cmds = _commands_sample(evs)
        activity = mitre_mapping.activity_summary(evs) or "לא נמצאו אירועים בלוג"
        for i in idxs:
            rows[i]["mitre"], rows[i]["commands"], rows[i]["activity"] = techs, cmds, activity
            filled += 1 if evs else 0
    fields = header if "activity" in header else UNKNOWN_LOG_FIELDS
    tmp = UNKNOWN_LOG_PATH.with_suffix(".tmp")
    with open(tmp, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore", restval="")
        writer.writeheader()
        writer.writerows(rows)
    os.replace(tmp, UNKNOWN_LOG_PATH)
    print(f"[*] הושלמו ראיות ל-{filled} שורות (מתוך {sum(len(v) for v in need.values())}) "
          f"ב-{time.time() - started:.0f} שניות.")


def _safe_text(text):
    """טקסט שהגיע מהתוקף: בלי תווי בקרה (NUL, טאב, שורה חדשה), ואם הוא מתחיל
    ב-= + - @ מוסיפים ' בהתחלה — אחרת Excel מריץ אותו כנוסחה כשפותחים את ה-CSV
    (CSV injection)."""
    text = " ".join("".join(ch if ch.isprintable() else " " for ch in str(text)).split())
    return "'" + text if text[:1] in ("=", "+", "-", "@") else text


def _commands_sample(events, max_commands=5, max_len=300):
    """הפקודות שהתוקף הקליד בחלון (טקסט בלבד, בשורה אחת) — הראיה לאנליסט."""
    cmds = [_safe_text(e.get("input", "")) for e in events if e.get("eventid") == "cowrie.command.input"]
    return _safe_text(" ; ".join(c[:80] for c in cmds[:max_commands])[:max_len])


def _upgrade_unknown_header():
    """יומן שנוצר לפני שנוספה עמודה (למשל reason) — נכתב מחדש פעם אחת עם הכותרת החדשה
    (העמודה החדשה ריקה בשורות הישנות). בלי זה שורה חדשה עם עמודה נוספת "זזה" מול הכותרת הישנה,
    והדשבורד מדלג עליה."""
    try:
        with open(UNKNOWN_LOG_PATH, "r", encoding="utf-8", newline="") as f:
            header = next(csv.reader(f), None)
    except OSError:
        return
    if not header or header == UNKNOWN_LOG_FIELDS or not set(header) <= set(UNKNOWN_LOG_FIELDS):
        return
    tmp = UNKNOWN_LOG_PATH.with_suffix(".upgrade.tmp")
    with open(UNKNOWN_LOG_PATH, "r", encoding="utf-8", newline="") as src, \
            open(tmp, "w", encoding="utf-8", newline="") as dst:
        w = csv.DictWriter(dst, fieldnames=UNKNOWN_LOG_FIELDS, extrasaction="ignore", restval="")
        w.writeheader()
        for r in csv.DictReader(src):
            w.writerow(r)
    os.replace(tmp, UNKNOWN_LOG_PATH)
    print(f"[*] {UNKNOWN_LOG_PATH.name}: נוספו עמודות חדשות לכותרת ({', '.join(f for f in UNKNOWN_LOG_FIELDS if f not in header)})")


def _append_unknown(category, row, result, pid, events=()):
    """כותב שורה ליומן ה-unknown, בסכימה קבועה לכל הקטגוריות (בלי עמודות features,
    שמשתנות בין הקטגוריות), כדי שהדשבורד יוכל לקרוא אותו עם pd.read_csv."""
    UNKNOWN_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    if UNKNOWN_LOG_PATH.exists():
        _repair_partial_tail(UNKNOWN_LOG_PATH)
        _upgrade_unknown_header()
    is_new = not UNKNOWN_LOG_PATH.exists() or UNKNOWN_LOG_PATH.stat().st_size == 0
    out_row = {
        "logged_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "event_time": _window_to_time(row.get("window")),
        "src_category": category,
        "src_ip": row.get("src_ip"),
        "window": row.get("window", ""),
        "pattern_id": pid,
        "rf_label": result["rf_label"],
        "rf_confidence": result["rf_confidence"],
        "cluster_label": result["cluster_label"],
        "cluster_distance": result["cluster_distance"],
        "methods_agree": result["methods_agree"],
        "reason": result.get("reason") or "",
        "mitre": ";".join(list(dict.fromkeys([t["id"] for t in mitre_mapping.suggest_techniques(events)]
                                             + list(result.get("extra_mitre") or [])))) or "-",
        "commands": _commands_sample(events),
        "activity": mitre_mapping.activity_summary(events) or "-",
    }
    with open(UNKNOWN_LOG_PATH, "a", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=UNKNOWN_LOG_FIELDS, extrasaction="ignore")
        if is_new:
            writer.writeheader()
        writer.writerow(out_row)


# חלונות שנסגרו לאחרונה — נשמרים כמה חלונות אחורה כ"הקשר" לחישוב DDoS:
# traffic_spike_ratio משווה ל-5 החלונות הקודמים של אותו IP, ו-sync_score /
# geo_distribution_entropy בודקים IP-ים אחרים *באותו* חלון. בלי ההקשר הזה
# (רק החלונות שעוד פתוחים) שלושת ה-features האלה יוצאים במסלול המהיר תמיד 1.0 / 0 / 0,
# שונה ממה שהמודל ראה באימון.
_recent_closed = {}
CONTEXT_KEEP_WINDOWS = 6


def finalize_and_score(closed_buckets, pending_for_context, scorer, net_stats, seen_ips, retrain_state):
    """מחשב features לכל חלון שנסגר (באמצעות בדיוק אותן הפונקציות
    מ-attack_parser.py / feature_extractor.py — אין הכפלת לוגיקה), מסווג
    מיידית מול המודל הקיים (בלי לאמן), וכותב לקבצי ה-CSV. שורות עם ביטחון
    נמוך מסומנות unknown ונכתבות גם ל-data/unknown_events.csv.
    מחזיר (שורות שנכתבו, מהן unknown, שורות שדולגו כי כבר נכתבו בעבר)."""
    global _recent_closed
    counts = {"written": 0, "unknown": 0, "skipped": 0}

    # מפתחות פנימיים "ip|window" -> tuple (ip, window) כמו ש-compute_ddos_features מצפה
    closed_full = {_parse_bucket_key(k): v for k, v in closed_buckets.items()}
    # הגלאים (וההקשר ל-DDoS) רואים רק את האירועים שהם בודקים — בדיוק כמו באימון
    closed_parsed = {k: d for k, d in ((k, _detector_events(v)) for k, v in closed_full.items()) if d}
    every_bucket = dict(_recent_closed)
    every_bucket.update(closed_parsed)
    for k, v in pending_for_context.items():
        d = _detector_events(v)
        if d:
            every_bucket[_parse_bucket_key(k)] = d
    # compute_ddos_features צריכה רק את החלון עצמו ו-5 החלונות שלפניו. מעבירים לה
    # רק אותם (ולא את כל החלונות) — אחרת אחרי עצירה ארוכה, עם אלפי חלונות
    # שמחכים, החישוב גדל בריבוע (דקות).
    by_window = defaultdict(dict)
    for (b_ip, b_w), evs in every_bucket.items():
        by_window[b_w][(b_ip, b_w)] = evs
    _ctx_cache = {}

    def ctx_for(w):
        if w not in _ctx_cache:
            ctx = {}
            for ww in range(w - 5, w + 1):
                ctx.update(by_window.get(ww, {}))
            _ctx_cache[w] = ctx
        return _ctx_cache[w]

    # חלונות שיש בהם רק פעילות שהגלאים לא בודקים (למשל רק ממסר) — unknown ישר
    for (ip, window), full in sorted(closed_full.items(), key=lambda kv: kv[0][1]):
        if (ip, window) not in closed_parsed:
            _score_uninspected_only(ip, window, full, retrain_state, counts)

    # לפי סדר הזמן (כמו בהרצה הרגילה של feature_extractor.py)
    for (ip, window), events in sorted(closed_parsed.items(), key=lambda kv: kv[0][1]):
        window_key = (ip, window)

        # brute_force — רק אם יש בחלון אירועי login (כמו ב-attack_parser.py main())
        login_events = [e for e in events if e["eventid"] in ("cowrie.login.failed", "cowrie.login.success")]
        # כל 4 הגלאים של החלון נאספים קודם ומוכרעים יחד (_score_window): "תקין אבל רחוק"
        # בגלאי אחד מוסבר כשגלאי אחר באותו חלון זיהה תקיפה.
        items = []   # (קטגוריה, שורה)
        claimed = []
        ip_was_new = ip not in seen_ips
        try:
            if login_events and _claim_row("brute_force", ip, window):
                claimed.append("brute_force")
                items.append(("brute_force", attack_parser.compute_features(ip, events, window_key, net_stats)))
            elif login_events:
                counts["skipped"] += 1
            if _claim_row("ddos", ip, window):
                claimed.append("ddos")
                items.append(("ddos", feature_extractor.compute_ddos_features(ip, events, window_key, ctx_for(window),
                                                                             net_stats)))
            else:
                counts["skipped"] += 1
            if _claim_row("port_scanning", ip, window):
                claimed.append("port_scanning")
                # החלון הבא של אותו IP (נסגר עכשיו או עוד ב-pending) — האם החיבור בסוף החלון נכנס מיד אחר כך
                items.append(("port_scanning", feature_extractor.compute_port_scanning_features(
                    ip, events, window_key, net_stats, every_bucket.get((ip, window + 1), ()))))
            else:
                counts["skipped"] += 1
            if _claim_row("ip_anomalies", ip, window):
                claimed.append("ip_anomalies")
                # new_ip_seen משנה את seen_ips, ולכן מחושב רק אם השורה באמת תיכתב
                items.append(("ip_anomalies", feature_extractor.compute_ip_anomalies_features(ip, events, seen_ips)))
            else:
                counts["skipped"] += 1
        except Exception:
            for cat in claimed:
                _unclaim_row(cat, ip, window)
            if ip_was_new:
                seen_ips.discard(ip)
            raise
        try:
            _score_window(items, ip, window, scorer, retrain_state, counts, closed_full.get((ip, window), events))
        except Exception:
            # הכתיבה נכשלה (למשל CSV פתוח ב-Excel) והחלון יחושב שוב במחזור הבא — אם שורת
            # ip_anomalies לא נכתבה, ה-IP חוזר להיות "חדש", אחרת בניסיון החוזר new_ip_seen היה יוצא 0.
            if ip_was_new and f"ip_anomalies|{ip}|{window}" not in _written:
                seen_ips.discard(ip)
            raise

    if closed_parsed:
        _recent_closed.update(closed_parsed)
        newest = max(w for _ip, w in _recent_closed)
        _recent_closed = {k: v for k, v in _recent_closed.items() if k[1] >= newest - CONTEXT_KEEP_WINDOWS}

    return counts["written"], counts["unknown"], counts["skipped"]


def _processed_log_bytes(tail_state):
    """(path, עד איזה בית) של מה ש-auto_retrain כבר קרא, + הארכיון שלפניו (לשעה שחוצה חצות)."""
    archives = sorted(p for p in COWRIE_JSON_PATH.parent.glob(COWRIE_JSON_PATH.name + ".*")
                      if p.is_file() and not p.name.endswith((".gz", ".bak", ".tmp")))
    offset = int((tail_state or {}).get("offset", 0) or 0)
    inode = (tail_state or {}).get("inode")
    current = COWRIE_JSON_PATH if COWRIE_JSON_PATH.exists() else None
    if current is not None and (not inode or current.stat().st_ino == inode):
        return ([(archives[-1], None)] if archives else []) + [(current, offset)]
    old = next((p for p in archives if inode and p.stat().st_ino == inode), None)
    if old is None:
        return []
    before = [p for p in archives if p.name < old.name][-1:]
    return [(p, None) for p in before] + [(old, offset)]


def seed_slow_bruteforce_history(tail_state=None, pending=None):
    """Brute-Force ו-Port Scan איטיים וכניסה חוזרת סופרים את השעה האחרונה. אחרי הפעלה מחדש ההיסטוריה
    נטענת מהלוג — אבל רק ממה שכבר עובד (עד ה-offset השמור), ובלי חלונות שעוד מחכים ב-pending: חלונות
    שהצטברו בזמן שהמערכת הייתה כבויה נרשמים כרגיל, לפי הסדר, עם כל השעה שלפניהם."""
    skip = {_parse_bucket_key(k) for k in (pending or {})}
    pending_events = {_parse_bucket_key(k): v for k, v in (pending or {}).items()}
    by_window = defaultdict(list)
    for path, upto in _processed_log_bytes(tail_state):
        try:
            with open(path, "rb") as f:
                data = f.read() if upto is None else f.read(upto)
        except OSError:
            continue
        for raw in data.splitlines():
            if b'"cowrie.login.' not in raw and b'"cowrie.session.connect"' not in raw:
                continue
            try:
                ev = json.loads(raw)
                t = attack_parser.event_time(ev)
            except Exception:
                continue
            key = (ev.get("src_ip"), int(t // WINDOW_SECONDS))
            if key not in skip:
                by_window[key].append((t, ev))
    if not by_window:
        return
    newest = max(w for _ip, w in by_window)
    keep_from = newest - 2 * attack_parser.SLOW_BF_HORIZON_SECONDS // WINDOW_SECONDS
    for (ip, w), items in sorted(by_window.items(), key=lambda kv: kv[0][1]):
        if w < keep_from:
            continue
        evs = [ev for _t, ev in items]
        attack_parser.record_attempts(ip, w, [(t, str(ev.get("password", ""))) for t, ev in items
                                              if str(ev.get("eventid", "")).startswith("cowrie.login.")])
        attack_parser.record_successes(ip, w, [(t, f"{ev.get('username', '')}:{ev.get('password', '')}") for t, ev in items
                                               if ev.get("eventid") == "cowrie.login.success"])
        nxt = [ev for _t, ev in by_window.get((ip, w + 1), ())] or pending_events.get((ip, w + 1), ())
        feature_extractor.record_probes(ip, w, feature_extractor.probe_connect_times(evs, nxt))


def _detector_events(events):
    return [e for e in events if e.get("eventid") not in UNINSPECTED_EVENTS]


def uninspected_pattern_id(events):
    """מזהה דפוס אחד לכל סוג פעילות שהגלאים לא בודקים (למשל "direct-tcpip") — כדי שתיוג ידני של
    האנליסט יחול על כל החלונות מהסוג הזה, ולא על דפוס ה-features של גלאי אחר (שמשותף לחלונות תקינים)."""
    kinds = sorted({str(e.get("eventid", "")).split(".")[1] for e in events
                    if e.get("eventid") in UNINSPECTED_EVENTS})
    return pattern_id("uninspected", {k: 1 for k in kinds}) if kinds else None


def special_unknown(events, ip, window):
    """חלון שהוא unknown בגלל מה שקרה בו, לא בגלל המודל: (סיבה, מזהה דפוס, טכניקות MITRE נוספות) או None.
    ממסר (פעילות ש-4 הגלאים לא בודקים) קודם; אחר כך כניסה חוזרת (20+ בשעה עם אותה סיסמה)."""
    upid = uninspected_pattern_id(events)
    if upid:
        return REASON_UNINSPECTED, upid, []
    if attack_parser.is_repeated_login(ip, window):
        return REASON_REPEATED_LOGIN, pattern_id("uninspected", {"repeated_login": 1}), ["T1078"]
    return None


_EMPTY_RESULT = {"rf_label": "-", "rf_confidence": "", "cluster_label": "-", "cluster_distance": "",
                 "methods_agree": "", "reason": REASON_UNINSPECTED}


def _score_uninspected_only(ip, window, events, retrain_state, counts):
    """חלון שאין בו אף אירוע שהגלאים בודקים — רק למשל בקשות ממסר. אין שורות CSV (אין features),
    רק רישום ל-unknown (אלא אם האנליסט כבר תייג את סוג הפעילות הזה)."""
    if not _claim_row("ip_anomalies", ip, window):   # אותו יומן — לא נרשם פעמיים אחרי הפעלה מחדש
        return
    upid = uninspected_pattern_id(events)
    if _manual_labels.get(upid):
        _count_decision(retrain_state, DECISION_MANUAL, 0.0)
        return
    _count_decision(retrain_state, DECISION_UNKNOWN, 0.0)
    _append_unknown("ip_anomalies", {"src_ip": ip, "window": window}, dict(_EMPTY_RESULT), upid, events)
    counts["unknown"] += 1


def _count_decision(retrain_state, source, took_ms):
    """כמה חלונות הוכרעו בכל מסלול, וכמה זמן לקח בממוצע — מוצג בדשבורד."""
    d = retrain_state.setdefault("decisions", {})
    ms = retrain_state.setdefault("decision_ms", {})
    d[source] = d.get(source, 0) + 1
    ms[source] = round(ms.get(source, 0.0) + took_ms, 3)


def _decide(category, row, window, scorer, retrain_state):
    """ההחלטה לשורה אחת (בלי לכתוב): מסלול מהיר / איטי / unknown, ותיוג ידני מעל הכל.
    row["label"] נשאר התווית מבוססת-הכללים (לאימון הבא); ההחלטה נכתבת בעמודות נפרדות."""
    row.setdefault("window", window)
    pid = pattern_id(category, row)
    manual = _manual_labels.get(pid)
    result = None
    if scorer.is_ready:
        t0 = time.perf_counter()
        result = scorer.score_row_combined(row, pid=pid, rule_label=row.get("label"))
        took_ms = (time.perf_counter() - t0) * 1000
        row["ml_predicted_label"] = result["rf_label"]
        row["ml_confidence"] = result["rf_confidence"]
        row["cluster_predicted_label"] = result["cluster_label"]
        row["cluster_distance"] = result["cluster_distance"]
        row["methods_agree"] = result["methods_agree"]
        row["final_label"] = result["final_label"]
        row["decision_source"] = result["decision_source"]
        if manual:
            row["final_label"] = manual   # האנליסט כבר תייג את הדפוס הזה — ההחלטה שלו קובעת
            row["decision_source"] = DECISION_MANUAL
        result["took_ms"] = took_ms
    else:
        # אין עדיין מודל מאומן — השורה נכתבת עם התווית מבוססת-הכללים בלבד
        for f in ("ml_predicted_label", "ml_confidence", "cluster_predicted_label",
                  "cluster_distance", "methods_agree", "final_label", "decision_source"):
            row[f] = ""
        if manual:
            row["final_label"] = manual
            row["decision_source"] = DECISION_MANUAL
    return pid, result


def _score_window(items, ip, window, scorer, retrain_state, counts, events=()):
    """מכריע את כל השורות (גלאים) של חלון אחד, ואז כותב. "תקין אבל רחוק" (far_from_known)
    בגלאי אחד אינו unknown כשגלאי אחר באותו חלון זיהה תקיפה: ההבדל מוסבר ע"י התקיפה הזו
    (למשל גלאי ה-Port Scan "רואה" הצפת DDoS כהרבה חיבורים). הכל עטוף: אם משהו נכשל, השורות
    שעוד לא נכתבו משתחררות מהיומן ויחושבו במחזור הבא."""
    if not items:
        return
    written = set()
    try:
        decided = [(cat, row) + _decide(cat, row, window, scorer, retrain_state) for cat, row in items]

        def _decision(row):
            # עוד אין מודל (הפעלה ראשונה / אחרי בנייה מחדש): final_label ריק, והתווית של הכלל היא
            # ההחלטה — אחרת חלון שהכלל זיהה בו תקיפה (למשל הורדת נוזקה) נרשם unknown בגלל "כניסה חוזרת".
            return row.get("final_label") or (row.get("label") if not scorer.is_ready else None)

        found = next((_decision(row) for _c, row, _p, _r in decided if is_attack_label(_decision(row))), None)
        if found:
            for cat, row, _pid, res in decided:
                if (res is not None and res.get("reason") == REASON_FAR and res.get("rf_label") == "normal"
                        and row.get("decision_source") != DECISION_MANUAL):
                    row["final_label"] = res["final_label"] = "normal"
                    row["decision_source"] = res["decision_source"] = DECISION_SLOW
                    res["reason"] = None
                    res["explained_by"] = found
        # פעילות שהגלאים לא בודקים (ממסר) ואף גלאי לא זיהה תקיפה — לא "תקין": unknown עם הצעת
        # MITRE, או התווית שהאנליסט כבר נתן לסוג הפעילות הזה. נרשם פעם אחת, על שורת ip_anomalies.
        special = special_unknown(events, ip, window)
        if special and not found and decided:
            why, upid, extra_mitre = special
            cat, row, _pid, res = next((d for d in decided if d[0] == "ip_anomalies"), decided[-1])
            manual = _manual_labels.get(upid)
            if res is None:
                res = dict(_EMPTY_RESULT)
                decided = [d if d[1] is not row else (d[0], d[1], d[2], res) for d in decided]
            if manual:
                row["final_label"] = res["final_label"] = manual
                row["decision_source"] = res["decision_source"] = DECISION_MANUAL
            else:   # גם אם המודל כבר אמר unknown — הסיבה הזו מדויקת יותר, וכל החלונות האלה דפוס אחד
                row["final_label"] = res["final_label"] = UNKNOWN_LABEL
                row["decision_source"] = res["decision_source"] = DECISION_UNKNOWN
                res["reason"] = why
                res["log_pid"] = upid
                res["extra_mitre"] = extra_mitre
        for cat, row, pid, res in decided:
            _append_rows(cat, [row])
            written.add(cat)
            retrain_state["rows_since_full_retrain"] += 1
            counts["written"] += 1
            if res is not None:
                _count_decision(retrain_state, row["decision_source"], res.get("took_ms", 0.0))
                if row["final_label"] == UNKNOWN_LABEL:
                    _append_unknown(cat, row, res, res.get("log_pid") or pid, events)
                    counts["unknown"] += 1
    except Exception:
        for cat, _row in items:
            if cat not in written:
                _unclaim_row(cat, ip, window)
        raise


# ---------------------------------------------------------------------------
# מסלול איטי: אימון מלא מחדש, לפי לוח-זמנים (לא בכל אירוע)
# ---------------------------------------------------------------------------

_retrain_proc = None      # תהליך ml_classifier.py שרץ כרגע ברקע (או None)
_retrain_errfile = None
_retrain_started = 0.0


def retrain_running():
    return _retrain_proc is not None


def maybe_run_full_retrain(retrain_state, scorer, force=False):
    """מסלול איטי ברקע: מפעיל את ml_classifier.py כתהליך נפרד וחוזר מיד, כדי
    שהמסלול המהיר ימשיך לסווג בזמן האימון. בכל מחזור בודקים אם האימון הסתיים.
    האימון רץ על עותק (snapshot) של 4 קבצי ה-CSV, כדי שלא יקרא קובץ שהמסלול
    המהיר כותב אליו באותו רגע."""
    global _retrain_proc, _retrain_errfile, _retrain_started

    if _retrain_proc is not None:
        rc = _retrain_proc.poll()
        if rc is None:
            return False  # עדיין מתאמן — ממשיכים כרגיל
        took = time.time() - _retrain_started
        _retrain_proc = None
        if _retrain_errfile is not None:
            _retrain_errfile.close()
            _retrain_errfile = None
        if rc != 0:
            err = RETRAIN_STDERR_PATH.read_text(encoding="utf-8", errors="ignore") if RETRAIN_STDERR_PATH.exists() else ""
            if rc < 0 and not err.strip():
                err = (f"האימון נעצר (signal {-rc}) — עצירה של המערכת" if -rc in (signal.SIGTERM, signal.SIGINT)
                       else f"התהליך נהרג (signal {-rc}) — בדרך כלל חוסר זיכרון")
            print(f"[!] ml_classifier.py נכשל אחרי {took:.1f}s:\n{err[-2000:]}")
            retrain_state["last_retrain_error"] = err.strip()[-300:] or f"rc={rc}"
            return False
        print(f"[*] אימון מלא (ברקע) הושלם ב-{took:.1f}s. המודל המעודכן נטען.")
        retrain_state.pop("last_retrain_error", None)
        retrain_state["last_retrain_seconds"] = round(took, 1)
        retrain_state["last_full_retrain_ts"] = time.time()
        scorer.reload()
        return True

    elapsed = time.time() - retrain_state.get("last_full_retrain_ts", 0)
    due_by_time = elapsed >= FULL_RETRAIN_INTERVAL_SECONDS
    due_by_rows = retrain_state.get("rows_since_full_retrain", 0) >= FULL_RETRAIN_MIN_NEW_ROWS
    if not (force or due_by_time or due_by_rows):
        return False

    print(f"[*] מתחיל אימון מלא ברקע (ml_classifier.py) — "
          f"{retrain_state.get('rows_since_full_retrain', 0)} שורות חדשות מאז הפעם הקודמת...")
    RETRAIN_SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True)
    for path in CATEGORY_CSV_FILE.values():
        if path.exists():
            shutil.copy2(path, RETRAIN_SNAPSHOT_DIR / path.name)
    # שורות שייכתבו מעכשיו ייספרו לסבב האימון הבא
    retrain_state["rows_since_full_retrain"] = 0
    retrain_state["last_full_retrain_ts"] = time.time()
    _retrain_started = time.time()
    _retrain_errfile = open(RETRAIN_STDERR_PATH, "w", encoding="utf-8")
    _retrain_proc = subprocess.Popen(
        [sys.executable, str(PROJECT_DIR / "ml_classifier.py"),
         "--datadir", str(RETRAIN_SNAPSHOT_DIR), "--outdir", str(MODELS_DIR)],
        stdout=subprocess.DEVNULL,
        stderr=_retrain_errfile,
        cwd=str(PROJECT_DIR),
    )
    return False


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--once", action="store_true", help="מחזור בודד (לבדיקה), בלי לולאה אינסופית")
    parser.add_argument("--force-full-retrain", action="store_true",
                         help="להריץ אימון מלא מיד במחזור הראשון, גם אם עוד לא עבר הזמן/כמות השורות")
    args = parser.parse_args()

    print(f"=== auto_retrain.py — מסלול מהיר כל {FAST_INTERVAL_SECONDS}s, "
          f"מסלול איטי (אימון מלא) כל {FULL_RETRAIN_INTERVAL_SECONDS // 60} דק' "
          f"או כל {FULL_RETRAIN_MIN_NEW_ROWS} שורות חדשות ===")
    print(f"קורא מ: {COWRIE_JSON_PATH}")

    tail_state, pending, retrain_state = load_state()
    load_written_journal()
    seed_slow_bruteforce_history(tail_state, pending)
    migrate_unknown_log()
    backfill_unknown_evidence()
    refresh_manual_labels()
    if _manual_labels:
        print(f"[*] {len(_manual_labels)} דפוסים מתויגים ידנית נטענו מ-{MANUAL_LABELS_PATH.name}")
    scorer = LiveScorer(models_dir=str(MODELS_DIR))
    seen_ips = feature_extractor._load_seen_ips()
    flags = {"force_retrain": args.force_full_retrain}

    # עצירה מסודרת: Ctrl+C / kill / סגירת החלון לא קוטעים כתיבה באמצע —
    # המחזור הנוכחי מסתיים, המצב נשמר, ורק אז יוצאים. ה-handler רק מדליק דגל (בלי מנעולים,
    # בלי הדפסה ובלי יציאה מיידית — גם אות שני, למשל מהשומר של start_all, לא קוטע כתיבה).
    # עצירה מיידית אמיתית: kill -9 / wsl --shutdown.
    def _on_signal(signum, _frame):
        flags["stop"] = signum
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        try:
            # אות שהוגדר "להתעלם" (למשל HUP תחת nohup, כדי שסגירת חלון לא תעצור) — נשאר כך
            if sig == signal.SIGTERM or signal.getsignal(sig) is not signal.SIG_IGN:
                signal.signal(sig, _on_signal)
        except (ValueError, OSError):
            pass

    while not flags.get("stop"):
        cycle_start = time.time()
        cycle_error = None
        try:
            tail_state, pending = _run_cycle(tail_state, pending, retrain_state, scorer, seen_ips, flags)
        except Exception as e:
            # מחזור אחד שנכשל (למשל CSV פתוח ב-Excel ונעול) לא עוצר את המערכת:
            # מדווחים וממשיכים — החלונות שלא נכתבו יחכו למחזור הבא.
            cycle_error = f"{type(e).__name__}: {e}"
            print(f"[!] {time.strftime('%H:%M:%S')} שגיאה במחזור — {cycle_error}. ממשיכים במחזור הבא.")
        try:
            _save_json(HEARTBEAT_PATH, {
                "ts": time.time(), "ok": cycle_error is None, "error": cycle_error,
                "retrain_running": retrain_running(),
                "last_full_retrain_ts": retrain_state.get("last_full_retrain_ts", 0),
                "last_retrain_seconds": retrain_state.get("last_retrain_seconds"),
                "last_retrain_error": retrain_state.get("last_retrain_error"),
                "decisions": retrain_state.get("decisions", {}),
                "decision_ms": retrain_state.get("decision_ms", {}),
                "pid": os.getpid(),
            })
        except Exception:
            pass

        if args.once:
            break
        wake = cycle_start + FAST_INTERVAL_SECONDS
        while not flags.get("stop") and time.time() < wake:
            time.sleep(min(0.5, max(0.0, wake - time.time())))
    if flags.get("stop"):
        print(f"[*] התקבלה בקשת עצירה (signal {flags['stop']}) — auto_retrain נעצר בצורה מסודרת (המצב נשמר).")


_reviewed_model = None


def _maybe_review_unknowns(scorer):
    """אחרי כל מודל חדש (אימון ברקע, אימון ידני, או הפעלה) — קריאה חוזרת של יומן ה-unknown:
    מה שהמודל החדש כבר מזהה, או שדומה מאוד לתקיפה שזוהתה, מסומן ונרשם ב-data/corrections.csv."""
    global _reviewed_model
    if not scorer.is_ready or scorer.model_mtime == _reviewed_model:
        return
    _reviewed_model = scorer.model_mtime
    try:
        unknown_review.run(scorer, manual_labels=dict(_manual_labels))
    except Exception as e:   # בדיקה שנכשלה לא עוצרת את הסיווג
        print(f"[!] בדיקה חוזרת של unknown נכשלה ({type(e).__name__}: {e}) — תנסה שוב אחרי האימון הבא")


def _run_cycle(tail_state, pending, retrain_state, scorer, seen_ips, flags):
    """מחזור אחד של המסלול המהיר + בדיקת המסלול האיטי."""
    if not retrain_running():
        scorer.reload()  # זול (בודק mtime). בזמן אימון ברקע לא טוענים — הקבצים אולי באמצע כתיבה
        _maybe_review_unknowns(scorer)
    if refresh_manual_labels():
        print(f"[*] תיוג ידני חדש מהדשבורד ({len(_manual_labels)} דפוסים) — "
              f"חל מיד על אירועים חדשים, ואימון מלא יתחיל כדי שגם המודל ילמד אותו.")
        flags["force_retrain"] = True

    events, tail_state = tail_new_events(tail_state)
    if events:
        pending = add_events_to_pending(events, pending)

    closed, pending = pop_closed_windows(pending)
    if closed:
        # net_stats ריק כברירת מחדל (בלי --pcap, כמו בהרצה הרגילה של הסקריפטים)
        try:
            rows_written, unknown_written, skipped = finalize_and_score(
                closed, pending, scorer, net_stats={}, seen_ips=seen_ips, retrain_state=retrain_state,
            )
        except Exception:
            # מחזירים את החלונות לתור; מה שכבר נכתב יזוהה ביומן ולא ייכתב פעמיים
            for key, evs in closed.items():
                pending[key] = evs
            save_state(tail_state, pending, retrain_state)
            raise
        print(f"[{time.strftime('%H:%M:%S')}] {len(closed)} חלונות נסגרו, "
              f"{rows_written} שורות נכתבו ({unknown_written} מהן unknown), "
              f"מודל {'טעון' if scorer.is_ready else 'עדיין לא קיים'}."
              + (f" {skipped} שורות כבר נכתבו בעבר — דולגו (בלי כפילויות)." if skipped else ""))
        feature_extractor._save_seen_ips(seen_ips)

    save_state(tail_state, pending, retrain_state)
    was_running = retrain_running()
    if not flags.get("stop"):   # בעצירה לא מתחילים אימון חדש (הוא היה ממשיך לרוץ לבד אחרי שיצאנו)
        maybe_run_full_retrain(retrain_state, scorer, force=flags["force_retrain"] and not was_running)
    if flags["force_retrain"] and not was_running and retrain_running():
        flags["force_retrain"] = False  # האימון המבוקש התחיל (אם אימון אחר רץ — מחכים שיסתיים)
    save_state(tail_state, pending, retrain_state)
    return tail_state, pending


if __name__ == "__main__":
    main()
