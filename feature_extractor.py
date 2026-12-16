#!/usr/bin/env python3
"""
feature_extractor.py
משלים את attack_parser.py: מחשב את 3 קטגוריות המאפיינים הנותרות
— DDoS/Botnet, Port Scanning, IP Anomalies/Malware —
ומייצא אותן ל-ddos.csv, port_scanning.csv, ip_anomalies.csv.

מבנה זהה בכוונה ל-attack_parser.py: קריאת cowrie.json כ-JSON Lines, קיבוץ
לפי (src_ip, חלון של 60 שניות), חישוב מאפיינים, כתיבת CSV עם עמודת label.

חלק מהמאפיינים דורשים מקורות שאינם קיימים ב-cowrie.json
בלבד:

    - מאפייני רשת גולמיים (payload sizes, TCP flags, כל הפורטים שנסרקו) —
      מגיעים מ-packet_capture.py, דרך קובץ pcap אופציונלי (--pcap).
      כשלא סופק pcap, מחושבת קירוב מבוסס Cowrie-בלבד, עם ציון has_network_capture=0
      בפלט כדי שיהיה ברור אילו שורות "מלאות" ואילו "מקורבות".
    - מאפייני העשרה חיצוניים (geo, blacklist, tor, vpn, malware hash) —
      מגיעים מ-enrichment.py (מצב mock כברירת מחדל, ראו שם).

שימוש:
    python3 feature_extractor.py var/log/cowrie/cowrie.json
    python3 feature_extractor.py var/log/cowrie/cowrie.json --pcap capture.pcap
"""

import argparse
import bisect
import csv
import json
import math
import sys
from collections import Counter, defaultdict
from pathlib import Path

import cowrie_clock
import enrichment
import packet_capture

WINDOW_SECONDS = 10   # כמו auto_retrain.py / attack_parser.py (היה 60 — רק בהרצה הידנית; תוקן 1.10)
COMMON_PORTS = {21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 8080}
PRIV_ESC_TOKENS = ("sudo", "su ", "su\t", "chmod", "chown")
MALWARE_DL_TOKENS = ("wget", "curl", "tftp", "ftp ")

RELEVANT_EVENTS = {
    "cowrie.session.connect",
    "cowrie.session.closed",
    "cowrie.login.failed",
    "cowrie.login.success",
    "cowrie.command.input",
    "cowrie.session.file_download",
    "cowrie.client.version",
}

SEEN_IPS_PATH = Path(__file__).parent / "data" / "seen_ips.json"


# ---------------------------------------------------------------------------
# Parsing / bucketing (תואם ל-attack_parser.py)
# ---------------------------------------------------------------------------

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


def bucket_by_ip_and_window(events, window_seconds=WINDOW_SECONDS):
    buckets = defaultdict(list)
    for ev in events:
        ts = ev.get("timestamp")
        if ts is None:
            continue
        try:
            epoch = cowrie_clock.event_clock(ev)   # לפי סדר הלוג (מעדכן את הרמז לשעה הכפולה)
        except Exception:
            continue
        window = int(epoch // window_seconds)
        key = (ev.get("src_ip", "unknown"), window)
        buckets[key].append(ev)
    return buckets


def shannon_entropy(items):
    """אנטרופיית שנון (bits) על פני התפלגות של items (רשימת מחרוזות/תווים)."""
    if not items:
        return 0.0
    counts = Counter(items)
    total = len(items)
    return round(
        -sum((c / total) * math.log2(c / total) for c in counts.values()), 3
    )


def _session_seconds(ev):
    """משך סשן מאירוע cowrie.session.closed. Cowrie (הגרסה אצלנו) כותב duration_ms; גרסאות
    ישנות כותבות duration בשניות. None = לא ידוע."""
    for key, scale in (("duration", 1.0), ("duration_ms", 1000.0)):
        v = ev.get(key)
        if v is None:
            continue
        try:
            return float(v) / scale
        except (TypeError, ValueError):
            return None
    return None


# כללי התיוג של DDoS / Port Scan: ספירה של "הרבה אירועים מהר" בלבד מתייגת Brute-Force מהיר גם
# כ-DDoS וגם כ-Port Scan, ולכן מפרידים לפי מה שהתוקף עושה: מי שמנסה להתחבר עם סיסמאות = Brute-Force בלבד; הצפת חיבורים בלי ניסיונות כניסה = DDoS;
# כמה חיבורים בלי ניסיון כניסה, לא בקצב הצפה = סריקה.
DDOS_MIN_CONNECTS = 16          # יותר מ-15 חיבורים בחלון של 10 שנ'
DDOS_MIN_CONNECT_RATE = 15.0    # חיבורים לשנייה (הצפה; סריקה מהירה אצלנו ~7–9/שנ')
SCAN_MIN_CONNECTS = 3           # לפחות 3 חיבורים בחלון בלי אף ניסיון כניסה
MAX_LOGINS_FOR_FLOOD = 1        # הצפה/סריקה = (כמעט) בלי ניסיונות כניסה


# Port Scan איטי: חיבור כל 2–5 שניות במקום הרבה בבת אחת — בחלון אחד יש 1–2 חיבורים, והכלל
# (3 בחלון) פספס את רובם (ground truth: 8%). לכן: אם מאותו IP היו בשעה האחרונה לפחות 10 חיבורים בלי
# שום ניסיון כניסה (נפתח ונסגר — "בודק מי מאזין"), והחלון הזה הוא עוד חיבור כזה — זו סריקה.
# אותו רעיון כמו ב-Brute-Force האיטי (10 בשעה). בדיקה מול ground truth: 715 מתוך 759 חלונות
# (לפני: 63); אזעקות שווא על רגיל 5 מתוך 1,220 (לפני: 3).
SLOW_SCAN_HORIZON_SECONDS = 3600
SLOW_SCAN_MIN_PROBES = 10

_probe_times = defaultdict(list)   # ip -> זמני חיבורים בלי ניסיון כניסה (שעון הפרויקט), ממוין
_probe_recorded = set()            # (ip, window) שכבר נספרו


def _login_sessions(events):
    # (אחרי הפעלה מחדש, הקשר שנשמר ב-state הוא רק מספר אירועים — [None, ...] — ולכן בודקים שזה dict)
    return {e.get("session") for e in events
            if isinstance(e, dict) and e.get("eventid") in ("cowrie.login.failed", "cowrie.login.success")
            and e.get("session")}


def probe_connect_times(window_events, next_window_events=()):
    """זמני החיבורים בחלון שבסשן שלהם לא היה ניסיון כניסה — לא בחלון הזה ולא בחלון שאחריו.
    בדיקה של החלון לבדו לא מספיקה: משתמש רגיל שהתחבר בשנייה 9.5 ונכנס שנייה אחר כך (הכניסה נופלת
    בחלון הבא) היה נספר כ"בדיקה", ומשתמש שנכנס כל דקה היה מסומן Port Scan איטי.
    הכניסה מגיעה בדרך כלל 1–3 שנ' אחרי החיבור, ולכן מספיק להסתכל חלון אחד קדימה."""
    login_sessions = _login_sessions(window_events) | _login_sessions(next_window_events or ())
    out = []
    for e in window_events:
        if e.get("eventid") == "cowrie.session.connect" and e.get("session") not in login_sessions:
            try:
                out.append(event_time(e))
            except Exception:
                continue
    return out


def record_probes(ip, window, times):
    if (ip, window) in _probe_recorded:
        return
    _probe_recorded.add((ip, window))
    lst = _probe_times[ip]
    for t in times:
        bisect.insort(lst, float(t))
    keep_from = (window + 1) * WINDOW_SECONDS - 2 * SLOW_SCAN_HORIZON_SECONDS
    if lst and lst[0] < keep_from:
        del lst[:bisect.bisect_left(lst, keep_from)]
    if len(_probe_recorded) > 200_000:
        _probe_recorded.clear()


def probes_last_hour(ip, window):
    lst = _probe_times.get(ip) or []
    end = (window + 1) * WINDOW_SECONDS
    return bisect.bisect_left(lst, end) - bisect.bisect_left(lst, end - SLOW_SCAN_HORIZON_SECONDS)


def _connect_profile(window_events):
    """(מספר חיבורים, חיבורים לשנייה, ניסיונות כניסה) בחלון — הבסיס לכללי DDoS ו-Port Scan."""
    all_ev = sorted(window_events, key=lambda e: e.get("timestamp", 0))
    connects = sum(1 for e in window_events if e["eventid"] == "cowrie.session.connect")
    logins = sum(1 for e in window_events if e["eventid"] in ("cowrie.login.failed", "cowrie.login.success"))
    rate = connects / _seconds_span(all_ev) if connects else 0.0
    return connects, rate, logins


def is_flood(window_events):
    connects, rate, logins = _connect_profile(window_events)
    return connects >= DDOS_MIN_CONNECTS and rate > DDOS_MIN_CONNECT_RATE and logins <= MAX_LOGINS_FOR_FLOOD


def _seconds_span(events_sorted):
    if len(events_sorted) < 2:
        return WINDOW_SECONDS
    try:
        t0 = _to_epoch(events_sorted[0]["timestamp"])
        t1 = _to_epoch(events_sorted[-1]["timestamp"])
        return max(t1 - t0, 1.0)
    except Exception:
        return WINDOW_SECONDS


def _load_seen_ips():
    if SEEN_IPS_PATH.exists():
        try:
            return set(json.loads(SEEN_IPS_PATH.read_text(encoding="utf-8")))
        except (json.JSONDecodeError, OSError):
            return set()
    return set()


def _save_seen_ips(seen):
    SEEN_IPS_PATH.parent.mkdir(parents=True, exist_ok=True)
    SEEN_IPS_PATH.write_text(json.dumps(sorted(seen)), encoding="utf-8")


# ---------------------------------------------------------------------------
# 4.1 DDoS / Botnet
# ---------------------------------------------------------------------------

def compute_ddos_features(ip, window_events, window_key, all_buckets, net_stats):
    all_ev = sorted(window_events, key=lambda e: e.get("timestamp", 0))
    duration = _seconds_span(all_ev)

    req_per_sec = round(len(all_ev) / duration, 3)

    net = net_stats.get(window_key, {})
    has_capture = bool(net)
    payload_size_variance = net.get("payload_size_variance", 0.0)
    avg_bytes_per_packet = net.get("avg_bytes_per_packet", 0.0)
    repetitive_requests = net.get("repetitive_requests", 0)

    closed = [e for e in window_events if e["eventid"] == "cowrie.session.closed"]
    connects = [e for e in window_events if e["eventid"] == "cowrie.session.connect"]
    known = [d for d in (_session_seconds(e) for e in closed) if d is not None]
    short_sessions = sum(1 for d in known if d < 1.0)
    connection_timeout_rate = round(short_sessions / len(known), 3) if known else 0.0

    _, window_idx = window_key
    # 5 החלונות הקודמים, וחלון שקט נספר כ-0 (אחרת פרץ אחרי שקט יוצא 1.0).
    # +1 במונה ובמכנה: בלי היסטוריה בכלל היחס = מספר האירועים + 1, ולא חלוקה באפס.
    same_ip_prev = [len(all_buckets.get((ip, window_idx - i), [])) for i in range(1, 6)]
    rolling_avg = sum(same_ip_prev) / len(same_ip_prev)
    traffic_spike_ratio = round((len(window_events) + 1) / (rolling_avg + 1), 3)

    # sync_score: כמה IP-ים אחרים פעילים באותו חלון-זמן בקצב דומה (עדות לבוטנט מתואם)
    other_ips_same_window = [
        len(evs) for (other_ip, w), evs in all_buckets.items() if w == window_idx and other_ip != ip
    ]
    if other_ips_same_window and len(window_events) > 0:
        similar = sum(
            1 for c in other_ips_same_window if abs(c - len(window_events)) / len(window_events) < 0.3
        )
        sync_score = round(similar / len(other_ips_same_window), 3)
    else:
        sync_score = 0.0

    failed_logins = [e for e in window_events if e["eventid"] == "cowrie.login.failed"]
    error_rate_generated = round(len(failed_logins) / len(all_ev), 3) if all_ev else 0.0

    active_ips_same_window = {
        other_ip for (other_ip, w) in all_buckets.keys() if w == window_idx
    }
    countries = [enrichment.country_for_ip(other_ip) for other_ip in active_ips_same_window]
    geo_distribution_entropy = shannon_entropy(countries)

    client_versions = [e.get("version", "") for e in window_events if e["eventid"] == "cowrie.client.version"]
    user_agent_entropy = shannon_entropy(client_versions) if client_versions else 0.0

    # הצפת חיבורים בלי ניסיונות כניסה, או תיאום בין כתובות — שוב בלי ניסיונות כניסה.
    # (Brute-Force מהיר הוא הרבה חיבורים עם סיסמאות — הוא נשאר רק Brute-Force.)
    _c, _r, logins = _connect_profile(window_events)
    coordinated = sync_score > 0.5 and len(all_ev) > 15 and logins <= MAX_LOGINS_FOR_FLOOD
    label = "ddos" if is_flood(window_events) or coordinated else "normal"

    return {
        "src_ip": ip,
        "window": window_idx,
        "req_per_sec": req_per_sec,
        "payload_size_variance": payload_size_variance,
        "sync_score": sync_score,
        "avg_bytes_per_packet": avg_bytes_per_packet,
        "connection_timeout_rate": connection_timeout_rate,
        "traffic_spike_ratio": traffic_spike_ratio,
        "repetitive_requests": repetitive_requests,
        "geo_distribution_entropy": geo_distribution_entropy,
        "error_rate_generated": error_rate_generated,
        "user_agent_entropy": user_agent_entropy,
        "has_network_capture": int(has_capture),
        "label": label,
    }


# ---------------------------------------------------------------------------
# 4.3 Port Scanning
# ---------------------------------------------------------------------------

def compute_port_scanning_features(ip, window_events, window_key, net_stats, next_window_events=()):
    """next_window_events: האירועים של אותו IP בחלון הבא (אם כבר ידועים) — רק כדי לדעת אם לחיבור
    שנפתח בסוף החלון הייתה כניסה מיד אחר כך (Port Scan איטי, ראה probe_connect_times)."""
    all_ev = sorted(window_events, key=lambda e: e.get("timestamp", 0))
    duration = _seconds_span(all_ev)

    connects = [e for e in window_events if e["eventid"] == "cowrie.session.connect"]
    closed = [e for e in window_events if e["eventid"] == "cowrie.session.closed"]
    failed_logins = [e for e in window_events if e["eventid"] == "cowrie.login.failed"]

    net = net_stats.get(window_key, {})
    has_capture = bool(net)

    if has_capture:
        unique_ports_accessed = net.get("unique_ports_accessed", 0)
        sequential_port_pattern = net.get("sequential_port_pattern", 0.0)
        incomplete_tcp_sessions = net.get("incomplete_tcp_sessions", 0)
        bytes_transferred = net.get("bytes_transferred", 0)
        concurrent_port_connections = net.get("concurrent_port_connections", 0)
        common_ports_ratio = net.get("common_ports_ratio", 0.0)
        unusual_flags_count = net.get("unusual_flags_count", 0)
        avg_connection_duration = net.get("avg_connection_duration", 0.0)
    else:
        # ללא capture ברמת רשת, Cowrie חושף רק את הפורט שהוא עצמו מאזין עליו
        # (2222/2223). זו קירוב, לא נתון מלא.
        dest_ports = {e.get("dst_port") for e in window_events if e.get("dst_port")}
        unique_ports_accessed = len(dest_ports) or 1
        sequential_port_pattern = 0.0
        incomplete_tcp_sessions = max(len(connects) - len(closed), 0)
        bytes_transferred = 0
        concurrent_port_connections = len(connects)
        common_ports_ratio = 1.0 if any(p in COMMON_PORTS for p in dest_ports) else 0.0
        unusual_flags_count = 0
        durations = [d for d in (_session_seconds(e) for e in closed) if d is not None]
        avg_connection_duration = round(sum(durations) / len(durations), 3) if durations else 0.0

    # כניסות שנכשלו + חיבורים שנסגרו תוך פחות משנייה בלי שום ניסיון כניסה (נפלו / נבדקו
    # ונסגרו).
    login_sessions = {e.get("session") for e in window_events
                      if e["eventid"] in ("cowrie.login.failed", "cowrie.login.success")}
    dropped = sum(1 for e in closed if e.get("session") not in login_sessions
                  and (_session_seconds(e) is not None and _session_seconds(e) < 1.0))
    failed_connections_count = len(failed_logins) + dropped
    scan_rate_per_sec = round(len(connects) / duration, 3) if connects else 0.0

    # בלי הקלטת רשת (pcap) Cowrie רואה רק את הפורטים שלו (2222/2223), ולכן התנאי "4 פורטים" אפשרי
    # רק עם pcap. בלי pcap: לפחות 3 חיבורים בחלון בלי אף ניסיון כניסה, ולא בקצב הצפה
    # (זה DDoS).
    connects_n, _rate, logins = _connect_profile(window_events)
    flood = is_flood(window_events)
    probing = connects_n >= SCAN_MIN_CONNECTS and logins == 0 and not flood
    slow_probing = 0
    window = window_key[1] if isinstance(window_key, tuple) and len(window_key) == 2 else None
    if isinstance(window, int):
        probe_times = probe_connect_times(window_events, next_window_events)
        record_probes(ip, window, probe_times)
        if probe_times and logins == 0 and not flood and probes_last_hour(ip, window) >= SLOW_SCAN_MIN_PROBES:
            slow_probing = 1
    label = "port_scan" if unique_ports_accessed >= 4 or probing or slow_probing else "normal"

    return {
        "src_ip": ip,
        "window": window_key[1],
        "unique_ports_accessed": unique_ports_accessed,
        "failed_connections_count": failed_connections_count,
        "avg_connection_duration": avg_connection_duration,
        "scan_rate_per_sec": scan_rate_per_sec,
        "sequential_port_pattern": sequential_port_pattern,
        "incomplete_tcp_sessions": incomplete_tcp_sessions,
        "bytes_transferred": bytes_transferred,
        "concurrent_port_connections": concurrent_port_connections,
        "common_ports_ratio": common_ports_ratio,
        "unusual_flags_count": unusual_flags_count,
        "has_network_capture": int(has_capture),
        "slow_probing_last_hour": slow_probing,   # Port Scan איטי — ראה SLOW_SCAN_*
        "label": label,
    }


# ---------------------------------------------------------------------------
# 4.4 IP Anomalies / Malware
# ---------------------------------------------------------------------------

def compute_ip_anomalies_features(ip, window_events, seen_ips):
    commands = [
        e.get("input", "") for e in window_events if e["eventid"] == "cowrie.command.input"
    ]
    downloads = [
        e for e in window_events if e["eventid"] == "cowrie.session.file_download"
    ]

    privilege_escalation_attempts = sum(
        1 for c in commands if any(tok in c for tok in PRIV_ESC_TOKENS)
    )
    malware_download_attempts = sum(
        1 for c in commands if any(tok in c for tok in MALWARE_DL_TOKENS)
    ) + len(downloads)

    known_malware_hashes = 0
    for dl in downloads:
        file_hash = dl.get("shasum") or dl.get("sha256") or dl.get("md5")
        if file_hash and enrichment.is_known_malware_hash(file_hash):
            known_malware_hashes += 1

    commands_entropy = shannon_entropy(list("".join(commands))) if commands else 0.0

    new_ip_seen = 0 if ip in seen_ips else 1
    seen_ips.add(ip)

    first_ts = window_events[0].get("timestamp") if window_events else None
    unusual_session_time = 0
    if first_ts is not None:
        try:
            hour = cowrie_clock.local_hour(_to_epoch(first_ts))   # השעה המקומית האמיתית
            unusual_session_time = 1 if (hour < 6 or hour >= 23) else 0
        except Exception:
            unusual_session_time = 0

    geo_risk = enrichment.geo_risk_score(ip)
    blacklisted = enrichment.is_blacklisted(ip)
    tor_node = enrichment.is_tor_node(ip)
    vpn_proxy = enrichment.is_vpn_proxy(ip)

    is_malicious = (
        privilege_escalation_attempts > 0
        or malware_download_attempts > 0
        or known_malware_hashes > 0
        or blacklisted == 1
    )
    label = "malicious" if is_malicious else "normal"

    return {
        "src_ip": ip,
        "geo_risk_score": geo_risk,
        "is_blacklisted": blacklisted,
        "is_tor_node": tor_node,
        "is_vpn_proxy": vpn_proxy,
        "privilege_escalation_attempts": privilege_escalation_attempts,
        "malware_download_attempts": malware_download_attempts,
        "known_malware_hashes": known_malware_hashes,
        "commands_entropy": commands_entropy,
        "new_ip_seen": new_ip_seen,
        "unusual_session_time": unusual_session_time,
        "label": label,
    }


# ---------------------------------------------------------------------------
# CSV writer + main
# ---------------------------------------------------------------------------

def write_csv(rows, out_path):
    if not rows:
        print(f"  (אין שורות עבור {out_path} — דילוג)")
        return
    with open(out_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    print(f"  נכתבו {len(rows)} שורות ל-{out_path}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("json_path", help="נתיב ל-cowrie.json")
    parser.add_argument("--pcap", help="נתיב אופציונלי לקובץ pcap (packet_capture.py)")
    parser.add_argument("--window", type=int, default=WINDOW_SECONDS)
    parser.add_argument("--outdir", default=".", help="תיקיית פלט ל-CSV-ים")
    args = parser.parse_args()

    events = parse_events(args.json_path)
    print(f"נטען {len(events)} אירועים רלוונטיים מתוך {args.json_path}")
    if not events:
        print("לא נמצאו אירועים — ודאו שה-Honeypot רץ ושהתבצעה תעבורה.")
        sys.exit(0)

    buckets = bucket_by_ip_and_window(events, args.window)

    net_stats = {}
    if args.pcap:
        print(f"מנתח לכידת רשת מ-{args.pcap} ...")
        net_stats = packet_capture.extract_network_stats(args.pcap, args.window)
    else:
        print("לא סופק --pcap: מאפייני רשת גולמיים (DDoS/Port-Scan) יחושבו בקירוב מ-Cowrie בלבד.")

    seen_ips = _load_seen_ips()

    ddos_rows, port_scan_rows, ip_anomaly_rows = [], [], []
    for (ip, window_idx), window_events in buckets.items():
        window_key = (ip, window_idx)
        ddos_rows.append(compute_ddos_features(ip, window_events, window_key, buckets, net_stats))
        port_scan_rows.append(compute_port_scanning_features(ip, window_events, window_key, net_stats,
                                                             buckets.get((ip, window_idx + 1), ())))
        ip_anomaly_rows.append(compute_ip_anomalies_features(ip, window_events, seen_ips))

    _save_seen_ips(seen_ips)

    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    print("כותב קבצי CSV:")
    write_csv(ddos_rows, outdir / "ddos.csv")
    write_csv(port_scan_rows, outdir / "port_scanning.csv")
    write_csv(ip_anomaly_rows, outdir / "ip_anomalies.csv")


if __name__ == "__main__":
    main()
