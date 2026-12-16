#!/usr/bin/env python3
"""
packet_capture.py
עטיפת Scapy ללכידת תעבורת רשת ברמת חבילה (packet-level) — עבור מאפיינים
שדורשים יותר מ-Cowrie logs בלבד: גודל payload, TCP flags, כל הפורטים
שנסרקו בפועל (גם כאלה ש-Cowrie לא מאזין עליהם), משך session, ועוד.

שני מצבי הפעלה:

    1. לכידה חיה (על שרת ה-Honeypot, דורש הרשאות root/CAP_NET_RAW):
       sudo python3 packet_capture.py --live --iface eth0 --duration 3600 \
           --out var/log/cowrie/capture.pcap

    2. ניתוח קובץ pcap קיים (למשל שנלכד עם tcpdump -w capture.pcap):
       python3 packet_capture.py --pcap capture.pcap --out network_stats.json

הפונקציה המרכזית ש-feature_extractor.py משתמש בה היא extract_network_stats(),
שמחזירה dict במבנה {(src_ip, window_index): {...stats...}} — אותו מבנה קיבוץ
בדיוק כמו ב-attack_parser.py, כך ששני המודולים מתחברים ישירות.

הערה: אם Scapy אינו מותקן, המודול עדיין ניתן לייבוא (import) — הפונקציות
שדורשות אותו יזרקו RuntimeError ברור רק כשבאמת קוראים להן, כדי לא לשבור
זרימות שרק צריכות את קבוצת הפונקציות הסטטיסטיות (למשל טעינת pcap שכבר עובד).
"""

import argparse
import json
import sys
from collections import defaultdict

import cowrie_clock

# חלונות של 10 שנ' ב"שעון הפרויקט" — כמו כל שאר המערכת (cowrie_clock.py), כדי שהמפתחות
# יתאימו לחלונות של Cowrie.
WINDOW_SECONDS = 10
COMMON_PORTS = {21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 8080}


def _require_scapy():
    try:
        import scapy.all as scapy_all  # noqa: F401
        return scapy_all
    except ImportError as exc:
        raise RuntimeError(
            "Scapy אינו מותקן. הריצו: pip install scapy"
        ) from exc


# ---------------------------------------------------------------------------
# Capture / parsing
# ---------------------------------------------------------------------------

def capture_live(iface, duration, out_pcap):
    """לוכד תעבורה חיה מממשק הרשת iface למשך duration שניות, כותב ל-out_pcap."""
    scapy_all = _require_scapy()
    print(f"[*] לוכד תעבורה על {iface} למשך {duration} שניות -> {out_pcap}")
    writer = scapy_all.PcapWriter(out_pcap, append=True, sync=True)
    try:
        scapy_all.sniff(iface=iface, timeout=duration, prn=writer.write, store=False)
    finally:
        writer.close()
    print("[*] לכידה הסתיימה.")


def parse_pcap(pcap_path):
    """קורא קובץ pcap ומחזיר רשימת רשומות חבילה (dict פשוט לכל חבילת IP)."""
    scapy_all = _require_scapy()
    packets = scapy_all.rdpcap(pcap_path)
    records = []
    for pkt in packets:
        if scapy_all.IP not in pkt:
            continue
        ip_layer = pkt[scapy_all.IP]
        rec = {
            "timestamp": float(pkt.time),
            "src_ip": ip_layer.src,
            "dst_ip": ip_layer.dst,
            "length": len(pkt),
        }
        if scapy_all.TCP in pkt:
            tcp_layer = pkt[scapy_all.TCP]
            rec["proto"] = "TCP"
            rec["src_port"] = int(tcp_layer.sport)
            rec["dst_port"] = int(tcp_layer.dport)
            rec["tcp_flags"] = str(tcp_layer.flags)
            rec["payload_len"] = len(bytes(tcp_layer.payload))
        elif scapy_all.UDP in pkt:
            udp_layer = pkt[scapy_all.UDP]
            rec["proto"] = "UDP"
            rec["src_port"] = int(udp_layer.sport)
            rec["dst_port"] = int(udp_layer.dport)
            rec["tcp_flags"] = ""
            rec["payload_len"] = len(bytes(udp_layer.payload))
        else:
            rec["proto"] = "OTHER"
            rec["src_port"] = None
            rec["dst_port"] = None
            rec["tcp_flags"] = ""
            rec["payload_len"] = 0
        records.append(rec)
    return records


def bucket_packets_by_ip_window(records, window_seconds=WINDOW_SECONDS):
    """מקבץ רשומות חבילה לפי (src_ip, חלון-זמן), תואם ל-bucket_by_ip_and_window
    ב-attack_parser.py."""
    buckets = defaultdict(list)
    for rec in records:
        window = int((rec["timestamp"] + cowrie_clock.OFFSET) // window_seconds)
        buckets[(rec["src_ip"], window)].append(rec)
    return buckets


# ---------------------------------------------------------------------------
# Per-bucket statistics — אחת לכל מאפיין שדורש נתוני רשת גולמיים
# ---------------------------------------------------------------------------

def payload_size_variance(records):
    sizes = [r["payload_len"] for r in records]
    if len(sizes) < 2:
        return 0.0
    mean = sum(sizes) / len(sizes)
    return round(sum((s - mean) ** 2 for s in sizes) / len(sizes), 3)


def avg_bytes_per_packet(records):
    if not records:
        return 0.0
    return round(sum(r["length"] for r in records) / len(records), 3)


def bytes_transferred(records):
    return sum(r["length"] for r in records)


def unique_ports_accessed(records):
    return len({r["dst_port"] for r in records if r["dst_port"] is not None})


def sequential_port_pattern(records):
    """יחס 0-1: כמה מהפורטים הנגישים הם עוקבים (n, n+1) — סימן לסריקה שיטתית."""
    ports = sorted({r["dst_port"] for r in records if r["dst_port"] is not None})
    if len(ports) < 2:
        return 0.0
    consecutive = sum(1 for i in range(1, len(ports)) if ports[i] - ports[i - 1] == 1)
    return round(consecutive / (len(ports) - 1), 3)


def common_ports_ratio(records):
    ports = [r["dst_port"] for r in records if r["dst_port"] is not None]
    if not ports:
        return 0.0
    hits = sum(1 for p in ports if p in COMMON_PORTS)
    return round(hits / len(ports), 3)


def unusual_flags_count(records):
    """סופר סריקות עם דגלי TCP חריגים: NULL scan (0 flags), FIN scan, XMAS scan."""
    unusual = 0
    for r in records:
        if r.get("proto") != "TCP":
            continue
        flags = set(r.get("tcp_flags") or "")
        if not flags:
            unusual += 1  # NULL scan
        elif flags == {"F"}:
            unusual += 1  # FIN scan
        elif {"F", "P", "U"} <= flags:
            unusual += 1  # XMAS scan
    return unusual


def incomplete_tcp_sessions(records):
    """סופר קשרי TCP (4-tuple) שנפתחו (SYN) אך מעולם לא נסגרו כראוי (FIN/RST)."""
    conns = defaultdict(set)
    for r in records:
        if r.get("proto") != "TCP":
            continue
        key = (r["src_ip"], r["dst_ip"], r["src_port"], r["dst_port"])
        conns[key].update(set(r.get("tcp_flags") or ""))
    return sum(1 for flags in conns.values() if "S" in flags and "F" not in flags and "R" not in flags)


def avg_connection_duration(records):
    conns = defaultdict(list)
    for r in records:
        key = (r["src_ip"], r["dst_ip"], r["src_port"], r["dst_port"])
        conns[key].append(r["timestamp"])
    durations = [max(ts) - min(ts) for ts in conns.values() if len(ts) > 1]
    return round(sum(durations) / len(durations), 3) if durations else 0.0


def concurrent_port_connections(records, concurrency_window=1.0):
    """המספר המקסימלי של פורטי-יעד שונים שנגעו בהם באותו חלון של שנייה אחת."""
    events = sorted(
        (r for r in records if r["dst_port"] is not None), key=lambda r: r["timestamp"]
    )
    if not events:
        return 0
    max_concurrent = 0
    left = 0
    for right in range(len(events)):
        while events[right]["timestamp"] - events[left]["timestamp"] > concurrency_window:
            left += 1
        window_ports = {events[k]["dst_port"] for k in range(left, right + 1)}
        max_concurrent = max(max_concurrent, len(window_ports))
    return max_concurrent


def repetitive_requests(records):
    """סופר את הכמות המקסימלית של payloads זהים ברצף (בייטים זהים לחלוטין)."""
    lengths = [r["payload_len"] for r in records]
    if not lengths:
        return 0
    counts = defaultdict(int)
    for length in lengths:
        counts[length] += 1
    return max(counts.values())


NETWORK_STAT_FUNCTIONS = {
    "payload_size_variance": payload_size_variance,
    "avg_bytes_per_packet": avg_bytes_per_packet,
    "bytes_transferred": bytes_transferred,
    "unique_ports_accessed": unique_ports_accessed,
    "sequential_port_pattern": sequential_port_pattern,
    "common_ports_ratio": common_ports_ratio,
    "unusual_flags_count": unusual_flags_count,
    "incomplete_tcp_sessions": incomplete_tcp_sessions,
    "avg_connection_duration": avg_connection_duration,
    "concurrent_port_connections": concurrent_port_connections,
    "repetitive_requests": repetitive_requests,
}


def extract_network_stats(pcap_path, window_seconds=WINDOW_SECONDS):
    """נקודת הכניסה שfeature_extractor.py קורא לה: pcap -> {(ip, window): {stat: value}}."""
    records = parse_pcap(pcap_path)
    buckets = bucket_packets_by_ip_window(records, window_seconds)
    result = {}
    for key, bucket_records in buckets.items():
        result[key] = {
            name: fn(bucket_records) for name, fn in NETWORK_STAT_FUNCTIONS.items()
        }
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="לכידה חיה מממשק רשת")
    parser.add_argument("--iface", default="eth0", help="ממשק רשת ללכידה חיה")
    parser.add_argument("--duration", type=int, default=3600, help="משך לכידה חיה בשניות")
    parser.add_argument("--pcap", help="נתיב לקובץ pcap קיים לניתוח")
    parser.add_argument("--out", default="network_stats.json", help="נתיב פלט JSON")
    parser.add_argument("--window", type=int, default=WINDOW_SECONDS, help="גודל חלון בשניות")
    args = parser.parse_args()

    if args.live:
        pcap_out = args.pcap or "capture.pcap"
        capture_live(args.iface, args.duration, pcap_out)
        args.pcap = pcap_out

    if not args.pcap:
        print("יש לספק --pcap <file> או --live --iface <iface>")
        sys.exit(1)

    stats = extract_network_stats(args.pcap, args.window)
    serializable = {f"{ip}|{window}": v for (ip, window), v in stats.items()}
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(serializable, f, indent=2)
    print(f"[*] נכתבו סטטיסטיקות עבור {len(serializable)} דליים (ip, window) -> {args.out}")


if __name__ == "__main__":
    main()
