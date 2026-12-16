#!/usr/bin/env python3
"""
replay_external.py — בדיקה על תקיפות אמיתיות מהאינטרנט, מתוך לוגים שפורסמו לציבור.

honeypots של Cowrie שרצו על האינטרנט (למשל CyberLab honeynet dataset, Zenodo 3687527) פרסמו את
הלוגים שלהם. הסקריפט קורא קובץ כזה, מעביר כל אירוע דרך אותם גלאים ואותה החלטה כמו בזמן אמת
(מסלול מהיר / איטי / unknown) — ומדווח מה זוהה, מה הלך ל-unknown ולמה.

    python3 replay_external.py ~/Downloads/cyberlab_2019-05-18.json.gz

מה הוא *לא* עושה:
  • לא נוגע בנתוני האימון, במודל או בדשבורד — הכל נכתב לתיקייה נפרדת: external_replay/<שם הקובץ>/
  • לא פונה לאינטרנט: בלי AbuseIPDB / VirusTotal / Tor (אלפי כתובות אמיתיות היו שורפות את המכסה).
    ה-features האלה מקבלים את אותם ערכים קבועים כמו בסביבת המעבדה (ממילא לא נכנסים לאימון).
  • לא מתחבר לאף אחד — רק קורא קובץ.

פורמטים: (1) CyberLab — מערך JSON של {session_id: [אירועים]}, כתובות התוקפים מוצפנות (hash)
ונקראות כאן ext-001, ext-002...; פקודות מופיעות כ-command.success / command.failed ("Command found: X").
חלון שיש בו פעילות ש-4 הגלאים לא בודקים (ממסר — direct-tcpip) ואף גלאי לא זיהה בו תקיפה = unknown
(uninspected_activity) עם הצעת MITRE (T1090); וחלון של בוט שנכנס 20+ פעמים בשעה עם אותה סיסמה = unknown
(repeated_login, T1078) — בדיוק כמו בזמן אמת.
(2) לוג Cowrie רגיל — שורת JSON לכל אירוע (כמו cowrie.json אצלנו). הזמנים בשני המקרים = UTC אמיתי.
"""

import argparse
import csv
import gzip
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

BASE_DIR = Path(__file__).resolve().parent
EXTERNAL_UNKNOWN_PATH = BASE_DIR / "data" / "external_unknown.csv"


def _open(path):
    path = Path(path)
    return gzip.open(path, "rt", encoding="utf-8") if path.suffix == ".gz" else open(path, encoding="utf-8")


def load_events(path):
    """כל האירועים מהקובץ (שני הפורמטים), כרשימה אחת."""
    with _open(path) as f:
        head = f.read(1)
        f.seek(0) if hasattr(f, "seek") else None
        if head == "[":
            data = json.load(f)
            events = []
            for obj in data:
                if isinstance(obj, dict):
                    for lst in obj.values():
                        if isinstance(lst, list):
                            events.extend(e for e in lst if isinstance(e, dict))
            return events
        events = []
        for line in f:
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            if isinstance(ev, dict):
                events.append(ev)
        return events


def _epoch_ms(ts):
    """'2019-05-18T00:00:16.582846Z' (UTC אמיתי) -> מילישניות."""
    s = str(ts).replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp() * 1000)


def normalize(events):
    """לפורמט שהגלאים שלנו מצפים לו: src_ip, epoch, ופקודות כ-cowrie.command.input."""
    names = {}
    out, other = [], Counter()
    for ev in events:
        ev = dict(ev)
        raw_ip = ev.get("src_ip") or ev.get("src_ip_identifier")
        if not raw_ip:
            continue
        if raw_ip not in names:
            names[raw_ip] = raw_ip if "." in str(raw_ip) and len(str(raw_ip)) <= 45 else f"ext-{len(names) + 1:03d}"
        ev["src_ip"] = names[raw_ip]
        ev.setdefault("session", ev.get("session_id"))
        ms = _epoch_ms(ev.get("timestamp"))
        if ms is None:
            continue
        ev["epoch"] = ms
        eid = ev.get("eventid", "")
        if eid in ("cowrie.command.success", "cowrie.command.failed") and "input" not in ev:
            msg = str(ev.get("message") or "")
            ev["input"] = msg.split(":", 1)[1].strip() if ":" in msg else msg
            ev["eventid"] = "cowrie.command.input"
        if eid == "cowrie.session.closed" and ev.get("duration") is None and ev.get("duration_ms") is not None:
            ev["duration"] = ev["duration_ms"] / 1000.0
        out.append(ev)
        if eid not in ("cowrie.command.success", "cowrie.command.failed"):
            other[eid] += 1
    out.sort(key=lambda e: e["epoch"])
    return out, names, other


def offline_enrichment():
    """בלי פניות לאינטרנט: אותם ערכים כמו לכתובת מקומית בסביבת המעבדה."""
    import enrichment
    lab_ip = "127.0.0.2"
    country, geo = enrichment.country_for_ip(lab_ip), enrichment.geo_risk_score(lab_ip)
    enrichment.country_for_ip = lambda ip: country
    enrichment.geo_risk_score = lambda ip: geo
    enrichment.is_blacklisted = lambda ip: False
    enrichment.is_tor_node = lambda ip: False
    enrichment.is_vpn_proxy = lambda ip: False
    enrichment.is_known_malware_hash = lambda h: False


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("file", help="קובץ לוג (‎.json / .json.gz)")
    ap.add_argument("--out", default=None, help="תיקיית פלט (ברירת מחדל: external_replay/<שם הקובץ>)")
    ap.add_argument("--models", default=str(BASE_DIR / "models"))
    args = ap.parse_args()

    offline_enrichment()                       # לפני שהגלאים נטענים ומשתמשים בפונקציות
    import attack_parser, feature_extractor, mitre_mapping  # noqa: E401
    import ml_classifier as mc
    import rebuild_dataset
    from auto_retrain import ALL_RELEVANT_EVENTS, CATEGORY_CSV_FILE, WINDOW_SECONDS, uninspected_pattern_id
    from live_scorer import LiveScorer

    src = Path(args.file).expanduser()
    out = Path(args.out) if args.out else BASE_DIR / "external_replay" / src.name.split(".")[0]
    out.mkdir(parents=True, exist_ok=True)

    print(f"קורא {src.name} ...")
    raw = load_events(src)
    events, names, by_type = normalize(raw)
    relevant = [e for e in events if e["eventid"] in ALL_RELEVANT_EVENTS]
    # פעילות ש-4 הגלאים לא בודקים (ממסר): לא נכנסת לגלאים, רק קובעת unknown (כמו בזמן אמת)
    uninspected = [e for e in events if e["eventid"] in mc.UNINSPECTED_EVENTS]
    ignored = Counter(e["eventid"] for e in events
                      if e["eventid"] not in ALL_RELEVANT_EVENTS and e["eventid"] not in mc.UNINSPECTED_EVENTS)
    print(f"  {len(raw):,} אירועים · {len(names)} כתובות תוקפים · {len(relevant):,} רלוונטיים לגלאים"
          f" · {len(uninspected):,} פעילות שהגלאים לא בודקים (ממסר)")
    if ignored:
        print("  סוגי אירועים שהגלאים לא מסתכלים עליהם: " +
              ", ".join(f"{k} {v:,}" for k, v in ignored.most_common(6)))

    # 1) חלונות + features + תוויות הכללים — בדיוק כמו rebuild_dataset (אותם גלאים, אותו הקשר ל-DDoS)
    rebuild_dataset.EXCLUDED_PATH = out / "_none.json"
    rb = rebuild_dataset.Rebuilder(out)
    by_window = defaultdict(list)
    for ev in relevant:
        rb.add(ev)
    rb.close()
    import cowrie_clock
    for ev in sorted(relevant + uninspected, key=lambda e: e["epoch"]):
        by_window[(ev["src_ip"], int(cowrie_clock.event_clock(ev) // WINDOW_SECONDS))].append(ev)
    proxy_windows = {k for k, evs in by_window.items() if any(e["eventid"] in mc.UNINSPECTED_EVENTS for e in evs)}

    # 2) ההחלטה — אותו קוד כמו בזמן אמת (מסלול מהיר, ואחריו slow_decision)
    manual = mc.load_manual_labels()
    scorer = LiveScorer(models_dir=args.models)
    if not scorer.is_ready:
        print("[!] אין מודל מאומן ב-models/ — הריצו קודם ml_classifier.py")
        sys.exit(1)
    rows_all = []
    for category, csv_path in CATEGORY_CSV_FILE.items():
        df = pd.read_csv(out / csv_path.name)
        if df.empty:
            continue
        pids = mc.pattern_ids_for_frame(category, df).tolist()
        rule = df["label"].fillna("normal").astype(str).tolist()
        res = scorer.score_rows_combined(df.to_dict("records"), pids, rule)
        for (i, r), pid, rl, x in zip(df.iterrows(), pids, rule, res):
            rows_all.append({"category": category, "ip": str(r["src_ip"]), "window": int(r["window"]), "pid": pid,
                             "rule": rl, "final": x["final_label"], "source": x["decision_source"],
                             "reason": x.get("reason"), "rf": x.get("rf_label"), "rf_conf": x.get("rf_confidence"),
                             "cl": x.get("cluster_label"), "dist": x.get("cluster_distance")})
            if pid in manual:                          # האנליסט כבר תייג את הדפוס הזה — ההחלטה שלו
                rows_all[-1].update(final=manual[pid], source="manual", labeled=True)   # נשאר בטבלת התיוג (אפשר לבטל)
    # "תקין אבל רחוק" בגלאי אחד מוסבר כשגלאי אחר באותו חלון זיהה תקיפה (כמו auto_retrain)
    attack_win = {(r["ip"], r["window"]): r["final"] for r in rows_all if mc.is_attack_label(r["final"])}
    for r in rows_all:
        if (r["reason"] == mc.REASON_FAR and r["rf"] == "normal" and r["source"] != "manual"
                and (r["ip"], r["window"]) in attack_win):
            r["final"], r["source"], r["reason"] = "normal", "explained", None

    # 3) סיכום לפי חלון (IP + 10 שניות)
    wins = defaultdict(list)
    for r in rows_all:
        wins[(r["ip"], r["window"])].append(r)
    for key in proxy_windows:
        wins.setdefault(key, [])          # חלון שיש בו רק ממסר — גם הוא חלון
    win_type, unknown_wins = Counter(), []
    all_wins = []   # כל חלון עם ההחלטה והראיות — בשביל label_sample.py (תיוג ידני של מדגם)

    def _evidence(key):
        evs = by_window.get(key, [])
        logins = [e for e in evs if str(e.get("eventid", "")).startswith("cowrie.login.")]
        cmds = [str(e.get("input", "")) for e in evs if e["eventid"] == "cowrie.command.input"]
        return {"connects": sum(1 for e in evs if e["eventid"] == "cowrie.session.connect"),
                "login_attempts": len(logins),
                "logins_ok": sum(1 for e in logins if e["eventid"] == "cowrie.login.success"),
                "distinct_passwords": len({str(e.get("password", "")) for e in logins}),
                "example_logins": " ; ".join(dict.fromkeys(f"{e.get('username', '')}/{e.get('password', '')}"
                                                           for e in logins))[:120],
                "proxy_requests": sum(1 for e in evs if e["eventid"] in mc.UNINSPECTED_EVENTS),
                "commands_n": len(cmds), "commands": " ; ".join(c[:80] for c in cmds[:5])[:300],
                "activity": mitre_mapping.activity_summary(evs) or "",
                "mitre": ";".join(t["id"] for t in mitre_mapping.suggest_techniques(evs))}

    def _keep(key, result, rs, reasons_w=()):
        all_wins.append({"day": out.name, "ip": key[0], "window": key[1],
                         "time_utc": datetime.fromtimestamp(key[1] * WINDOW_SECONDS - cowrie_clock.OFFSET,
                                                            tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
                         "system": result,
                         "rules": "+".join(sorted({r["rule"] for r in rs if mc.is_attack_label(r["rule"])})) or "normal",
                         "reasons": ";".join(sorted(str(x) for x in reasons_w if x)), **_evidence(key)})

    for key, rs in wins.items():
        attacks = sorted({r["final"] for r in rs if mc.is_attack_label(r["final"])})
        unk = [r for r in rs if r["final"] == mc.UNKNOWN_LABEL]
        reasons_w = {str(r["reason"]) for r in unk}
        special = spid = None
        if not attacks and key in proxy_windows:
            special, spid = mc.REASON_UNINSPECTED, uninspected_pattern_id(by_window.get(key, []))
        elif not attacks and attack_parser.is_repeated_login(key[0], key[1]):
            special = mc.REASON_REPEATED_LOGIN        # בוט: 20+ כניסות בשעה עם אותה סיסמה
            spid = mc.pattern_id("uninspected", {"repeated_login": 1})
        if special and spid in manual:                # האנליסט כבר תייג את סוג הפעילות הזה
            win_type[manual[spid]] += 1
            _keep(key, manual[spid], rs, [special])
            rows_all.append({"category": "ip_anomalies", "ip": key[0], "window": key[1], "pid": spid, "rule": "-",
                             "final": manual[spid], "source": "manual", "reason": special, "rf": None,
                             "uninspected": True, "labeled": True})
            continue
        if special:
            reasons_w.add(special)
            # כמו בזמן אמת: אם שורת ip_anomalies של החלון כבר unknown — היא מקבלת את הסיבה הזו (שורה אחת, לא שתיים)
            ipa = next((r for r in rs if r["category"] == "ip_anomalies" and r["final"] == mc.UNKNOWN_LABEL
                        and r["source"] != "manual"), None)
            if ipa is not None:
                ipa.update(reason=special, pid=spid)
            else:
                rows_all.append({"category": "ip_anomalies", "ip": key[0], "window": key[1], "pid": spid, "rule": "-",
                                 "final": mc.UNKNOWN_LABEL, "source": "unknown", "reason": special,
                                 "rf": None, "uninspected": True})
        if attacks:
            win_type["+".join(attacks)] += 1
            _keep(key, "+".join(attacks), rs)
        elif reasons_w:
            win_type["unknown"] += 1
            _keep(key, "unknown", rs, reasons_w)
            evs = by_window.get(key, [])
            cmds = [str(e.get("input", "")) for e in evs if e["eventid"] == "cowrie.command.input"]
            unknown_wins.append({
                "ip": key[0], "time_utc": datetime.fromtimestamp((key[1] * WINDOW_SECONDS) - cowrie_clock.OFFSET,
                                                                  tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
                "detectors": ";".join(sorted({r["category"] for r in unk})) or "-",
                "reasons": ";".join(sorted(reasons_w)),
                "activity": mitre_mapping.activity_summary(evs) or "",
                "mitre": ";".join([t["id"] for t in mitre_mapping.suggest_techniques(evs)]
                                  + (["T1078"] if special == mc.REASON_REPEATED_LOGIN else [])),
                "commands": " ; ".join(c[:80] for c in cmds[:5]),
            })
        else:
            win_type["normal"] += 1
            _keep(key, "normal", rs)
    total_w = sum(win_type.values())
    reasons = Counter(r["reason"] for r in rows_all if r["final"] == mc.UNKNOWN_LABEL)
    sources = Counter(r["source"] for r in rows_all if not r.get("uninspected"))

    # כל שורת unknown -> data/external_unknown.csv, כדי שהדפוסים יופיעו בטבלת התיוג הידני בדשבורד
    # (מסומנים "אמיתי"). שורות של אותו יום מהרצה קודמת מוחלפות. מה שהאנליסט מתייג שם — ורק זה — נכנס לאימון.
    day = out.name
    ext_rows = []
    for r in rows_all:
        if (r["final"] != mc.UNKNOWN_LABEL and not r.get("labeled")) or not r.get("pid"):
            continue
        evs = by_window.get((r["ip"], r["window"]), [])
        techs = [t["id"] for t in mitre_mapping.suggest_techniques(evs)]
        if r["reason"] == mc.REASON_REPEATED_LOGIN:
            techs.append("T1078")
        ext_rows.append({
            "day": day, "logged_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "event_time": datetime.fromtimestamp(r["window"] * WINDOW_SECONDS - cowrie_clock.OFFSET,
                                                 tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
            "src_category": r["category"], "src_ip": r["ip"], "window": r["window"], "pattern_id": r["pid"],
            "rf_label": r.get("rf") or "", "rf_confidence": r.get("rf_conf") if r.get("rf_conf") is not None else "",
            "cluster_label": r.get("cl") or "", "cluster_distance": r.get("dist") if r.get("dist") is not None else "",
            "methods_agree": "", "mitre": ";".join(dict.fromkeys(techs)) or "-",
            "commands": " ; ".join(str(e.get("input", ""))[:80] for e in evs
                                   if e["eventid"] == "cowrie.command.input")[:300],
            "activity": mitre_mapping.activity_summary(evs) or "-", "reason": r["reason"] or "",
        })
    EXTERNAL_UNKNOWN_PATH.parent.mkdir(parents=True, exist_ok=True)
    try:
        old = pd.read_csv(EXTERNAL_UNKNOWN_PATH, dtype=str, on_bad_lines="skip")
        old = old[old["day"].astype(str) != day]
    except (OSError, ValueError, KeyError):
        old = pd.DataFrame()
    pd.concat([old, pd.DataFrame(ext_rows)], ignore_index=True, sort=False).to_csv(EXTERNAL_UNKNOWN_PATH, index=False)

    pd.DataFrame(all_wins).to_csv(out / "windows.csv", index=False)   # לתיוג מדגם (label_sample.py)
    with open(out / "unknown_windows.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["ip", "time_utc", "detectors", "reasons", "activity", "mitre", "commands"])
        w.writeheader()
        w.writerows(unknown_wins)
    report = {"source_file": src.name, "events": len(raw), "attacker_ips": len(names),
              "relevant_events": len(relevant), "uninspected_events": len(uninspected),
              "ignored_event_types": dict(ignored.most_common()),
              "windows": total_w, "windows_by_result": dict(win_type.most_common()),
              "rows_by_decision": dict(sources.most_common()), "unknown_rows_by_reason": dict(reasons.most_common()),
              "rule_labels": dict(Counter(r["rule"] for r in rows_all if not r.get("uninspected")).most_common())}
    (out / "report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    pct = lambda n: f"{100 * n / max(1, total_w):.1f}%"
    print(f"\nתוצאה: {total_w:,} חלונות (IP + 10 שניות)")
    for k, v in win_type.most_common():
        print(f"  {k:28s} {v:6,}  ({pct(v)})")
    print("  החלטות (שורות): " + " · ".join(f"{k} {v:,}" for k, v in sources.most_common()))
    if reasons:
        print("  unknown לפי סיבה: " + " · ".join(f"{k} {v:,}" for k, v in reasons.most_common()))
    print(f"\nנשמר ב-{out}/ — report.json, windows.csv (כל חלון + ההחלטה), unknown_windows.csv (כל חלון unknown עם הפקודות וה-MITRE), "
          f"ו-4 קבצי ה-CSV של החלונות. נתוני האימון והמודל לא השתנו.")


if __name__ == "__main__":
    main()
