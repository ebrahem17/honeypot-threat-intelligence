#!/usr/bin/env python3
"""
rebuild_dataset.py
בונה מחדש את 4 קבצי ה-CSV מכל הלוגים של Cowrie (cowrie.json.YYYY-MM-DD +
cowrie.json), עם חלון זמן אחד אחיד של 10 שניות ובדיוק אותן פונקציות שמחשבות
את ה-features בזמן אמת (auto_retrain.py). כך:
    - אין יותר ערבוב של חלונות 10 ו-60 שניות באותו קובץ
    - אין כפילויות (כל IP + חלון מופיע פעם אחת)
    - לכל 4 הקבצים יש עמודת window (זמן), גם ל-brute_force ו-ip_anomalies

**לא נוגע בקבצים הקיימים.** הכל נכתב לתיקייה חדשה (ברירת מחדל: rebuild_10s/)
ובסוף מודפסת השוואה מול הקבצים הנוכחיים. ההחלפה נעשית ידנית, רק אחרי
שבודקים את המספרים.

לפני ההרצה: לעצור את auto_retrain.py ואת סקריפטי ההתקפה (Cowrie יכול להמשיך לרוץ).

שימוש (מתוך תיקיית הפרויקט, כדי שגם .env ייטען כמו בזמן אמת):
    python3 rebuild_dataset.py
    python3 rebuild_dataset.py --logdir /home/cowrie/cowrie/var/log/cowrie --out rebuild_10s
    python3 rebuild_dataset.py --install     # בונה, מגבה את הקבצים הנוכחיים, ומחליף

--install: רק כש-auto_retrain כבוי. הקבצים הנוכחיים (4 ה-CSV, state/, data/seen_ips.json)
מועתקים קודם ל-backup_2026-10-01/before_rebuild_<שעה>/, ורק אז מוחלפים. החזרה: להעתיק משם בחזרה.
"""

import argparse
import csv
import json
import shutil
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path

import attack_parser
import cowrie_clock
import feature_extractor
from auto_retrain import ALL_RELEVANT_EVENTS, CATEGORY_CSV_FILE, CATEGORY_FIELDS, COWRIE_JSON_PATH, WINDOW_SECONDS

EXCLUDED_PATH = Path(__file__).resolve().parent / "data" / "excluded_windows.json"  # חלונות שהוצאו מהנתונים (חיבורי בדיקה של הדשבורד)
GRACE_WINDOWS = 30        # סדר האירועים בלוג כמעט כרונולוגי; ממתינים 5 דק' לפני סגירת חלון
CONTEXT_KEEP_WINDOWS = 6  # כמו auto_retrain.py: 5 חלונות אחורה ל-traffic_spike_ratio


def log_files(logdir):
    """קבצי הארכיון לפי סדר תאריכים, ואחריהם cowrie.json הנוכחי."""
    logdir = Path(logdir)
    archives = sorted(p for p in logdir.glob("cowrie.json.*") if p.is_file() and not p.name.endswith((".gz", ".bak")))
    current = logdir / "cowrie.json"
    return archives + ([current] if current.exists() else [])


def iter_events(path):
    """מחזיר (event, offset אחרי השורה). שורה חלקית בסוף הקובץ לא נקראת."""
    with open(path, "rb") as f:
        offset = 0
        for raw in f:
            if not raw.endswith(b"\n"):
                break
            offset += len(raw)
            try:
                ev = json.loads(raw)
            except (json.JSONDecodeError, UnicodeDecodeError):
                continue
            if ev.get("eventid") in ALL_RELEVANT_EVENTS:
                yield ev, offset
        yield None, offset


class Rebuilder:
    def __init__(self, out_dir):
        self.out_dir = Path(out_dir)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.pending = defaultdict(list)       # (ip, window) -> events
        self.recent = {}                       # חלונות שנסגרו לאחרונה (הקשר ל-DDoS)
        self.seen_ips = set()
        self.max_window = None
        self.counts = defaultdict(int)
        self.label_counts = defaultdict(lambda: defaultdict(int))
        self.windows_seen = set()
        self.written_keys = set()  # (ip, window) שכבר נכתבו — אירוע מאוחר לא יוצר כפילות
        self.late_events = 0
        self.excluded = set()  # (ip, window) שסומנו כלא-תוקף (חיבורי הבדיקה של הדשבורד, 1.10)
        try:
            for k in json.loads(EXCLUDED_PATH.read_text(encoding="utf-8")).get("keys", []):
                ip, w = k.rsplit("|", 1)
                self.excluded.add((ip, int(w)))
        except (OSError, ValueError):
            pass
        self.excluded_skipped = 0
        self.files = {}
        self.writers = {}
        for category, fields in CATEGORY_FIELDS.items():
            f = open(self.out_dir / CATEGORY_CSV_FILE[category].name, "w", newline="", encoding="utf-8")
            w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore", restval="")
            w.writeheader()
            self.files[category], self.writers[category] = f, w

    def add(self, ev):
        try:
            epoch = cowrie_clock.event_clock(ev)   # שעון הפרויקט — לא קופץ במעבר לשעון חורף
        except Exception:
            return
        window = int(epoch // WINDOW_SECONDS)
        key = (ev.get("src_ip", "unknown"), window)
        if key in self.written_keys:
            self.late_events += 1  # החלון הזה כבר נסגר ונכתב (אירוע שהגיע באיחור של 5+ דק')
            return
        self.pending[key].append(ev)
        if self.max_window is None or window > self.max_window:
            self.max_window = window
            self.flush(self.max_window - GRACE_WINDOWS)

    def flush(self, before_window=None):
        """סוגר את כל החלונות שקודמים ל-before_window (None = הכל), לפי סדר הזמן."""
        ready = sorted({w for (_ip, w) in self.pending if before_window is None or w < before_window})
        for window in ready:
            keys = [k for k in self.pending if k[1] == window]
            ctx = dict(self.recent)
            ctx.update(self.pending)
            for ip, w in keys:
                self._write_window(ip, w, self.pending[(ip, w)], ctx)
            for k in keys:
                self.recent[k] = self.pending.pop(k)
            self.recent = {k: v for k, v in self.recent.items() if k[1] >= window - CONTEXT_KEEP_WINDOWS}

    def _write(self, category, row, window):
        row.setdefault("window", window)
        self.writers[category].writerow(row)
        self.counts[category] += 1
        self.label_counts[category][row.get("label", "normal")] += 1

    def _write_window(self, ip, window, events, ctx):
        key = (ip, window)
        self.written_keys.add(key)
        if key in self.excluded:
            self.excluded_skipped += 1
            return
        self.windows_seen.add(window)
        if any(e["eventid"] in ("cowrie.login.failed", "cowrie.login.success") for e in events):
            self._write("brute_force", attack_parser.compute_features(ip, events, key, {}), window)
        self._write("ddos", feature_extractor.compute_ddos_features(ip, events, key, ctx, {}), window)
        # החלון הבא (עוד ב-pending בזכות ה-grace) — כמו auto_retrain.py
        nxt = self.pending.get((ip, window + 1)) or self.recent.get((ip, window + 1)) or ()
        self._write("port_scanning", feature_extractor.compute_port_scanning_features(ip, events, key, {}, nxt), window)
        self._write("ip_anomalies", feature_extractor.compute_ip_anomalies_features(ip, events, self.seen_ips), window)

    def close(self, keep_from_window=None):
        """סוגר את כל החלונות. keep_from_window: חלונות מהחלון הזה והלאה אולי עוד פתוחים
        (Cowrie ממשיך לרוץ) — לא נכתבים כאן אלא מוחזרים, ו-auto_retrain ימשיך אותם."""
        self.flush(keep_from_window)
        still_open = dict(self.pending)
        self.pending.clear()
        for f in self.files.values():
            f.close()
        return still_open


def count_current(project_dir):
    out = {}
    for category, path in CATEGORY_CSV_FILE.items():
        p = Path(project_dir) / path.name
        if p.exists():
            with open(p, "r", encoding="utf-8", errors="ignore") as f:
                out[category] = max(sum(1 for _ in f) - 1, 0)
        else:
            out[category] = 0
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--logdir", default=str(COWRIE_JSON_PATH.parent), help="תיקיית הלוגים של Cowrie")
    parser.add_argument("--out", default="rebuild_10s", help="תיקיית פלט (לא דורסת את הקבצים הקיימים)")
    parser.add_argument("--install", action="store_true",
                        help="אחרי הבנייה: לגבות את הקבצים הנוכחיים ולהחליף אותם בחדשים")
    args = parser.parse_args()
    if args.install and _auto_retrain_running():
        print("[!] auto_retrain.py רץ עכשיו. קודם לעצור אותו (Ctrl+C בחלון של start_all, "
              "או: bash start_all.sh stop) ואז להריץ שוב.")
        sys.exit(1)

    files = log_files(args.logdir)
    if not files:
        print(f"[!] לא נמצאו קבצי cowrie.json* ב-{args.logdir}")
        return
    print(f"נמצאו {len(files)} קבצי לוג ({files[0].name} ... {files[-1].name})")

    started = time.time()
    rb = Rebuilder(args.out)
    current_offset = 0
    n_events = 0
    for path in files:
        before = n_events
        for ev, offset in iter_events(path):
            if ev is None:
                if path.name == "cowrie.json":
                    current_offset = offset
                break
            rb.add(ev)
            n_events += 1
        print(f"  {path.name}: {n_events - before} אירועים רלוונטיים")
    # חלונות של ~20 השניות האחרונות עוד יכולים לקבל אירועים (אותו כלל כמו ב-auto_retrain)
    open_from = int(cowrie_clock.now_clock() // WINDOW_SECONDS) - 2
    still_open = rb.close(keep_from_window=open_from)

    # מצב מוכן ל-auto_retrain.py: ממשיך לקרוא מהמקום שבו הבנייה עצרה, בלי לקרוא שוב
    state_dir = Path(args.out) / "state"
    state_dir.mkdir(parents=True, exist_ok=True)
    current_path = Path(args.logdir).resolve() / "cowrie.json"
    tail = {"path": str(current_path), "offset": current_offset,
            "inode": current_path.stat().st_ino if current_path.exists() else None}
    (state_dir / "tail_offset.json").write_text(json.dumps(tail, indent=2), encoding="utf-8")
    # הפורמט החדש של auto_retrain.py (מיקום + חלונות פתוחים בקובץ אחד)
    pending = {f"{ip}|{w}": evs for (ip, w), evs in still_open.items()}
    recent = {f"{ip}|{w}": len(evs) for (ip, w), evs in rb.recent.items()}   # הקשר ל-DDoS 
    (state_dir / "live_state.json").write_text(json.dumps({"tail": tail, "pending": pending, "recent": recent},
                                                          ensure_ascii=False), encoding="utf-8")
    (state_dir / "pending_buckets.json").write_text("{}", encoding="utf-8")
    (state_dir / "retrain_state.json").write_text(json.dumps(
        {"rows_since_full_retrain": 0, "last_full_retrain_ts": 0, "total_rows_scored": 0}, indent=2), encoding="utf-8")
    # יומן: החלונות של 10 הדקות האחרונות שנכתבו — אירוע שמגיע באיחור לחלון כזה לא ייצור שורה כפולה
    recent = sorted(k for k in rb.written_keys if k[1] >= open_from - 60)
    journal = "".join(f"{cat}|{ip}|{w}\n" for ip, w in recent for cat in CATEGORY_CSV_FILE)
    (state_dir / "written_rows.log").write_text(journal, encoding="utf-8")

    old = count_current(Path(__file__).parent)
    total_new, total_old = sum(rb.counts.values()), sum(old.values())
    print(f"\nהסתיים ב-{time.time() - started:.0f} שניות. {n_events} אירועים, "
          f"{len(rb.windows_seen)} חלונות של {WINDOW_SECONDS} שניות."
          + (f" {rb.late_events} אירועים הגיעו באיחור של יותר מ-5 דק' ודולגו." if rb.late_events else "")
          + (f" {rb.excluded_skipped} חלונות דולגו לפי data/excluded_windows.json." if rb.excluded_skipped else ""))
    print(f"\n{'קובץ':<28}{'עכשיו':>10}{'אחרי בנייה':>14}")
    for category, path in CATEGORY_CSV_FILE.items():
        print(f"{path.name:<28}{old[category]:>10}{rb.counts[category]:>14}")
    total_label = 'סה"כ (מה שהדשבורד מציג)'
    print(f"{total_label:<28}{total_old:>10}{total_new:>14}")
    print("\nתוויות אחרי בנייה (לפי הכללים):")
    for category in CATEGORY_CSV_FILE:
        labels = ", ".join(f"{k}={v}" for k, v in sorted(rb.label_counts[category].items()))
        print(f"  {category}: {labels}")
    if args.install:
        install(Path(args.out), rb.seen_ips)
    else:
        print(f"\nהקבצים החדשים נמצאים ב-{Path(args.out).resolve()} — הקבצים הקיימים לא שונו.")


def _auto_retrain_running():
    try:
        return subprocess.run(["pgrep", "-f", r"^[^ ]*python[0-9.]*( -[^ ]+)* ([^ ]*/)?auto_retrain\.py( |$)"], capture_output=True).returncode == 0
    except OSError:
        return False


def install(out_dir, seen_ips):
    """מגבה את הנתונים הנוכחיים ומחליף אותם בתוצאת הבנייה."""
    project = Path(__file__).resolve().parent
    backup = project / "backup_2026-10-01" / time.strftime("before_rebuild_%Y%m%d_%H%M%S")
    (backup / "state").mkdir(parents=True, exist_ok=True)
    (backup / "data").mkdir(parents=True, exist_ok=True)
    for path in CATEGORY_CSV_FILE.values():
        src = project / path.name
        if src.exists():
            shutil.copy2(src, backup / path.name)
    state = project / "state"
    if state.exists():
        for f in state.iterdir():
            if f.is_file():
                shutil.copy2(f, backup / "state" / f.name)
    seen = project / "data" / "seen_ips.json"
    if seen.exists():
        shutil.copy2(seen, backup / "data" / seen.name)
    print(f"\nגיבוי: {backup}")

    for path in CATEGORY_CSV_FILE.values():
        shutil.copy2(out_dir / path.name, project / path.name)
    state.mkdir(exist_ok=True)
    for f in (out_dir / "state").iterdir():
        shutil.copy2(f, state / f.name)
    seen.parent.mkdir(parents=True, exist_ok=True)
    seen.write_text(json.dumps(sorted(seen_ips)), encoding="utf-8")
    print("[OK] הוחלף: 4 קבצי ה-CSV, state/ ו-data/seen_ips.json. "
          "השלב הבא: python3 ml_classifier.py (אימון על הנתונים החדשים).")
    print(f"   להחזרה: cp {backup}/*.csv . && cp {backup}/state/* state/ && cp {backup}/data/seen_ips.json data/")


if __name__ == "__main__":
    main()
