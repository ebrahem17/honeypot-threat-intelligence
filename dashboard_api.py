#!/usr/bin/env python3
"""
dashboard_api.py
שרת FastAPI שמציג את תוצאות ה-pipeline: התפלגות התקפות לפי IP/סוג, ותוצאות
מודל ה-ML (models/evaluation.json שנוצר ע"י ml_classifier.py). ה-frontend
(templates/dashboard.html) הוא HTML+JS פשוט, ללא ספריות חיצוניות, שקורא
ל-API-ים למטה דרך fetch().

כולל: Live Attack Feed, ספירת אירועי unknown (‎/api/unknown), קיבוץ ה-unknown לפי דפוס
ותיוג ידני (‎/api/unknown/patterns, ‎/api/unknown/label), וגרף תקיפות לפי שעה (‎/api/timeline).

שימוש:
    python3 -m uvicorn dashboard_api:app --host 127.0.0.1 --port 8000
    # או: python3 dashboard_api.py   (גם הוא רק על 127.0.0.1)
"""

import csv
import json
import os
import re
import threading
import time
from collections import Counter
from pathlib import Path

import pandas as pd
from fastapi import Body, FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

import ipaddress

import cowrie_clock
import explain
import ip_profile
import mitre_mapping
from ml_classifier import NON_FEATURE_COLUMNS, is_valid_label, pattern_ids_for_frame
from ml_classifier import pattern_id as _pattern_id

BASE_DIR = Path(__file__).parent
MODELS_DIR = BASE_DIR / "models"
TEMPLATES_DIR = BASE_DIR / "templates"
UNKNOWN_EVENTS_PATH = BASE_DIR / "data" / "unknown_events.csv"
EXTERNAL_UNKNOWN_PATH = BASE_DIR / "data" / "external_unknown.csv"   # unknown מהבדיקה על לוגים אמיתיים
MANUAL_LABELS_PATH = BASE_DIR / "data" / "manual_labels.csv"  # נקרא גם ע"י ml_classifier.py ו-auto_retrain.py
VALID_LABELS = ["normal", "brute_force", "ddos", "port_scan", "malicious"]  # + סוגים חדשים שהאנליסט מגדיר

app = FastAPI(title="Honeypot Threat Intelligence Dashboard")

DATASET_FILES = {
    "brute_force": ["brute_force_dataset.csv", "brute_force.csv"],
    "ddos": ["ddos.csv"],
    "port_scanning": ["port_scanning.csv"],
    "ip_anomalies": ["ip_anomalies.csv"],
}


_csv_cache = {}  # path -> (mtime, size, DataFrame): קוראים קובץ מחדש רק אם הוא השתנה


_pid_cache = {}  # path -> (inode, שורות שחושבו, מזהה הדפוס של השורה הראשונה, רשימת מזהי דפוס)


def _pattern_ids_cached(category, path, df, inode=None):
    """מזהה דפוס לכל שורה. הקבצים רק גדלים (auto_retrain מוסיף בסוף), ולכן מחשבים
    רק לשורות החדשות. אם הקובץ הוחלף (בנייה מחדש / ניקוי — inode אחר, או פחות שורות)
    מחשבים הכל מחדש."""
    if df.empty:
        return []
    first = pattern_ids_for_frame(category, df.iloc[:1]).iloc[0]
    cached = _pid_cache.get(path)
    if cached and cached[0] == inode and cached[1] <= len(df) and cached[2] == first:
        pids = cached[3] + (pattern_ids_for_frame(category, df.iloc[cached[1]:]).tolist() if len(df) > cached[1] else [])
    else:
        pids = pattern_ids_for_frame(category, df).tolist()
    _pid_cache[path] = (inode, len(df), first, pids)
    return pids


def _read_dataset_csv(path):
    """קריאה עמידה: שורה פגומה (למשל אם המחשב כובה באמצע כתיבה) מדולגת במקום להפיל
    את כל הדשבורד בשגיאה 500."""
    return pd.read_csv(path, on_bad_lines="skip")


def _load_category(category, data_dir=BASE_DIR):
    """השורות של קטגוריה אחת. כשיש תיוג ידני מהדשבורד, label = ההחלטה של האנליסט
    (כמו באימון), והתווית מבוססת-הכללים נשמרת ב-rule_label."""
    for name in DATASET_FILES[category]:
        path = data_dir / name
        if path.exists():
            try:
                st = path.stat()
            except OSError:
                continue
            cached = _csv_cache.get(path)
            if cached and cached[0] == st.st_mtime and cached[1] == st.st_size and cached[3] == st.st_ino:
                raw = cached[2]
            else:
                try:
                    raw = _read_dataset_csv(path)
                except Exception as e:   # קובץ שנכתב ברגע זה / פגום — ממשיכים עם מה שנקרא בפעם הקודמת
                    print(f"[!] קריאת {name} נכשלה ({e}) — מוצגת הגרסה הקודמת.")
                    raw = cached[2] if cached else pd.DataFrame()
                    if raw.empty:
                        continue
                else:
                    raw["src_category"] = category
                    _csv_cache[path] = (st.st_mtime, st.st_size, raw, st.st_ino)
            manual = _manual_label_map()
            if not manual or raw.empty or "label" not in raw.columns:
                return raw
            pids = _pattern_ids_cached(category, path, raw, inode=st.st_ino)
            rule = raw["label"].tolist()
            effective = [manual.get(p, l) for p, l in zip(pids, rule)]
            if effective == rule:
                return raw
            df = raw.copy()
            df["rule_label"] = rule
            df["label"] = effective
            return df
    return pd.DataFrame()


def _load_all(data_dir=BASE_DIR):
    frames = [_load_category(c, data_dir) for c in DATASET_FILES]
    frames = [f for f in frames if not f.empty]
    if not frames:
        return pd.DataFrame(columns=["src_ip", "label", "src_category"])
    return pd.concat(frames, ignore_index=True, sort=False)


_unknown_cache = (None, pd.DataFrame())


def _file_stamp(path):
    try:
        st = path.stat()
        return (st.st_mtime, st.st_size)
    except OSError:
        return None


def _load_unknown_events():
    """data/unknown_events.csv נכתב ע"י auto_retrain.py (המסלול המהיר).
    נקרא מחדש רק כשהקובץ השתנה."""
    global _unknown_cache
    stamp = _file_stamp(UNKNOWN_EVENTS_PATH)
    if stamp is None:
        return pd.DataFrame()
    if _unknown_cache[0] == stamp:
        return _unknown_cache[1]
    try:
        # pattern_id נקרא כטקסט: מזהה כמו "123e45678901" היה נקרא אחרת כמספר
        df = pd.read_csv(UNKNOWN_EVENTS_PATH, on_bad_lines="skip", dtype={"pattern_id": str})
    except Exception:
        return pd.DataFrame()
    _unknown_cache = (stamp, df)
    return df


_external_cache = (None, None)


def _load_external_unknown():
    """data/external_unknown.csv נכתב ע"י replay_external.py — unknown מהלוגים האמיתיים, לתיוג ידני."""
    global _external_cache
    stamp = _file_stamp(EXTERNAL_UNKNOWN_PATH)
    if stamp is None:
        return pd.DataFrame()
    if _external_cache[0] == stamp:
        return _external_cache[1]
    try:
        df = pd.read_csv(EXTERNAL_UNKNOWN_PATH, on_bad_lines="skip", dtype={"pattern_id": str})
    except Exception:
        return pd.DataFrame()
    _external_cache = (stamp, df)
    return df


# יומן ה-unknown הוא היסטוריה: מה שהמודל *של אז* לא זיהה. אחרי כל מודל חדש auto_retrain.py
# בודק אותו מחדש (unknown_review.py) וכותב את המצב של כל דפוס ל-data/unknown_review.json:
# open = עדיין לא מזוהה · fast/slow/explained/similar/manual = כבר מזוהה (ואיך) · stale = הנתונים
# נבנו מחדש והדפוס כבר לא קיים. "לא מזוהים" בדשבורד = רק ה-open (וחדשים שעוד לא נבדקו).
REVIEW_PATH = BASE_DIR / "data" / "unknown_review.json"
CORRECTIONS_PATH = BASE_DIR / "data" / "corrections.csv"
_review_cache = (None, {})


def _review():
    global _review_cache
    stamp = _file_stamp(REVIEW_PATH)
    if _review_cache[0] == stamp:
        return _review_cache[1]
    try:
        data = json.loads(REVIEW_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}
    _review_cache = (stamp, data)
    return data


def _unknown_recheck():
    """pattern_id -> {"status", "label"?, "evidence"?} (מהבדיקה החוזרת האחרונה)."""
    st = dict(_review().get("patterns", {}))
    for pid, label in _manual_label_map().items():   # תיוג שנעשה אחרי הבדיקה האחרונה — חל מיד
        if pid in st and st[pid].get("status") != "manual":
            st[pid] = {"status": "manual", "label": label}
    return st


def _unknown_status_series(df):
    if df.empty or "pattern_id" not in df.columns:
        return pd.Series("open", index=df.index)
    status = _unknown_recheck()
    pid = df["pattern_id"].fillna("").astype(str)
    # שורה בלי מזהה דפוס (נרשמה לפני שהיה pattern_id) — אי אפשר לבדוק אותה שוב: "ישנה", כמו stale
    return pid.map(lambda p: (status.get(p) or {}).get("status", "open") if p else "stale")


def _unknown_open_mask(df):
    """True = עדיין unknown (כולל חדשים שעוד לא נבדקו). שורות ישנות בלי מזהה דפוס = stale."""
    return _unknown_status_series(df) == "open"


def _resolved_summary(df, open_mask):
    status = _unknown_recheck()
    st = _unknown_status_series(df)
    done = df[(st != "open") & (st != "stale")]
    by_label, by_how = Counter(), Counter()
    for p in done.get("pattern_id", pd.Series(dtype=str)).fillna("").astype(str):
        by_label[(status.get(p) or {}).get("label", "?")] += 1
        by_how[(status.get(p) or {}).get("status", "?")] += 1
    stale = df[st == "stale"]
    return {"rows": int(len(done)), "patterns": int(done["pattern_id"].nunique()) if len(done) else 0,
            "by_label": dict(by_label.most_common()), "by_how": dict(by_how.most_common()),
            "stale_rows": int(len(stale)), "reviewed_at": _review().get("reviewed_at")}


@app.get("/api/unknown/corrections")
def unknown_corrections(limit: int = Query(50, ge=1, le=500)):
    """מה תוקן בבדיקות החוזרות (data/corrections.csv) + דפוסים סותרים (אותם ערכים, תוויות שונות)."""
    rows = []
    if CORRECTIONS_PATH.exists():
        try:
            c = pd.read_csv(CORRECTIONS_PATH, on_bad_lines="skip", dtype=str).fillna("")
            # "ישן — לא ניתן לבדוק" זה לא תיקון: הנתונים נבנו מחדש והדפוס כבר לא קיים. לא מציגים.
            if "to_status" in c.columns:
                c = c[c["to_status"] != "stale"]
            rows = c.tail(limit).iloc[::-1].to_dict("records")
            total = int(len(c))
        except Exception:
            total = 0
    else:
        total = 0
    rv = _review()
    conflicts = rv.get("conflicts") or {}
    return JSONResponse({"total": total, "rows": [{k: _clean(v) for k, v in r.items()} for r in rows],
                         "reviewed_at": rv.get("reviewed_at"), "counts": rv.get("counts", {}),
                         "conflicts_count": conflicts.get("count", 0),
                         "conflicts": [{"pattern_id": p, "labels": labs} for p, labs in
                                       list((conflicts.get("patterns") or {}).items())[:20]]})


@app.get("/")
def index():
    index_path = TEMPLATES_DIR / "dashboard.html"
    if not index_path.exists():
        raise HTTPException(status_code=500, detail="templates/dashboard.html not found")
    return FileResponse(index_path)


@app.get("/api/summary")
def summary():
    _ue = _load_unknown_events()
    total_unknown_events = int(_unknown_open_mask(_ue).sum()) if not _ue.empty else 0
    df = _load_all()
    if df.empty:
        return JSONResponse({
            "total_events": 0,
            "total_unique_ips": 0,
            "total_unknown_events": total_unknown_events,
            "external_unknown_open": _external_open_summary()["rows"],
            "by_label": {},
            "top_ips": [],
            "message": "אין עדיין נתונים. הריצו attack_parser.py + feature_extractor.py, "
                       "או python3 ml_classifier.py --demo לבדיקה מהירה.",
        })

    labels_all = df["label"].fillna("normal").astype(str)
    by_label = {k: int(v) for k, v in labels_all.value_counts().items()}
    top_ips = (
        df.groupby("src_ip").size().sort_values(ascending=False).head(10).reset_index(name="event_count")
    )
    malicious_mask = labels_all != "normal"

    def _main_threat(s):
        # הצבע של IP = סוג התקיפה הנפוץ אצלו (לא "normal" רק כי רוב החלונות שלו שקטים)
        attacks = s[s != "normal"]
        return attacks.value_counts().idxmax() if len(attacks) else "normal"

    sub = df[df["src_ip"].isin(top_ips["src_ip"])]
    top_ips_labels = labels_all[sub.index].groupby(sub["src_ip"]).agg(_main_threat).to_dict()
    # כל חלון זמן של IP נספר ב-4 קבצים (גלאי אחד לכל קובץ) — זה מספר החלונות האמיתי
    unique_windows = int(df[["src_ip", "window"]].drop_duplicates().shape[0]) if "window" in df.columns else None

    return JSONResponse({
        "total_events": int(len(df)),
        "total_unique_windows": unique_windows,
        "total_unique_ips": int(df["src_ip"].nunique()),
        "total_malicious_events": int(malicious_mask.sum()),
        "total_unknown_events": total_unknown_events,
        "external_unknown_open": _external_open_summary()["rows"],   # unknown מהלוגים האמיתיים שעוד לא תויגו
        "unknown_log_rows": int(len(_ue)),
        "unknown_stale_rows": int((_unknown_status_series(_ue) == "stale").sum()) if not _ue.empty else 0,
        "by_label": by_label,
        "top_ips": [
            {
                "src_ip": row["src_ip"],
                "event_count": int(row["event_count"]),
                "dominant_label": top_ips_labels.get(row["src_ip"], "normal"),
            }
            for _, row in top_ips.iterrows()
        ],
    })


@app.get("/api/attacks")
def attacks(category: str = Query(..., description="brute_force|ddos|port_scanning|ip_anomalies"),
            limit: int = Query(50, ge=1, le=1000)):
    if category not in DATASET_FILES:
        raise HTTPException(status_code=404, detail=f"Unknown category '{category}'. "
                                                       f"Valid: {list(DATASET_FILES)}")
    df = _load_category(category)
    if df.empty:
        return JSONResponse({"category": category, "rows": []})
    return JSONResponse({
        "category": category,
        "row_count": len(df),
        # tail = השורות האחרונות (החדשות) בקובץ
        "rows": json.loads(df.tail(limit).to_json(orient="records")),
    })


def _external_open_summary():
    """unknown מהבדיקה על לוגים אמיתיים שעוד לא תויגו: כמה אירועים, כמה דפוסים, ולפי סיבה."""
    ext = _load_external_unknown()
    if ext.empty or "pattern_id" not in ext.columns:
        return {"rows": 0, "patterns": 0, "by_reason": {}}
    labeled = {pid for pid, r in _load_manual_labels().items() if (r or {}).get("label")}
    rv = _review()   # הבדיקה החוזרת: דפוס שהמודל החדש כבר מזהה — לא פתוח (גם אם אותו דפוס מופיע ביומן של השרת)
    resolved = {pid for st_map in (rv.get("external_patterns") or {}, rv.get("patterns") or {})
                for pid, st in st_map.items() if (st or {}).get("status") not in (None, "open", "stale")}
    open_ext = ext[~ext["pattern_id"].astype(str).isin(labeled | resolved)]
    return {"rows": int(len(open_ext)), "patterns": int(open_ext["pattern_id"].nunique()),
            "labeled_rows": int(len(ext) - len(open_ext)),
            "by_reason": {str(k): int(v) for k, v in open_ext.get("reason", pd.Series(dtype=str)).fillna("")
                          .astype(str).value_counts().items() if k}}


@app.get("/api/unknown")
def unknown_events(limit: int = Query(100, ge=1, le=1000)):
    df = _load_unknown_events()
    external = _external_open_summary()
    if df.empty:
        return JSONResponse({"row_count": 0, "rows": [], "resolved": {"rows": 0, "patterns": 0, "by_label": {}},
                             "external": external})
    open_mask = _unknown_open_mask(df)
    return JSONResponse({
        "row_count": int(open_mask.sum()),           # עדיין unknown מול המודל הנוכחי
        "log_rows": int(len(df)),                    # כל היומן
        "resolved": _resolved_summary(df, open_mask),
        "external": external,                        # מהלוגים האמיתיים — מחכים לתיוג בטבלה למטה
        "rows": json.loads(df[open_mask].tail(limit).to_json(orient="records")),
    })


def _load_manual_labels():
    """pattern_id -> {"label", "src_category", "labeled_at"}"""
    if not MANUAL_LABELS_PATH.exists():
        return {}
    with open(MANUAL_LABELS_PATH, "r", encoding="utf-8", newline="") as f:
        return {r["pattern_id"]: r for r in csv.DictReader(f) if r.get("pattern_id")}


_manual_cache = (None, {})


def _manual_label_map():
    """pattern_id -> label, נקרא מחדש רק כשהקובץ משתנה."""
    global _manual_cache
    try:
        mtime = MANUAL_LABELS_PATH.stat().st_mtime
    except FileNotFoundError:
        return {}
    if _manual_cache[0] != mtime:
        _manual_cache = (mtime, {pid: r["label"] for pid, r in _load_manual_labels().items()
                                 if is_valid_label(r.get("label"))})
    return _manual_cache[1]


def _mode(series):
    s = series.dropna().astype(str)
    s = s[s != ""]
    return s.mode().iloc[0] if len(s) else ""


_patterns_cache = {}  # (קובץ unknown, קובץ תיוגים, sort, limit) -> תשובה מוכנה


def _num(v):
    try:
        f = float(v)
        return None if f != f else f
    except (TypeError, ValueError):
        return None


@app.get("/api/unknown/patterns")
def unknown_patterns(limit: int = Query(30, ge=1, le=500), sort: str = Query("recent"),
                     include_resolved: int = Query(0)):
    """אותו דפוס בדיוק (אותם features) שחוזר מאות פעמים מוצג כשורה אחת עם
    מספר מופעים. שורות ישנות שנרשמו לפני שהיה pattern_id מקובצות לפי תוצאת
    המודל, ואי אפשר לתייג אותן (אין להן מזהה שמתאים לשורות ב-dataset).

    מחושב מחדש רק כשאחד הקבצים השתנה."""
    status = _unknown_recheck()
    cache_key = (_file_stamp(UNKNOWN_EVENTS_PATH), _file_stamp(MANUAL_LABELS_PATH), sort, limit,
                 _file_stamp(REVIEW_PATH), include_resolved, _file_stamp(EXTERNAL_UNKNOWN_PATH))
    if cache_key in _patterns_cache:
        return JSONResponse(_patterns_cache[cache_key])

    df = _load_unknown_events()
    ext = _load_external_unknown()   # דפוסים מהלוגים האמיתיים — מסומנים "אמיתי", מתויגים באותה דרך
    if not ext.empty:
        df = pd.concat([df.assign(source="lab") if not df.empty else df, ext.assign(source="external")],
                       ignore_index=True, sort=False)
    if df.empty:
        return JSONResponse({"total_patterns": 0, "patterns": []})
    cols = ("pattern_id", "event_time", "src_category", "rf_label", "rf_confidence",
            "cluster_label", "cluster_distance", "logged_at", "src_ip", "mitre", "commands", "activity", "window",
            "reason", "source")
    data = {c: (df[c].fillna("").astype(str).tolist() if c in df.columns else [""] * len(df)) for c in cols}
    manual = _load_manual_labels()

    groups = {}
    for i in range(len(df)):
        pid = data["pattern_id"][i]
        key = pid if pid else ("legacy:" + "|".join(data[c][i] for c in
                               ("src_category", "rf_label", "rf_confidence", "cluster_label", "cluster_distance")))
        g = groups.get(key)
        if g is None:
            g = groups[key] = {"count": 0, "ips": {}, "times": [], "cat": Counter(), "rf": Counter(),
                               "cl": Counter(), "conf": [], "dist": [], "techs": Counter(), "cmd": "",
                               "activity": "", "checked": False, "sample": None, "sample_t": "",
                               "reason": Counter(), "external": 0}
        g["count"] += 1
        if data["source"][i] == "external":
            g["external"] += 1
        g["ips"][data["src_ip"][i]] = True
        g["times"].append(data["event_time"][i] or data["logged_at"][i])
        for name, col in (("cat", "src_category"), ("rf", "rf_label"), ("cl", "cluster_label"), ("reason", "reason")):
            if data[col][i]:
                g[name][data[col][i]] += 1
        for name, col in (("conf", "rf_confidence"), ("dist", "cluster_distance")):
            v = _num(data[col][i])
            if v is not None:
                g[name].append(v)
        for t in data["mitre"][i].split(";"):
            if t and t != "-":
                g["techs"][t] += 1
        if data["mitre"][i] or data["activity"][i]:
            g["checked"] = True  # הראיות נבדקו (גם אם לא נמצאה טכניקה)
        if data["activity"][i] and data["activity"][i] != "-":
            g["activity"] = data["activity"][i]
        if data["commands"][i]:
            g["cmd"] = data["commands"][i]
        t = data["event_time"][i] or data["logged_at"][i]
        if data["window"][i] and t >= g["sample_t"]:  # המופע האחרון שיש לו חלון זמן — בשביל "למה?"
            g["sample"] = {"category": data["src_category"][i], "ip": data["src_ip"][i], "window": data["window"][i]}
            g["sample_t"] = t

    top = lambda c: c.most_common(1)[0][0] if c else ""
    out = []
    for key, g in groups.items():
        labelable = not key.startswith("legacy:")
        ips = list(g["ips"])
        # הצעת MITRE ATT&CK: מה התוקף עשה בפועל (נרשם ע"י auto_retrain.py)
        text, slug, existing = mitre_mapping.summarize(g["techs"].keys())
        if text:
            suggestion = {"kind": "technique", "text": text, "slug": slug, "existing": existing}
        elif g["checked"]:
            suggestion = {"kind": "none_found", "text": "לא זוהתה טכניקת תקיפה מוכרת", "slug": None, "existing": None}
        else:
            suggestion = {"kind": "no_data", "text": "אין ראיות — נרשם לפני שנשמר זמן האירוע",
                          "slug": None, "existing": None}
        now = status.get(key) if labelable else None
        if labelable and not now and g["external"]:
            now = (_review().get("external_patterns") or {}).get(key)   # בדיקה חוזרת של הלוגים האמיתיים
        if labelable and (not now or now.get("status") == "open") and (manual.get(key) or {}).get("label"):
            now = {"status": "manual", "label": manual[key]["label"]}   # דפוס מהלוגים האמיתיים שתויג
        out.append({
            "now_status": (now or {}).get("status", "open") if labelable else "stale",   # מהבדיקה החוזרת האחרונה
            "now_label": (now or {}).get("label"),
            "now_evidence": (now or {}).get("evidence"),
            "reason": top(g["reason"]),
            "pattern_id": key if labelable else "",
            "labelable": labelable,
            "src_category": top(g["cat"]),
            "count": g["count"],
            "n_ips": len(ips),
            "ips": ips[:3],
            "first_seen": min(g["times"]),
            "last_seen": max(g["times"]),
            "rf_label": top(g["rf"]),
            "rf_confidence": round(sum(g["conf"]) / len(g["conf"]), 4) if g["conf"] else None,
            "cluster_label": top(g["cl"]),
            "cluster_distance": round(sum(g["dist"]) / len(g["dist"]), 4) if g["dist"] else None,
            "manual_label": (manual.get(key) or {}).get("label") if labelable else None,
            "mitre": [{"id": t, "name": mitre_mapping.NAMES.get(t, (t, t))[0],
                       "he": mitre_mapping.NAMES.get(t, (t, t))[1], "count": n}
                      for t, n in g["techs"].most_common()],
            "suggestion": suggestion,
            "external": g["external"],                 # כמה מהמופעים מהלוגים האמיתיים
            "commands": g["cmd"],
            "activity": g["activity"],
            "sample": g["sample"],
        })
    # sort=recent (ברירת מחדל): הדפוסים שנראו לאחרונה קודם — תקיפה חדשה מופיעה למעלה.
    # sort=count: הנפוצים קודם. בשני המצבים: קודם מה שאפשר לתייג (עם מזהה דפוס).
    if sort == "count":
        out.sort(key=lambda p: p["last_seen"], reverse=True)
        out.sort(key=lambda p: (not p["labelable"], -p["count"]))
    else:
        out.sort(key=lambda p: p["last_seen"], reverse=True)
        out.sort(key=lambda p: not p["labelable"])
    resolved = [p for p in out if p["now_status"] not in ("open", "stale")]
    stale = [p for p in out if p["now_status"] == "stale"]
    if not include_resolved:
        out = [p for p in out if p["now_status"] == "open"]
    result = {
        "resolved_patterns": len(resolved),
        "resolved_rows": sum(p["count"] for p in resolved),
        "stale_patterns": len(stale),
        "stale_rows": sum(p["count"] for p in stale),
        "total_patterns": len(out),
        "total_rows": int(len(df)),
        "labeled_patterns": sum(1 for p in out if p["manual_label"]),
        # סוגים חדשים שהאנליסט כבר הגדיר — מופיעים ברשימת התיוג לשימוש חוזר
        "custom_labels": sorted({r.get("label") for r in manual.values()} - set(VALID_LABELS) - {None, ""}),
        "patterns": out[:limit],
    }
    _patterns_cache.clear()  # שומרים רק את התשובה העדכנית
    _patterns_cache[cache_key] = result
    return JSONResponse(result)


HEARTBEAT_PATH = BASE_DIR / "state" / "heartbeat.json"   # נכתב ע"י auto_retrain.py בכל מחזור


def _listening_ports():
    """פורטי TCP שמשהו מאזין עליהם (מצב LISTEN), מתוך /proc/net/tcp ו-tcp6 —
    בלי לפתוח חיבור. None = אין שם מידע (למשל WSL1, שבו הקבצים האלה ריקים)."""
    ports, any_entries = set(), False
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(path, encoding="ascii") as f:
                next(f, None)  # שורת כותרת
                for line in f:
                    parts = line.split()
                    if len(parts) > 3:
                        any_entries = True
                        if parts[3] == "0A":  # 0A = LISTEN
                            ports.add(int(parts[1].rsplit(":", 1)[1], 16))
        except (OSError, ValueError, IndexError):
            continue
    return ports if any_entries else None


def _port_taken(port):
    """WSL1 / מערכת בלי /proc/net/tcp: מנסים לתפוס את הפורט לרגע (bind בלי listen
    ובלי חיבור — Cowrie לא רואה כלום). תפוס = מישהו מאזין עליו. None = לא ידוע."""
    import errno
    import socket
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("0.0.0.0", port))  # בלי SO_REUSEADDR, בכוונה
        return False
    except OSError as e:
        return True if e.errno == errno.EADDRINUSE else None
    finally:
        sock.close()


@app.get("/api/health")
def health():
    """האם כל חלקי המערכת חיים: Cowrie מאזין? auto_retrain רץ? מתי היה האימון
    האחרון?"""
    now = time.time()
    listening = _listening_ports()

    def port_open(port):
        # לא מתחברים לפורט! כל חיבור ל-Cowrie נרשם אצלו כ"תוקף" חדש מ-127.0.0.1
        # ונכנס לדאטה. במקום זה: רשימת ה-LISTEN של המערכת, ואם היא ריקה (WSL1) —
        # בדיקה אם הפורט תפוס.
        if listening is not None:
            return port in listening
        return _port_taken(port)

    hb = {}
    try:
        hb = json.loads(HEARTBEAT_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        pass
    hb_age = now - hb["ts"] if hb.get("ts") else None
    alive = hb_age is not None and hb_age < 90
    eval_stamp = _file_stamp(MODELS_DIR / "evaluation.json")
    return JSONResponse({
        "cowrie_ssh": port_open(2222),
        "cowrie_telnet": port_open(2223),
        "auto_retrain_alive": alive,
        "auto_retrain_age_seconds": round(hb_age) if hb_age is not None else None,
        "auto_retrain_error": hb.get("error"),
        # heartbeat ישן (auto_retrain כבוי) לא אומר שאימון רץ עכשיו
        "retrain_running": alive and bool(hb.get("retrain_running")),
        "last_retrain_error": hb.get("last_retrain_error"),
        "last_retrain_seconds": hb.get("last_retrain_seconds"),
        # כמה חלונות הוכרעו בכל מסלול (מהיר / איטי / unknown / ידני) וכמה זמן לקחו
        "decisions": (hb.get("decisions") or {}) if alive else {},
        "decision_ms": (hb.get("decision_ms") or {}) if alive else {},
        "model_age_seconds": round(now - eval_stamp[0]) if eval_stamp else None,
    })


_label_lock = threading.Lock()


_ALLOWED_ORIGINS = {"http://127.0.0.1:8000", "http://localhost:8000"}


@app.post("/api/unknown/label")
def label_pattern(request: Request, payload: dict = Body(...)):
    """תיוג ידני של דפוס מהדשבורד. נשמר ב-data/manual_labels.csv: auto_retrain.py
    מחיל אותו מיד על אירועים חדשים ומפעיל אימון מלא, ו-ml_classifier.py נותן
    לכל השורות עם הדפוס הזה את התווית של האנליסט. label ריק = ביטול תיוג."""
    # רק מהדשבורד עצמו: אתר אחר שפתוח בדפדפן לא יכול לשלוח תיוג ל-127.0.0.1 (CSRF)
    origin = request.headers.get("origin")
    if origin and origin not in _ALLOWED_ORIGINS and not origin.startswith(("http://127.0.0.1:", "http://localhost:")):
        raise HTTPException(status_code=403, detail="בקשה ממקור לא מורשה")
    if "application/json" not in request.headers.get("content-type", ""):
        raise HTTPException(status_code=415, detail="נדרש Content-Type: application/json")
    pid = str(payload.get("pattern_id", "")).strip()
    label = str(payload.get("label", "")).strip()
    if not re.fullmatch(r"[0-9a-f]{12}", pid):
        raise HTTPException(status_code=400, detail="pattern_id לא תקין")
    if label and not is_valid_label(label):
        raise HTTPException(status_code=400, detail="תווית לא תקינה: סוג קיים, או שם חדש באנגלית "
                                                    "(אותיות קטנות, ספרות ו-_, 3–30 תווים, לא unknown)")
    unknown = pd.concat([_load_unknown_events(), _load_external_unknown()], ignore_index=True, sort=False)
    if unknown.empty or "pattern_id" not in unknown.columns or not (unknown["pattern_id"] == pid).any():
        raise HTTPException(status_code=404, detail="הדפוס לא נמצא ב-unknown_events.csv / external_unknown.csv")
    category = _mode(unknown.loc[unknown["pattern_id"] == pid, "src_category"])

    with _label_lock:
        labels = _load_manual_labels()
        if label:
            labels[pid] = {"pattern_id": pid, "src_category": category, "label": label,
                           "labeled_at": time.strftime("%Y-%m-%d %H:%M:%S")}
        else:
            labels.pop(pid, None)
        MANUAL_LABELS_PATH.parent.mkdir(parents=True, exist_ok=True)
        tmp = MANUAL_LABELS_PATH.with_suffix(".tmp")
        with open(tmp, "w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=["pattern_id", "src_category", "label", "labeled_at"],
                                    extrasaction="ignore")
            writer.writeheader()
            writer.writerows(labels.values())
        os.replace(tmp, MANUAL_LABELS_PATH)
    return JSONResponse({"ok": True, "pattern_id": pid, "label": label or None, "labeled_patterns": len(labels)})


def _window_seconds(w):
    # חלונות של 10 שניות הם מספרים מעל 100 מיליון; חלונות ישנים של 60 שניות מתחת
    return w * 10 if w > 100_000_000 else w * 60


def _data_now(df):
    """סוף החלון האחרון שנכתב (שעון הפרויקט) — "עכשיו" של ציון הסיכון. None = אין נתונים
    (ואז ip_profile משתמש בשעון של עכשיו)."""
    if df is None or df.empty or "window" not in df.columns:
        return None
    w = pd.to_numeric(df["window"], errors="coerce").dropna()
    if w.empty:
        return None
    return float(w.astype("int64").map(_window_seconds).max()) + 10


@app.get("/api/timeline")
def timeline(hours: int = Query(24, ge=1, le=168)):
    """כמה שורות תקיפה (label שאינו normal) בכל שעה, לפי סוג. השעות הן של
    הנתונים האחרונים שיש (לא בהכרח עכשיו). מוצג בשעה המקומית האמיתית (חורף/קיץ) —
    החלונות עצמם ב"שעון הפרויקט" (cowrie_clock.py), שלא קופץ במעבר שעון."""
    per_hour = {}
    newest_hour = None
    without_time = []
    for category in DATASET_FILES:
        df = _load_category(category)
        if df.empty:
            continue
        if "window" not in df.columns:
            without_time.append(category)
            continue
        w = pd.to_numeric(df["window"], errors="coerce")
        ok = w.notna()
        if not ok.any():
            without_time.append(category)
            continue
        secs = w[ok].astype("int64").map(_window_seconds)
        hour = secs // 3600
        newest = int(hour.max())
        newest_hour = newest if newest_hour is None else max(newest_hour, newest)
        labels = df.loc[ok, "label"].fillna("normal").astype(str)
        attack = labels != "normal"
        for (h, lbl), n in pd.DataFrame({"h": hour[attack], "l": labels[attack]}).value_counts().items():
            per_hour.setdefault(int(h), {})
            per_hour[int(h)][lbl] = per_hour[int(h)].get(lbl, 0) + int(n)

    if newest_hour is None:
        return JSONResponse({"hours": [], "without_time": without_time})
    out = []
    for h in range(newest_hour - hours + 1, newest_hour + 1):
        out.append({
            "hour": cowrie_clock.local_str(h * 3600, "%Y-%m-%d %H:00"),
            "counts": per_hour.get(h, {}),
        })
    return JSONResponse({"hours": out, "without_time": without_time})


@app.get("/api/model")
def model_evaluation():
    eval_path = MODELS_DIR / "evaluation.json"
    if not eval_path.exists():
        raise HTTPException(
            status_code=404,
            detail="אין עדיין דוח מודל. הריצו: python3 ml_classifier.py --datadir . "
                   "(או --demo לבדיקה מהירה).",
        )
    data = json.loads(eval_path.read_text(encoding="utf-8"))
    data["feature_names_he"] = explain.FEATURE_HE
    # features שקבועים בכל השורות של הגלאי שלהם — בגרף מסומנים ב-*, כי הם רק "מסמנים את הגלאי"
    appears = {}   # feature -> [קבוע בגלאי הזה?] לכל גלאי שיש בו את העמודה
    for category in DATASET_FILES:
        df = _load_category(category)
        if df.empty:
            continue
        const_here = _constant_features(category)
        for f in df.columns:
            if f not in NON_FEATURE_COLUMNS and f != "rule_label":
                appears.setdefault(f, []).append(f in const_here)
    data["feature_constant"] = sorted(f for f, flags in appears.items() if flags and all(flags))
    return JSONResponse(data)


@app.get("/api/external")
def external_replays():
    """תוצאות replay_external.py — בדיקה על לוגים אמיתיים מהאינטרנט (external_replay/<יום>/report.json)."""
    base = BASE_DIR / "external_replay"
    days = []
    if base.is_dir():
        for d in sorted(p for p in base.iterdir() if p.is_dir()):
            try:
                rep = json.loads((d / "report.json").read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            rep["day"] = d.name
            samples = []
            try:
                uw = pd.read_csv(d / "unknown_windows.csv", dtype=str).fillna("")
                with_cmd = uw[uw["commands"] != ""]
                both = pd.concat([with_cmd, uw[uw["commands"] == ""]])
                # התנהגויות שונות (טכניקות / סיבה) — לא 8 פעמים אותו בוט
                key = both["mitre"].where(both["mitre"] != "", "r:" + both["reasons"] + "|" + both["commands"]) \
                    if {"mitre", "reasons"} <= set(both.columns) else None
                if key is not None:
                    both = both[~key.duplicated()]
                for r in both.head(8).to_dict("records"):
                    s = {k: _clean(v) for k, v in r.items()}
                    # מה התוקף עשה — בשמות הטכניקות בעברית, במקום הפקודות הגולמיות
                    s["mitre_he"] = [mitre_mapping.NAMES[t][1] for t in str(s.get("mitre") or "").split(";")
                                     if t in mitre_mapping.NAMES]
                    samples.append(s)
            except Exception:
                pass
            rep["unknown_samples"] = samples
            days.append(rep)
    return JSONResponse({"days": days})


@app.get("/api/experiments")
def experiments():
    """models/experiments.json — נוצר ע"י evaluate.py (לא חלק מהאימון האוטומטי)."""
    path = MODELS_DIR / "experiments.json"
    if not path.exists():
        return JSONResponse({"available": False})
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except ValueError:
        return JSONResponse({"available": False, "error": "הקובץ פגום — להריץ שוב evaluate.py"})
    data["available"] = True
    return JSONResponse(data)


# ---------------------------------------------------------------------------
# "למה?" — הסבר לתצפית אחת (explain.py)
# ---------------------------------------------------------------------------
_explainer = explain.Explainer(MODELS_DIR)
_typical_cache = {}


def _typical_values():
    """חציון של כל feature לכל תווית ("מה רגיל"), מכל 4 הקבצים. מחושב מחדש רק כשקובץ השתנה."""
    stamps = tuple(_file_stamp(BASE_DIR / n) for names in DATASET_FILES.values() for n in names)
    if _typical_cache.get("stamps") == stamps:
        return _typical_cache["value"]
    out = {}
    for category in DATASET_FILES:
        df = _load_category(category)
        if df.empty or "label" not in df.columns:
            continue
        feats = [c for c in df.columns if c not in NON_FEATURE_COLUMNS and c not in ("rule_label",)]
        num = df[feats].apply(pd.to_numeric, errors="coerce")
        med = num.groupby(df["label"].fillna("normal")).median()
        counts = df["label"].fillna("normal").value_counts()
        for label, row in med.iterrows():
            for f, v in row.items():
                if pd.isna(v):
                    continue
                prev = out.setdefault(label, {}).get(f)
                # feature שמופיע בכמה קבצים (has_network_capture): לפי הקובץ שבו לתווית הכי הרבה שורות
                if prev is None or counts.get(label, 0) > prev[1]:
                    out[label][f] = (float(v), int(counts.get(label, 0)))
    value = {label: {f: v for f, (v, _n) in feats.items()} for label, feats in out.items()}
    _typical_cache.update(stamps=stamps, value=value)
    return value


_constant_cache = {}


def _constant_features(category):
    """features שהערך שלהם זהה בכל השורות של הגלאי (למשל geo_risk_score=5 בלי GeoLite2)."""
    df = _load_category(category)
    stamp = tuple(_file_stamp(BASE_DIR / n) for n in DATASET_FILES[category])
    if _constant_cache.get(category, (None,))[0] == stamp:
        return _constant_cache[category][1]
    feats = [c for c in df.columns if c not in NON_FEATURE_COLUMNS and c not in ("rule_label",)] if not df.empty else []
    const = {f for f in feats if df[f].nunique(dropna=False) <= 1} if len(df) > 1 else set()
    _constant_cache[category] = (stamp, const)
    return const


_external_rows_cache = {}


def _load_external_category(category):
    """שורות ה-features של הבדיקה על לוגים אמיתיים (external_replay/<יום>/) — בשביל "למה?"."""
    files = sorted(p for d in (BASE_DIR / "external_replay").glob("*/") for p in
                   (d / n for n in DATASET_FILES.get(category, [])) if p.exists())
    key = (category, tuple((str(p), _file_stamp(p)) for p in files))
    if key not in _external_rows_cache:
        frames = []
        for p in files:
            try:
                frames.append(pd.read_csv(p, on_bad_lines="skip"))
            except Exception:
                continue
        _external_rows_cache.clear()
        _external_rows_cache[key] = pd.concat(frames, ignore_index=True, sort=False) if frames else pd.DataFrame()
    return _external_rows_cache[key]


def _lab_row_missing(category, ip, window, pid):
    """אין שורה כזו בנתוני השרת (למשל replay של לוג אמיתי שבו הכתובות לא הוצפנו) — מחפשים ב-external_replay."""
    df = _load_category(category)
    if df.empty or not ip or not window or "window" not in df.columns:
        return False
    try:
        w = int(float(window))
    except (ValueError, OverflowError):
        return False
    if ((df["src_ip"].astype(str) == ip) & (pd.to_numeric(df["window"], errors="coerce") == w)).any():
        return False
    ext = _load_external_unknown()
    return not ext.empty and bool(((ext["src_ip"].astype(str) == ip) & (pd.to_numeric(ext["window"], errors="coerce") == w)).any())


_SPECIAL_EXPLAIN = {
    _pattern_id("uninspected", {"direct-tcpip": 1}):
        "unknown בגלל מה שקרה בחלון, לא בגלל המודל: התוקף השתמש בשרת כממסר (direct-tcpip) — פעילות ש-4 הגלאים "
        "לא בודקים — ואף גלאי לא זיהה בחלון תקיפה מוכרת. הצעת MITRE: T1090 (Proxy).",
    _pattern_id("uninspected", {"repeated_login": 1}):
        "unknown בגלל מה שקרה בשעה האחרונה, לא בגלל המודל: אותה כתובת נכנסה בהצלחה 20+ פעמים בשעה עם אותו שם "
        "משתמש וסיסמה (בוט), ואף גלאי לא זיהה תקיפה. בחלון של 10 שנ' זה נראה כמו כניסה רגילה. הצעת MITRE: T1078.",
}


@app.get("/api/explain")
def explain_row(category: str = Query(...), ip: str = Query(""), window: str = Query(""),
                pattern_id: str = Query("")):
    """למה המודל סיווג את השורה הזו כפי שסיווג, ולמה היא unknown (אם היא).
    מחפשים את שורת ה-features ב-CSV לפי (IP, חלון) — או לפי מזהה הדפוס."""
    if category not in DATASET_FILES:
        raise HTTPException(status_code=400, detail="category לא מוכר")
    if pattern_id in _SPECIAL_EXPLAIN:
        return JSONResponse({"ok": False, "error": _SPECIAL_EXPLAIN[pattern_id]})
    if ip.startswith("ext-") or _lab_row_missing(category, ip, window, pattern_id):   # חלון מהבדיקה על לוגים אמיתיים
        ext = _load_external_category(category)
        if not ext.empty and window:
            try:
                m = (ext["src_ip"].astype(str) == ip) & (pd.to_numeric(ext["window"], errors="coerce") == int(float(window)))
            except (ValueError, OverflowError):
                m = pd.Series(False, index=ext.index)
            if m.any():
                row = ext[m].iloc[-1]
                feats = [c for c in ext.columns if c not in NON_FEATURE_COLUMNS and c not in ("rule_label",)]
                result = _explainer.explain(row.to_dict(), feats, _typical_values(),
                                            constant_features=_constant_features(category), category=category)
                if result.get("ok"):
                    result["row"] = {"category": category, "ip": ip, "window": int(float(window)), "external": True}
                return JSONResponse(result)
        return JSONResponse({"ok": False, "error": "לא נמצאה שורת features לחלון הזה בבדיקה על הלוגים האמיתיים."})
    df = _load_category(category)
    if df.empty:
        raise HTTPException(status_code=404, detail="אין נתונים לגלאי הזה")
    match = pd.Series(False, index=df.index)
    if ip and window and "window" in df.columns:
        try:
            w = int(float(window))
            match = (df["src_ip"].astype(str) == ip) & (pd.to_numeric(df["window"], errors="coerce") == w)
        except (ValueError, OverflowError):   # window=inf וכדומה
            pass
    if not match.any() and re.fullmatch(r"[0-9a-f]{12}", pattern_id or ""):
        path = next((BASE_DIR / n for n in DATASET_FILES[category] if (BASE_DIR / n).exists()), None)
        if path is not None:
            cached = _csv_cache.get(path)
            raw, inode = (cached[2], cached[3]) if cached else (df, None)
            pids = _pattern_ids_cached(category, path, raw, inode=inode)
            if len(pids) == len(df):
                match = pd.Series([p == pattern_id for p in pids], index=df.index)
    if not match.any():
        return JSONResponse({"ok": False, "error": "לא נמצאה שורת features לאירוע הזה (כנראה נרשם לפני שנשמר חלון הזמן)."})
    row = df[match].iloc[-1]
    feats = [c for c in df.columns if c not in NON_FEATURE_COLUMNS and c not in ("rule_label",)]
    result = _explainer.explain(row.to_dict(), feats, _typical_values(),
                                constant_features=_constant_features(category), category=category)
    if result.get("ok"):
        # מה נרשם בזמן אמת (המודל של אז) — יכול להיות שונה מהמודל הנוכחי אחרי אימון מחדש
        logged = {k: row.get(k) for k in ("ml_predicted_label", "ml_confidence", "cluster_predicted_label", "final_label")}
        result["logged"] = {k: (None if pd.isna(v) else (float(v) if k == "ml_confidence" else str(v)))
                            for k, v in logged.items() if v is not None}
        stamp = _file_stamp(MODELS_DIR / "rf_classifier.joblib")
        result["model_age_seconds"] = round(time.time() - stamp[0]) if stamp else None
        result["row"] = {"category": category, "ip": str(row.get("src_ip", "")),
                         "window": None if pd.isna(row.get("window")) else int(float(row.get("window")))}
    return JSONResponse(result)


COWRIE_LOG_PATH = Path("/home/cowrie/cowrie/var/log/cowrie/cowrie.json")

LIVE_EVENT_LABELS = {
    "cowrie.login.failed": ("🔴", "נסיון התחברות נכשל"),
    "cowrie.login.success": ("🟢", "נסיון התחברות הצליח"),
    "cowrie.session.connect": ("🔵", "חיבור חדש נפתח"),
    "cowrie.command.input": ("⌨️", "פקודה הוקלדה"),
}

# קוראים רק את החלק החדש של cowrie.json (לפי מיקום בבתים), לא את כל הקובץ
# בכל בקשה. בטעינה הראשונה (או אחרי rotate) — רק הסוף של הקובץ.
LIVE_TAIL_BYTES = 256 * 1024
LIVE_MAX_BYTES = 2 * 1024 * 1024


# תווי כיווניות (RLO וכו') — תוקף יכול לשלוח אותם בשם משתמש/סיסמה/פקודה כדי להפוך את
# סדר הטקסט על המסך. מוחקים אותם לפני ההצגה (בלוג המקורי הם נשארים כמו שהם).
_BIDI_CONTROL = re.compile("[\u061c\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")


def _clean(v):
    return _BIDI_CONTROL.sub("", str(v)) if v is not None else ""


@app.get("/api/live-events")
def live_events(since: int = Query(-1)):
    if not COWRIE_LOG_PATH.exists():
        return JSONResponse({"events": [], "next_offset": 0})
    try:
        size = COWRIE_LOG_PATH.stat().st_size
        if since < 0 or since > size:
            # טעינה ראשונה, או שהקובץ הוחלף (rotate) — מתחילים מהסוף שלו
            start = max(0, size - LIVE_TAIL_BYTES)
        else:
            start = max(since, size - LIVE_MAX_BYTES)
        with open(COWRIE_LOG_PATH, "rb") as f:
            f.seek(start)
            chunk = f.read(size - start)
    except PermissionError:
        raise HTTPException(status_code=500, detail="No read permission on cowrie.json")

    if start > 0 and start != since:
        # התחלנו באמצע שורה — מדלגים עד סוף השורה הזאת
        first_nl = chunk.find(b"\n")
        if first_nl == -1:
            return JSONResponse({"events": [], "next_offset": start})
        chunk = chunk[first_nl + 1:]
        start = start + first_nl + 1

    # שורה אחרונה שעוד לא נכתבה עד הסוף — נקרא אותה בפעם הבאה
    last_nl = chunk.rfind(b"\n")
    if last_nl == -1:
        return JSONResponse({"events": [], "next_offset": start})
    complete = chunk[:last_nl + 1]
    next_offset = start + last_nl + 1

    events = []
    for raw in complete.decode("utf-8", errors="ignore").splitlines()[-2000:]:
        try:
            ev = json.loads(raw)
        except Exception:
            continue
        if not isinstance(ev, dict):   # שורת JSON שאינה אובייקט — מדלגים במקום לקרוס
            continue
        eid = ev.get("eventid", "")
        if eid in LIVE_EVENT_LABELS:
            icon, label_he = LIVE_EVENT_LABELS[eid]
            events.append({
                "time": ev.get("timestamp", ""),
                "icon": icon,
                "label": label_he,
                "src_ip": _clean(ev.get("src_ip", "")),
                "username": _clean(ev.get("username", "")),
                "password": _clean(ev.get("password", "")),
                "input": _clean(ev.get("input", "")),
            })
    return JSONResponse({"events": events[-500:], "next_offset": next_offset})


# ---------------------------------------------------------------------------
# כרטיס תוקף (ip_profile.py)
# ---------------------------------------------------------------------------
_cowrie_index = None


def _get_cowrie_index():
    global _cowrie_index
    if _cowrie_index is None or _cowrie_index.current != COWRIE_LOG_PATH:
        _cowrie_index = ip_profile.CowrieIndex(COWRIE_LOG_PATH)
    return _cowrie_index


# בונים את האינדקס ברקע כבר בהפעלה — כדי שגם הכרטיס הראשון ייפתח מהר
threading.Thread(target=lambda: _get_cowrie_index().refresh(), daemon=True).start()


@app.get("/api/ip")
def ip_card(ip: str = Query(...)):
    """כל מה שידוע על IP אחד: מה עשה (לוג Cowrie), איך סווג (CSV), ציון סיכון."""
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise HTTPException(status_code=400, detail="כתובת IP לא תקינה")

    df = _load_all()
    rows = df[df["src_ip"].astype(str) == ip] if not df.empty else df
    labels = rows["label"].fillna("normal").astype(str) if not rows.empty else pd.Series(dtype=str)
    label_counts = {k: int(v) for k, v in labels.value_counts().items()}
    by_detector = {k: int(v) for k, v in rows["src_category"].value_counts().items()} if not rows.empty else {}

    hourly, first_row, last_row, label_last = [], None, None, {}
    if not rows.empty and "window" in rows.columns:
        w = pd.to_numeric(rows["window"], errors="coerce")
        ok = w.notna()
        if ok.any():
            secs = w[ok].astype("int64").map(_window_seconds)
            label_last = {str(k): float(v) for k, v in secs.groupby(labels[ok]).max().items()}  # מתי כל סוג נראה לאחרונה
            first_row = cowrie_clock.local_str(int(secs.min()))
            last_row = cowrie_clock.local_str(int(secs.max()))
            hours = secs // 3600
            attack = (labels[ok] != "normal")
            per = pd.DataFrame({"h": hours, "a": attack}).groupby("h")["a"].agg(["size", "sum"])
            last_h = int(hours.max())
            for h in range(last_h - 23, last_h + 1):
                n, a = (int(per.loc[h, "size"]), int(per.loc[h, "sum"])) if h in per.index else (0, 0)
                hourly.append({"hour": cowrie_clock.local_str(h * 3600, "%d.%m %H:00"), "attack": a, "normal": n - a})

    unknown = _load_unknown_events()
    u = unknown[unknown["src_ip"].astype(str) == ip] if not unknown.empty and "src_ip" in unknown.columns else pd.DataFrame()
    n_unknown = int(len(u))
    n_unknown_patterns = int(u["pattern_id"].dropna().nunique()) if n_unknown and "pattern_id" in u.columns else 0

    agg = _get_cowrie_index().get(ip)
    cowrie = ip_profile.agg_to_json(agg)
    if cowrie is None and rows.empty and not n_unknown:
        raise HTTPException(status_code=404, detail="הכתובת לא נמצאה בנתונים")

    techniques = list(cowrie["techniques"]) if cowrie else []
    seen = {t["id"] for t in techniques}
    for label, tid in ip_profile.LABEL_TECHNIQUE.items():   # טכניקות שמזוהות מכמויות (לפי הסיווג)
        if label_counts.get(label) and tid not in seen:
            en, he = mitre_mapping.NAMES.get(tid, (tid, tid))
            techniques.append({"id": tid, "name": en, "he": he, "evidence": f"{label_counts[label]} חלונות סווגו כ-{label}"})
            seen.add(tid)

    intel = ip_profile.intel_for(ip, BASE_DIR / "data" / "enrichment_cache.json")
    unknown_last = None
    if n_unknown and "event_time" in u.columns:
        times = [ip_profile._ts_epoch(t) for t in u["event_time"].dropna().astype(str) if t]
        unknown_last = max(filter(None, times), default=None)
    # "עכשיו" של ציון הסיכון = סוף החלון האחרון בנתונים, לא השעון של היום. אחרת, בלי תקיפות
    # חדשות, הציון דועך לאפס עם הזמן (חצי כל 7 ימים) — ביום ההצגה כל הכתובות היו "0".
    # תוקף שפעל הרבה לפני האירוע האחרון עדיין מקבל פחות — רעיון הדעיכה נשמר, ביחס לנתונים.
    score, parts = ip_profile.risk_score(label_counts, agg, n_unknown, intel,
                                         label_last=label_last, unknown_last=unknown_last,
                                         now=_data_now(df))
    level, level_he = ip_profile.risk_level(score)
    return JSONResponse({
        "ip": ip,
        "risk": {"score": score, "level": level, "level_he": level_he, "parts": parts,
                 "half_life_days": ip_profile.HALF_LIFE_DAYS},
        "rows": int(len(rows)),
        "first_seen": min(filter(None, [(cowrie or {}).get("first_seen"), first_row]), default=None),
        "last_seen": max(filter(None, [(cowrie or {}).get("last_seen"), last_row]), default=None),
        "label_counts": label_counts,
        "by_detector": by_detector,
        "hourly": hourly,
        "unknown": {"rows": n_unknown, "patterns": n_unknown_patterns},
        "cowrie": cowrie,
        "techniques": techniques,
        "intel": intel,
        "index_ready": _get_cowrie_index().ready,   # False = הלוג עוד נקרא בהפעלה — הנתונים חלקיים
    })


@app.get("/api/mitre")
def mitre_matrix():
    """מפת ATT&CK: לכל טכניקה — כמה כתובות השתמשו בה וכמה פעמים, לפי טקטיקה.
    פקודות/הורדות — מלוג Cowrie; Brute-Force/DDoS/סריקה — מהסיווג (חלונות ב-CSV)."""
    per = _get_cowrie_index().technique_totals()
    df = _load_all()
    if not df.empty:
        labels = df["label"].fillna("normal").astype(str)
        for label, tid in ip_profile.LABEL_TECHNIQUE.items():
            ips = df.loc[labels == label, "src_ip"].astype(str)
            if len(ips):
                c = per.setdefault(tid, Counter())
                for ip, n in ips.value_counts().items():
                    c[ip] = max(c[ip], int(n))
    tactics = []
    for key, en, he, tids in mitre_mapping.TACTICS:
        cells = []
        for tid in tids:
            c = per.get(tid, Counter())
            name_en, name_he = mitre_mapping.NAMES.get(tid, (tid, tid))
            # Brute-Force/DDoS/סריקה נספרים בחלונות של 10 שנ' (מהסיווג); השאר — בפקודות/הורדות
            unit = "חלונות" if tid in ip_profile.LABEL_TECHNIQUE.values() else "פעמים"
            cells.append({"id": tid, "name": name_en, "he": name_he, "ips": len(c), "count": int(sum(c.values())),
                          "unit": unit,
                          "top_ips": [{"ip": ip, "count": int(n)} for ip, n in c.most_common(10)]})
        tactics.append({"key": key, "name": en, "he": he, "techniques": cells})
    seen = sum(1 for t in tactics for cell in t["techniques"] if cell["ips"])
    total = sum(len(t["techniques"]) for t in tactics)
    return JSONResponse({"tactics": tactics, "seen": seen, "total": total,
                         "index_ready": _get_cowrie_index().ready})


if TEMPLATES_DIR.exists():
    app.mount("/static", StaticFiles(directory=TEMPLATES_DIR), name="static")


if __name__ == "__main__":
    import uvicorn
    # 127.0.0.1 בלבד: הדשבורד מציג סיסמאות שתוקפים ניסו ומאפשר תיוג — לא לחשוף לרשת
    uvicorn.run("dashboard_api:app", host="127.0.0.1", port=8000)
