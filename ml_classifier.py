#!/usr/bin/env python3
"""
ml_classifier.py
מאחד את 4 קבצי ה-CSV (ddos, brute_force, port_scanning, ip_anomalies) שנוצרו
ע"י attack_parser.py ו-feature_extractor.py, ומריץ עליהם שני סוגי מודלים:

    1. Clustering (KMeans + DBSCAN) — גילוי לא-מפוקח של קבוצות תעבורה דומות,
       להשוואה מול התיוג האמיתי (label).
    2. Classification (RandomForest) — מודל מפוקח שמסווג כל שורה לאחד מ-5
       הסוגים: normal / brute_force / ddos / port_scan / malicious.

הפלט: דוח הערכה (precision/recall/f1/confusion matrix) ל-models/evaluation.json,
ומודל מאומן שמור ב-models/rf_classifier.joblib (נטען ע"י dashboard_api.py).

שימוש:
    python3 ml_classifier.py --datadir .
    python3 ml_classifier.py --datadir . --demo     # מייצר דאטה סינתטי לבדיקה
                                                       # מהירה של כל ה-pipeline
                                                       # כשאין עדיין דאטה אמיתי
"""

import argparse
import hashlib
import json
import os
import re
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.cluster import DBSCAN, KMeans
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    silhouette_score,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler

NON_FEATURE_COLUMNS = {
    "src_ip", "window", "label", "src_category", "simultaneous_connections",
    # העמודות הבאות נכתבות ע"י auto_retrain.py (המסלול המהיר) — תחזיות/
    # מדדי ביטחון של המודל *הקודם*. הן לא feature: הזנה שלהן לאימון המודל
    # *הבא* הייתה leakage מעגלי (מודל שמתאמן על ניחושי עצמו).
    "ml_predicted_label", "ml_confidence",
    "cluster_predicted_label", "cluster_distance", "methods_agree", "final_label",
    "decision_source", "pattern_id",   # מאיזה מסלול הגיעה ההחלטה / מזהה הדפוס — לא feature
    # העמודות הבאות הן בדיוק המשתנים שה-label מחושב מהם ישירות בכללי
    # attack_parser.py / feature_extractor.py (למשל label="brute_force" אם
    # failed+successful >= 4). הזנתן ל-RandomForest = leakage: המודל רק
    # "מגלה מחדש" כלל שכבר ידוע, ומגיע לדיוק מלאכותי קרוב ל-100% שלא
    # מייצג יכולת הכללה אמיתית. מסירים אותן כדי שהמודל ילמד מדפוסים עקיפים.
    "failed_logins_count", "successful_logins_count",                   # brute_force (התווית = סכום שניהם)
    "slow_guessing_last_hour",                                          # Brute-Force איטי — קלט ישיר של הכלל
    "slow_probing_last_hour",                                           # Port Scan איטי — קלט ישיר של הכלל
    "req_per_sec", "sync_score",                                        # ddos
    "unique_ports_accessed", "scan_rate_per_sec",                       # port_scanning
    "concurrent_port_connections",                                      # = מספר החיבורים בחלון — קלט של כלל הסריקה החדש
    # לא נכנסים לאימון: בלי הקלטת רשת incomplete_tcp_sessions = "חיבורים פחות סגירות" בתוך
    # חלון, כלומר רק סשן שחוצה את גבול החלון (0/1, מקרי); unusual_session_time משקף את שעות ריצת
    # הלילה של המעבדה (22:00–06:00), לא את התוקף. נשמרים ב-CSV לתצוגה.
    "incomplete_tcp_sessions", "unusual_session_time",
    "privilege_escalation_attempts", "malware_download_attempts",       # ip_anomalies
    "known_malware_hashes", "is_blacklisted",                           # ip_anomalies
}

# תווית "unknown" — כשה-RandomForest לא בטוח מספיק (ה-probability הגבוהה
# ביותר בין 5 הקטגוריות נמוכה מהסף), לא כופים עליו לבחור תווית קיימת.
# זה נותן תשובה לבעיה "האם התקפה חדשה/לא מוכרת תמיד תיפול על normal?" —
# התשובה: לא, אם המודל לא בטוח היא תסומן unknown ותישלח לבדיקה ידנית,
# במקום להיכנס בטעות ל-normal או לקטגוריית תקיפה קיימת.
UNKNOWN_LABEL = "unknown"

# משקל לכל סוג באימון. נבדק ב-evaluate.py על הנתונים שלנו: "balanced" (משקל גבוה לסוגים
# נדירים) גרם למודל לומר DDoS / Port Scan בכל ספק — precision של 10% / 28%. בלי משקלים: accuracy
# 97.7% (= התקרה), F1 macro 0.68 במקום 0.59. את DDoS ו-Port Scan ממילא מתייגים הכללים.
CLASS_WEIGHT = None
DEFAULT_UNKNOWN_THRESHOLD = 0.60

# ---------------------------------------------------------------------------
# דפוסים + תיוג ידני
# ---------------------------------------------------------------------------
# "דפוס" = כל ה-features של שורה (בלי IP / חלון זמן / תוויות). שתי שורות עם
# אותם ערכים בדיוק = אותו דפוס, גם אם הגיעו מ-IP-ים או בזמנים שונים. מזהה
# הדפוס (pattern_id) מחושב באותה פונקציה בדיוק גם ב-auto_retrain.py (בזמן
# אמת) וגם כאן (בזמן אימון), כדי שתיוג של האנליסט בדשבורד יתאים לשורות.
VALID_LABELS = ["normal", "brute_force", "ddos", "port_scan", "malicious"]
# סוג תקיפה חדש שהאנליסט מגדיר בדשבורד (למשל crypto_mining): אותיות אנגליות
# קטנות, ספרות וקו תחתון. המודל לומד אותו כקטגוריה נוספת באימון הבא.
CUSTOM_LABEL_RE = re.compile(r"^[a-z][a-z0-9_]{2,29}$")


def is_valid_label(label):
    return (isinstance(label, str) and label != UNKNOWN_LABEL
            and (label in VALID_LABELS or bool(CUSTOM_LABEL_RE.match(label))))

MANUAL_LABELS_PATH = Path(__file__).parent / "data" / "manual_labels.csv"
PATTERN_EXCLUDE = {
    "src_ip", "window", "label", "src_category",
    "ml_predicted_label", "ml_confidence", "cluster_predicted_label",
    "cluster_distance", "methods_agree", "final_label",
    "decision_source", "pattern_id", "rule_label",   # לא חלק מהדפוס — המזהים הקיימים לא משתנים
    "failed_ratio",   # נגזר ממספרי הניסיונות שכבר בדפוס — לא מוסיף מידע, והמזהים הקיימים לא משתנים
}


def _canon(value):
    try:
        f = float(value)
    except (TypeError, ValueError):
        return ""
    if f != f:  # NaN
        return ""
    return repr(round(f, 6) + 0.0)


# עמודות שנוספו אחרי שכבר היו דפוסים: כשהערך 0 הן לא נכנסות למזהה — כך המזהים של כל
# הדפוסים הקיימים (ותיוגים ידניים עליהם) לא משתנים, ורק חלון שבאמת שונה מקבל מזהה חדש.
PATTERN_SKIP_IF_ZERO = {"slow_guessing_last_hour", "slow_probing_last_hour"}
_ZERO = repr(0.0)


def pattern_id(category, values):
    """values = dict (שורה מ-auto_retrain) או שורה מ-CSV (pandas)."""
    keys = sorted(k for k in values.keys() if k not in PATTERN_EXCLUDE
                  and not (k in PATTERN_SKIP_IF_ZERO and _canon(values[k]) in (_ZERO, "")))
    text = category + "|" + "|".join(f"{k}={_canon(values[k])}" for k in keys)
    return hashlib.sha1(text.encode("utf-8")).hexdigest()[:12]


def pattern_ids_for_frame(category, df):
    keys = sorted(c for c in df.columns if c not in PATTERN_EXCLUDE)
    return pd.Series(
        [pattern_id(category, dict(zip(keys, vals))) for vals in df[keys].itertuples(index=False, name=None)],
        index=df.index, dtype=object,
    )


def model_label(label):
    """האם תווית ידנית נכנסת לאימון המודל: רק normal ו-4 הסוגים המוכרים. סוג חדש שהאנליסט הגדיר
    (persistence, proxy_abuse...) עובד ככלל ישיר — כל חלון עם אותו דפוס מקבל אותו מיד — אבל לא נלמד ע"י
    המודל: עם עשרות דוגמאות בלבד הוא רק מבלבל אותו (ניסינו: 21 שורות persistence הורידו F1 מ-0.94 ל-0.78)."""
    return label in VALID_LABELS


def load_manual_labels(path=MANUAL_LABELS_PATH):
    """data/manual_labels.csv (נכתב מהדשבורד): pattern_id -> label."""
    path = Path(path)
    if not path.exists():
        return {}
    try:
        df = pd.read_csv(path, dtype=str, on_bad_lines="skip")
    except Exception:
        return {}
    out = {}
    for pid, label in zip(df.get("pattern_id", []), df.get("label", [])):
        if isinstance(pid, str) and is_valid_label(label):
            out[pid] = label
    return out

# שם קובץ אפשרי -> תווית הקטגוריה שהוא מייצג (attack_parser.py כותב
# brute_force_dataset.csv; feature_extractor.py כותב את שאר השלושה)
DATASET_FILES = {
    "brute_force": ["brute_force_dataset.csv", "brute_force.csv"],
    "ddos": ["ddos.csv"],
    "port_scanning": ["port_scanning.csv"],
    "ip_anomalies": ["ip_anomalies.csv"],
}


# ---------------------------------------------------------------------------
# Loading + merging
# ---------------------------------------------------------------------------

LAST_MANUAL_ROWS = 0  # כמה שורות קיבלו תווית ידנית בטעינה האחרונה
LAST_EXTERNAL_ROWS = 0  # כמה שורות מהלוגים האמיתיים נכנסו (רק כאלה שהאנליסט תייג)
EXTERNAL_DIR = Path(__file__).parent / "external_replay"


def load_external_labeled(category, manual_labels):
    """שורות מהבדיקה על לוגים אמיתיים (external_replay/<יום>/) — *רק* אלה שהדפוס שלהן תויג ידנית,
    עם התווית של האנליסט. שאר הלוגים האמיתיים לא נכנסים לאימון: התוויות שלהם מהכללים, והכללים קוראים
    "תקין" לכל מה שהם לא מכירים (ניסינו — המודל למד "לא מוכר = תקין" וזיהוי סוג חדש ירד מ-100% ל-0%)."""
    if not manual_labels or not EXTERNAL_DIR.exists():
        return pd.DataFrame()
    frames = []
    for day in sorted(d for d in EXTERNAL_DIR.iterdir() if d.is_dir()):
        path = next((day / n for n in DATASET_FILES.get(category, []) if (day / n).exists()), None)
        if path is None:
            continue
        try:
            df = pd.read_csv(path, on_bad_lines="skip")
        except Exception:
            continue
        if df.empty:
            continue
        pids = pattern_ids_for_frame(category, df)
        labels = pids.map(manual_labels)
        mask = labels.notna() & labels.map(model_label).fillna(False).astype(bool)   # רק normal / 4 הסוגים
        if mask.any():
            sub = df[mask].copy()
            sub["label"] = labels[mask].to_numpy()
            sub["pattern_id"] = pids[mask].to_numpy()
            frames.append(sub)
    return pd.concat(frames, ignore_index=True, sort=False) if frames else pd.DataFrame()

# סוג שיש לו פחות מזה דוגמאות לא נכנס לאימון: עם class_weight="balanced" כל
# דוגמה שלו מקבלת משקל עצום, והמודל מתחיל "לראות" אותו בכל מקום (למשל משתמש
# רגיל שסווג Malware בביטחון 0.74). עד שיש מספיק דוגמאות הוא מטופל ע"י הכללים
# ותיוג ידני של דפוסים; כשמגיעים לסף — הוא נכנס לאימון אוטומטית.
MIN_CLASS_ROWS = 10


def load_datasets(data_dir, manual_labels=None):
    """manual_labels: pattern_id -> label (מהדשבורד). שורות עם דפוס שהאנליסט
    תייג מקבלות את התווית שלו במקום התווית מבוססת-הכללים."""
    global LAST_MANUAL_ROWS, LAST_EXTERNAL_ROWS
    LAST_MANUAL_ROWS = 0
    LAST_EXTERNAL_ROWS = 0
    data_dir = Path(data_dir)
    frames = []
    for category, filenames in DATASET_FILES.items():
        path = next((data_dir / name for name in filenames if (data_dir / name).exists()), None)
        if path is None:
            print(f"  [!] לא נמצא קובץ עבור '{category}' ({filenames}) — מדלג")
            continue
        df = pd.read_csv(path, on_bad_lines="skip")   # שורה פגומה (כיבוי באמצע כתיבה) — מדולגת
        # מזהה הדפוס של כל שורה — למלאי הדפוסים (המסלול המהיר) ולתיוג הידני
        pids = pattern_ids_for_frame(category, df) if len(df) else pd.Series([], dtype=object)
        if manual_labels and len(df):
            manual = pids.map(manual_labels)
            mask = manual.notna() & manual.map(model_label).fillna(False).astype(bool)
            if mask.any():
                df.loc[mask, "label"] = manual[mask]
                LAST_MANUAL_ROWS += int(mask.sum())
                print(f"  תיוג ידני: {int(mask.sum())} שורות ב-{path.name} קיבלו את התווית של האנליסט")
            custom = manual.notna() & ~mask
            if custom.any():   # סוג חדש: לא נכנס לאימון בכלל (גם לא עם התווית של הכלל)
                df = df[~custom.to_numpy()].reset_index(drop=True)
                pids = pids[~custom.to_numpy()].reset_index(drop=True)
                print(f"  {int(custom.sum())} שורות ב-{path.name} תויגו כסוג חדש — עובדות ככלל ישיר, לא נכנסות לאימון")
        df["src_category"] = category
        df["pattern_id"] = pids.to_numpy() if len(df) else []
        frames.append(df)
        print(f"  נטען {path.name}: {len(df)} שורות")
        ext = load_external_labeled(category, manual_labels)
        if len(ext):
            ext["src_category"] = category
            frames.append(ext)
            LAST_EXTERNAL_ROWS += len(ext)
            print(f"  + {len(ext)} שורות מהלוגים האמיתיים ({category}) — רק דפוסים שתויגו ידנית, עם התווית של האנליסט")
    if not frames:
        raise FileNotFoundError(
            "לא נמצא אף אחד מ-4 קבצי ה-CSV. הריצו קודם את attack_parser.py "
            "ו-feature_extractor.py, או השתמשו ב---demo לבדיקה מהירה."
        )
    merged = pd.concat(frames, ignore_index=True, sort=False)
    return merged


def build_feature_matrix(df):
    """ממיר את ה-DataFrame המאוחד למטריצת features נומרית + וקטור תוויות."""
    feature_cols = [c for c in df.columns if c not in NON_FEATURE_COLUMNS]
    X = df[feature_cols].apply(pd.to_numeric, errors="coerce").fillna(0.0)
    y = df["label"].fillna("normal")
    return X, y, feature_cols


# ---------------------------------------------------------------------------
# Demo data (כשאין עדיין דאטה אמיתי מה-Honeypot)
# ---------------------------------------------------------------------------

def generate_demo_datasets(data_dir, rows_per_category=500, seed=42):
    """מייצר 4 CSV-ים סינתטיים באותו סכימת עמודות בדיוק כמו הפייפליין האמיתי,
    כדי לאפשר לבדוק את ml_classifier.py ו-dashboard_api.py מקצה לקצה בלי
    להריץ honeypot אמיתי. אין להשתמש בזה כתחליף ל-Dataset האמיתי הנדרש
    בסעיף 1 (עשרות אלפי שורות ממקור אמיתי)."""
    rng = np.random.default_rng(seed)
    data_dir = Path(data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)

    def rows(n, label, feature_fn):
        return [dict(feature_fn(rng), label=label) for _ in range(n)]

    ddos_normal = rows(rows_per_category, "normal", lambda r: {
        "src_ip": f"10.0.0.{r.integers(1, 254)}", "window": int(r.integers(0, 1000)),
        "req_per_sec": r.uniform(0, 3), "payload_size_variance": r.uniform(0, 50),
        "sync_score": r.uniform(0, 0.2), "avg_bytes_per_packet": r.uniform(60, 300),
        "connection_timeout_rate": r.uniform(0, 0.1), "traffic_spike_ratio": r.uniform(0.8, 1.2),
        "repetitive_requests": r.integers(0, 3), "geo_distribution_entropy": r.uniform(0, 2),
        "error_rate_generated": r.uniform(0, 0.1), "user_agent_entropy": r.uniform(0, 1),
        "has_network_capture": 1,
    })
    ddos_attack = rows(rows_per_category, "ddos", lambda r: {
        "src_ip": f"203.0.113.{r.integers(1, 254)}", "window": int(r.integers(0, 1000)),
        "req_per_sec": r.uniform(20, 200), "payload_size_variance": r.uniform(0, 5),
        "sync_score": r.uniform(0.6, 1.0), "avg_bytes_per_packet": r.uniform(40, 80),
        "connection_timeout_rate": r.uniform(0.5, 1.0), "traffic_spike_ratio": r.uniform(5, 40),
        "repetitive_requests": r.integers(20, 100), "geo_distribution_entropy": r.uniform(2, 4),
        "error_rate_generated": r.uniform(0.4, 0.9), "user_agent_entropy": r.uniform(0, 0.3),
        "has_network_capture": 1,
    })
    pd.DataFrame(ddos_normal + ddos_attack).to_csv(data_dir / "ddos.csv", index=False)

    bf_normal = rows(rows_per_category, "normal", lambda r: {
        "src_ip": f"10.0.0.{r.integers(1, 254)}",
        "failed_logins_count": r.integers(0, 3), "successful_logins_count": r.integers(0, 2),
        "unique_usernames_count": r.integers(1, 2), "unique_passwords_count": r.integers(1, 2),
        "login_rate_per_sec": r.uniform(0, 0.2), "dict_word_ratio": r.uniform(0, 0.3),
        "avg_time_between_attempts": r.uniform(10, 60), "simultaneous_connections": "N/A",
    })
    bf_attack = rows(rows_per_category, "brute_force", lambda r: {
        "src_ip": f"198.51.100.{r.integers(1, 254)}",
        "failed_logins_count": r.integers(20, 200), "successful_logins_count": r.integers(0, 3),
        "unique_usernames_count": r.integers(1, 5), "unique_passwords_count": r.integers(20, 200),
        "login_rate_per_sec": r.uniform(1, 10), "dict_word_ratio": r.uniform(0.5, 1.0),
        "avg_time_between_attempts": r.uniform(0.05, 1.0), "simultaneous_connections": "N/A",
    })
    pd.DataFrame(bf_normal + bf_attack).to_csv(data_dir / "brute_force_dataset.csv", index=False)

    ps_normal = rows(rows_per_category, "normal", lambda r: {
        "src_ip": f"10.0.0.{r.integers(1, 254)}", "window": int(r.integers(0, 1000)),
        "unique_ports_accessed": r.integers(1, 2), "failed_connections_count": r.integers(0, 2),
        "avg_connection_duration": r.uniform(5, 60), "scan_rate_per_sec": r.uniform(0, 0.5),
        "sequential_port_pattern": r.uniform(0, 0.2), "incomplete_tcp_sessions": r.integers(0, 1),
        "bytes_transferred": r.integers(200, 5000), "concurrent_port_connections": r.integers(1, 2),
        "common_ports_ratio": r.uniform(0.5, 1.0), "unusual_flags_count": 0,
        "has_network_capture": 1,
    })
    ps_attack = rows(rows_per_category, "port_scan", lambda r: {
        "src_ip": f"192.0.2.{r.integers(1, 254)}", "window": int(r.integers(0, 1000)),
        "unique_ports_accessed": r.integers(10, 100), "failed_connections_count": r.integers(10, 100),
        "avg_connection_duration": r.uniform(0.01, 0.5), "scan_rate_per_sec": r.uniform(5, 100),
        "sequential_port_pattern": r.uniform(0.6, 1.0), "incomplete_tcp_sessions": r.integers(10, 100),
        "bytes_transferred": r.integers(0, 500), "concurrent_port_connections": r.integers(10, 100),
        "common_ports_ratio": r.uniform(0.7, 1.0), "unusual_flags_count": r.integers(1, 20),
        "has_network_capture": 1,
    })
    pd.DataFrame(ps_normal + ps_attack).to_csv(data_dir / "port_scanning.csv", index=False)

    ip_normal = rows(rows_per_category, "normal", lambda r: {
        "src_ip": f"10.0.0.{r.integers(1, 254)}",
        "geo_risk_score": r.integers(1, 4), "is_blacklisted": 0, "is_tor_node": 0,
        "is_vpn_proxy": r.integers(0, 1), "privilege_escalation_attempts": 0,
        "malware_download_attempts": 0, "known_malware_hashes": 0,
        "commands_entropy": r.uniform(0, 2), "new_ip_seen": r.integers(0, 1),
        "unusual_session_time": r.integers(0, 1),
    })
    ip_attack = rows(rows_per_category, "malicious", lambda r: {
        "src_ip": f"185.220.101.{r.integers(1, 254)}",
        "geo_risk_score": r.integers(6, 10), "is_blacklisted": r.integers(0, 1),
        "is_tor_node": r.integers(0, 1), "is_vpn_proxy": r.integers(0, 1),
        "privilege_escalation_attempts": r.integers(1, 10),
        "malware_download_attempts": r.integers(1, 10), "known_malware_hashes": r.integers(0, 3),
        "commands_entropy": r.uniform(3, 5), "new_ip_seen": 1,
        "unusual_session_time": r.integers(0, 1),
    })
    pd.DataFrame(ip_normal + ip_attack).to_csv(data_dir / "ip_anomalies.csv", index=False)

    print(f"[*] נוצר דאטה סינתטי לדוגמה ({rows_per_category * 2} שורות לכל קטגוריה) תחת {data_dir}")


# ---------------------------------------------------------------------------
# Clustering
# ---------------------------------------------------------------------------

def _crosstab_to_json_dict(cluster_labels, y):
    """pd.crosstab עם אינדקס str מפורש, כדי שכל המפתחות יהיו json-serializable
    (numpy.int64 מ-KMeans/DBSCAN labels לא ניתנים לסידור כמפתחות dict ישירות)."""
    ct = pd.crosstab(cluster_labels, y)
    ct.index = ct.index.astype(str)
    return ct.to_dict()


# הסף של כל קבוצה = אחוזון 95 של המרחקים של נקודות האימון שלה. נבדקו 95–100 (evaluate.py) על
# הנתונים שלנו: רק ב-95 סוג תקיפה חדש עדיין מגיע ל-unknown (Malware שהוסתר מהאימון: 95% ב-95, 1.6% כבר
# ב-98; 100 = "הכי רחוק שנראה" — כמעט כלום). המחיר: ~13% מחלונות התקיפה המוכרות בצורה שלא נראתה מגיעים
# ל-unknown (לאנליסט — לא נבלעים כתקין). משתמש רגיל: ~1% unknown — כי דפוסים מוכרים עוברים במסלול
# המהיר ולא תלויים בסף הזה (עד 2.10, בלי מסלול מהיר: 10.5%).
CLUSTER_THRESHOLD_PERCENTILE = 95
THRESHOLD_SWEEP = (95, 98, 99, 99.5, 100)


def build_cluster_distance_reference(X_scaled, y, kmeans_model, kmeans_labels,
                                     threshold_percentile=CLUSTER_THRESHOLD_PERCENTILE):
    """מודל ה"מרחק מקלאסטרים": לכל cluster שה-KMeans מצא, שומרים
    את המרכז (centroid) שלו, את התווית הרווחת בין נקודות האימון ששייכות לו
    (majority vote), ואת סף-מרחק (CLUSTER_THRESHOLD_PERCENTILE מתוך המרחקים של נקודות האימון
    *של אותו cluster* למרכז שלו — לא מספר שרירותי, אלא נגזר מהדאטה עצמו).

    בזמן ניקוד אירוע חדש (live_scorer.py): מודדים מרחק אוקלידי מהנקודה
    החדשה (אחרי סקיילינג, אותו scaler.joblib) לכל המרכזים, לוקחים את
    הקרוב ביותר. אם המרחק בתוך הסף של אותו cluster — מקבלים את התווית
    שלו ("נכנס לקטגוריה הכי קרובה אליו"). אם לא — "unknown" ("לא מצאתי
    קבוצה קרובה")."""
    centroids = kmeans_model.cluster_centers_
    y_arr = y.to_numpy() if hasattr(y, "to_numpy") else np.asarray(y)
    clusters = {}
    for cluster_id in range(len(centroids)):
        mask = kmeans_labels == cluster_id
        if not mask.any():
            continue
        members_X = X_scaled[mask]
        members_y = y_arr[mask]
        labels_u, counts = np.unique(members_y, return_counts=True)
        majority_label = str(labels_u[np.argmax(counts)])
        dists = np.linalg.norm(members_X - centroids[cluster_id], axis=1)
        threshold = float(np.percentile(dists, threshold_percentile)) if len(dists) else 0.0
        clusters[str(int(cluster_id))] = {
            "centroid": centroids[cluster_id].tolist(),
            "majority_label": majority_label,
            "distance_threshold": threshold,
            "n_train_points": int(mask.sum()),
        }
    return {"threshold_percentile": threshold_percentile, "clusters": clusters}


def predict_by_cluster_distance(cluster_ref, X_scaled_row):
    """מסווג נקודה בודדת (features מסוקלים) לפי הקלאסטר הקרוב ביותר.
    מחזיר (label, nearest_cluster_id, distance). label = UNKNOWN_LABEL אם
    המרחק לקלאסטר הקרוב עובר את הסף שנקבע לו באימון (הנקודה הרחוקה ביותר
    מנקודות האימון שלו)."""
    best_id, best_dist = None, None
    for cid, info in cluster_ref["clusters"].items():
        dist = float(np.linalg.norm(X_scaled_row - np.asarray(info["centroid"])))
        if best_dist is None or dist < best_dist:
            best_dist, best_id = dist, cid
    if best_id is None:
        return UNKNOWN_LABEL, None, None
    info = cluster_ref["clusters"][best_id]
    if best_dist <= info["distance_threshold"]:
        return info["majority_label"], int(best_id), round(best_dist, 4)
    return UNKNOWN_LABEL, int(best_id), round(best_dist, 4)


# ---------------------------------------------------------------------------
# המסלול המהיר: מלאי הדפוסים
# ---------------------------------------------------------------------------
# כל חלון חדש עובר קודם בדיקה אחת: האם הדפוס שלו (אותם features בדיוק) כבר נמצא במלאי —
# הדפוסים שהמודל אומן עליהם, עם התווית שלהם. אם כן, ובדיקת האימות עוברת (הכלל על החלון
# הזה נותן את אותה תווית) — מסווגים מיד, בלי RandomForest ובלי מרחקים. אחרת — המסלול
# האיטי (RF + מרחק מהקלאסטרים), ורק מה שגם הוא לא מזהה הולך ל-unknown.
# דפוס שהופיע במלאי עם תוויות שונות (פחות מ-PATTERN_MIN_PURITY מהפעמים באותה תווית) לא
# נכנס למלאי — הוא לא "מוכר בוודאות", ולכן הולך למסלול האיטי.
PATTERN_MIN_PURITY = 0.9
DECISION_FAST, DECISION_SLOW, DECISION_UNKNOWN, DECISION_MANUAL = "fast", "slow", "unknown", "manual"


def build_pattern_library(pattern_ids, y, min_purity=PATTERN_MIN_PURITY):
    """pattern_id -> [תווית, כמה פעמים נראה]. רק דפוסים שהתווית שלהם עקבית."""
    df = pd.DataFrame({"p": np.asarray(pattern_ids, dtype=object), "y": np.asarray(y, dtype=object)})
    df = df[df["p"].notna() & (df["p"] != "")]
    if df.empty:
        return {}
    counts = df.groupby(["p", "y"]).size().reset_index(name="n")
    total = counts.groupby("p")["n"].transform("sum")
    counts["purity"] = counts["n"] / total
    counts["total"] = total
    top = counts.sort_values("n").drop_duplicates("p", keep="last")
    top = top[top["purity"] >= min_purity]
    return {str(p): [str(lab), int(t)] for p, lab, t in zip(top["p"], top["y"], top["total"])}


# המסלול האיטי — מתי חלון הולך ל-unknown. רק כשבאמת לא יודעים מה זה:
#   הכלל מזהה תקיפה  -> זו התווית (גם אם המודל לא בטוח או אומר "תקין" — הכלל הוא חתימה ידועה),
#                       חוץ ממקרה אחד: המודל אומר סוג תקיפה *אחר*                 -> rule_model_disagree
#   הכלל לא מזהה כלום -> המודל מחליט: לא בטוח                                   -> low_confidence
#                                      החלון רחוק מכל הקבוצות המוכרות            -> far_from_known (אולי סוג חדש)
#                                      אחרת — התווית של המודל (גם תקיפה שהכלל פספס)
# חלון "רחוק" לא הולך ל-unknown כשהכלל והמודל מסכימים על סוג התקיפה.
# (בזמן אמת, "תקין אבל רחוק" בגלאי אחד מוסבר כשגלאי אחר באותו חלון זיהה תקיפה — לא unknown.)
REASON_LOW_CONFIDENCE, REASON_DISAGREE, REASON_FAR = "low_confidence", "rule_model_disagree", "far_from_known"
# פעילות ש-4 הגלאים לא בודקים בכלל (למשל שימוש בשרת כממסר — direct-tcpip), בחלון שאף גלאי לא
# זיהה בו תקיפה: אי אפשר לקרוא לזה "תקין" — זה unknown, עם הצעת MITRE, והאנליסט מחליט.
REASON_UNINSPECTED = "uninspected_activity"
UNINSPECTED_EVENTS = {"cowrie.direct-tcpip.request", "cowrie.direct-tcpip.data"}
# אותו IP נכנס בהצלחה 20+ פעמים בשעה עם אותה סיסמה (בוט), ואף גלאי לא זיהה תקיפה — unknown.
REASON_REPEATED_LOGIN = "repeated_login"
SPECIAL_UNKNOWN_REASONS = {REASON_UNINSPECTED, REASON_REPEATED_LOGIN}   # unknown בלי שורת features לבדוק שוב


def is_attack_label(label):
    return label not in (None, "", "normal", UNKNOWN_LABEL)


def slow_decision(rule_label, rf_label, far):
    """(תווית סופית, סיבת unknown או None). rf_label = UNKNOWN_LABEL כשהביטחון מתחת לסף."""
    rf_unsure = rf_label in (UNKNOWN_LABEL, None)
    if is_attack_label(rule_label):
        if rf_unsure or rf_label in (rule_label, "normal"):
            return rule_label, None
        return UNKNOWN_LABEL, REASON_DISAGREE
    if rf_unsure:
        return UNKNOWN_LABEL, REASON_LOW_CONFIDENCE
    if far:
        return UNKNOWN_LABEL, REASON_FAR
    return rf_label, None


def build_pattern_conflicts(pattern_ids, y, limit=200):
    """דפוסים שהופיעו עם יותר מתווית אחת (אותם ערכים בדיוק) — מוצגים לאנליסט כ"סתירות"."""
    df = pd.DataFrame({"p": np.asarray(pattern_ids, dtype=object), "y": np.asarray(y, dtype=object)})
    df = df[df["p"].notna() & (df["p"] != "")]
    if df.empty:
        return {"count": 0, "patterns": {}}
    counts = df.groupby(["p", "y"]).size()
    multi = counts.groupby(level=0).size()
    multi = multi[multi > 1].index
    sub = counts[counts.index.get_level_values(0).isin(multi)]
    out = {}
    for (p, lab), n in sub.items():
        out.setdefault(str(p), {})[str(lab)] = int(n)
    top = dict(sorted(out.items(), key=lambda kv: -sum(kv[1].values()))[:limit])
    return {"count": int(len(multi)), "patterns": top}


def fast_path_label(library, pid, rule_label):
    """התווית מהמלאי — רק אם הדפוס מוכר והכלל על החלון הנוכחי מאשר אותה. אחרת None."""
    if not library or not pid:
        return None
    hit = library.get(pid)
    if hit is None or str(rule_label) != hit[0]:
        return None
    return hit[0]


def _unique_rows(X_scaled):
    """בדאטה של ה-Honeypot רוב השורות הן העתקים מדויקים אחת של השנייה
    (למשל 61,672 שורות -> רק 2,306 שורות שונות). מחזיר את השורות השונות,
    את המיפוי חזרה לכל שורה (inverse) ואת מספר ההעתקים של כל אחת (counts)."""
    uniq, inverse, counts = np.unique(
        np.ascontiguousarray(X_scaled), axis=0, return_inverse=True, return_counts=True
    )
    return uniq, np.asarray(inverse).ravel(), counts


def _weighted_silhouette(uniq, counts, uniq_labels):
    """silhouette_score מדויק (אותו מספר כמו sklearn על כל השורות), אבל מחושב
    על השורות השונות בלבד עם משקל = מספר ההעתקים. sklearn על 51 אלף שורות
    = מטריצת מרחקים של 51k x 51k (כ-50 שניות ו-1GB+); כאן ~2k x 2k."""
    from sklearn.metrics import pairwise_distances
    w = counts.astype(float)
    clusters = np.unique(uniq_labels)
    masks = [uniq_labels == k for k in clusters]
    # sums[i, k] = סכום המרחקים (משוקלל) מנקודה i לכל הנקודות בקלאסטר k.
    # מחושב בחתיכות (עד ~20 מיליון מרחקים בכל פעם, ~160MB) כדי שהזיכרון לא
    # יגדל בריבוע כשמספר הדפוסים גדל — אותה תוצאה בדיוק.
    n = len(uniq)
    chunk = max(100, int(2e7 // max(n, 1)))
    sums = np.empty((n, len(clusters)))
    for start in range(0, n, chunk):
        D = pairwise_distances(uniq[start:start + chunk], uniq)
        sums[start:start + chunk] = np.stack([D[:, m] @ w[m] for m in masks], axis=1)
    sizes = np.array([w[uniq_labels == k].sum() for k in clusters])
    own = np.searchsorted(clusters, uniq_labels)
    own_size = sizes[own]
    with np.errstate(divide="ignore", invalid="ignore"):
        a = sums[np.arange(len(uniq)), own] / (own_size - 1)
        other = sums / sizes
        other[np.arange(len(uniq)), own] = np.inf
        b = other.min(axis=1)
        s = (b - a) / np.maximum(a, b)
    s = np.nan_to_num(s)
    s[own_size <= 1] = 0.0  # כמו sklearn: נקודה לבד בקלאסטר = 0
    return float((s * w).sum() / w.sum())


def run_clustering(X_scaled, y, n_clusters):
    result = {}
    uniq, inverse, counts = _unique_rows(X_scaled)

    kmeans = KMeans(n_clusters=n_clusters, n_init=10, random_state=42)
    kmeans_labels = kmeans.fit_predict(X_scaled)
    result["kmeans"] = {
        "n_clusters": n_clusters,
        "cluster_vs_true_label": _crosstab_to_json_dict(kmeans_labels, y),
    }
    if len(set(kmeans_labels)) > 1:
        uniq_kmeans_labels = kmeans.predict(uniq)
        result["kmeans"]["silhouette_score"] = round(
            _weighted_silhouette(uniq, counts, uniq_kmeans_labels), 4
        )

    # DBSCAN רץ על השורות השונות בלבד, עם sample_weight = מספר ההעתקים.
    # התוצאה זהה ל-DBSCAN על כל השורות, אבל בלי לבנות רשימות שכנים ענקיות:
    # על כל השורות זה תפס 6GB+ זיכרון (ונהרג ע"י המערכת), כך זה ~15MB.
    dbscan = DBSCAN(eps=1.5, min_samples=5)
    raw_labels = dbscan.fit_predict(uniq, sample_weight=counts)[inverse]
    # מספור הקלאסטרים כמו ב-DBSCAN על כל השורות (לפי הסדר שבו הם מופיעים בקובץ)
    is_core = np.zeros(len(uniq), dtype=bool)
    is_core[dbscan.core_sample_indices_] = True
    is_core = is_core[inverse]
    first_core = {}
    for idx in np.flatnonzero(is_core & (raw_labels != -1)):
        first_core.setdefault(int(raw_labels[idx]), idx)
    renumber = {old: new for new, old in enumerate(sorted(first_core, key=first_core.get))}
    dbscan_labels = np.array([renumber.get(int(l), -1) for l in raw_labels])
    n_dbscan_clusters = len(set(dbscan_labels)) - (1 if -1 in dbscan_labels else 0)
    result["dbscan"] = {
        "n_clusters_found": n_dbscan_clusters,
        "n_noise_points": int((dbscan_labels == -1).sum()),
        "cluster_vs_true_label": _crosstab_to_json_dict(dbscan_labels, y),
    }
    return result, kmeans, kmeans_labels, dbscan_labels


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# IsolationForest — שיטה שלישית, בלי תוויות בכלל (unsupervised)
# ---------------------------------------------------------------------------
# RandomForest לומד מהתוויות; המרחק מהקלאסטרים תלוי במרכזים ש-KMeans מצא.
# IsolationForest שואל שאלה אחרת: "כמה קל לבודד את הנקודה הזו?" — נקודה חריגה
# נבדלת מהשאר אחרי מעט פיצולים אקראיים. הוא לא צריך לדעת מה זה תקיפה.
# הסף: ANOMALY_PERCENTILE האחוזים הכי חריגים בדאטה שהמודל אומן עליו.
ANOMALY_PERCENTILE = 1.0


def build_isolation_forest(X_scaled, seed=42):
    """מאמן על כל השורות (כולל ההעתקים — כך נשמרת הצפיפות האמיתית) ומחזיר
    (מודל, סף, ציונים לכל שורה). ציון נמוך יותר = חריג יותר."""
    from sklearn.ensemble import IsolationForest
    iso = IsolationForest(n_estimators=200, random_state=seed, n_jobs=1)
    iso.fit(X_scaled)
    uniq, inverse, _counts = _unique_rows(X_scaled)
    scores = iso.score_samples(uniq)[inverse]   # מחשבים רק לשורות השונות (מהיר)
    threshold = float(np.percentile(scores, ANOMALY_PERCENTILE))
    return iso, threshold, scores


def evaluate_isolation_forest(X_scaled, y, seed=42):
    """ניסוי: האם שיטה שלא ראתה אף תקיפה מזהה תקיפות?
    מאמנים IsolationForest רק על 75% מהדפוסים התקינים (כל ההעתקים של דפוס
    באותו צד), וקובעים סף לפי אותם נתונים. בודקים על 25% התקינים שנשארו
    (= אזעקות שווא) ועל כל שורות התקיפה (= כמה מכל סוג זוהו כחריגות)."""
    from sklearn.ensemble import IsolationForest
    y = np.asarray(y)
    normal = y == "normal"
    if normal.sum() < 20 or (~normal).sum() == 0:
        return None
    Xn = X_scaled[normal]
    uniq, inverse, _counts = _unique_rows(Xn)
    rng = np.random.RandomState(seed)
    train_patterns = rng.rand(len(uniq)) < 0.75
    train_rows = train_patterns[inverse]
    iso = IsolationForest(n_estimators=200, random_state=seed, n_jobs=1).fit(Xn[train_rows])
    s_uniq = iso.score_samples(uniq)
    train_scores = s_uniq[inverse][train_rows]
    test_normal_scores = s_uniq[inverse][~train_rows]
    Xa = X_scaled[~normal]
    ua, ia, _ = _unique_rows(Xa)
    attack_scores = iso.score_samples(ua)[ia]
    attack_labels = y[~normal]
    levels = []
    for pct in (ANOMALY_PERCENTILE, 5.0, 10.0):   # כמה סף מחמיר/מקל: אזעקות שווא מול זיהוי
        thr = float(np.percentile(train_scores, pct))
        per_label = {}
        for lab in sorted(set(attack_labels)):
            m = attack_labels == lab
            per_label[str(lab)] = {"rows": int(m.sum()), "detected_pct": round(100 * float((attack_scores[m] < thr).mean()), 2)}
        levels.append({
            "percentile": pct,
            "false_alarm_pct": round(100 * float((test_normal_scores < thr).mean()), 2) if len(test_normal_scores) else None,
            "attacks_detected_pct": round(100 * float((attack_scores < thr).mean()), 2),
            "per_label": per_label,
        })
    out = {"trained_on": "normal only (75% of normal patterns)", "test_normal_rows": int(len(test_normal_scores)),
           "attack_rows": int(len(attack_scores)), "levels": levels}
    out.update({k: levels[0][k] for k in ("false_alarm_pct", "attacks_detected_pct", "per_label")})
    return out


def predict_with_unknown(clf, X, threshold=DEFAULT_UNKNOWN_THRESHOLD):
    """מריץ predict_proba על clf (RandomForest מאומן) ומחזיר תוויות, כשכל
    שורה שה-probability המקסימלי שלה נמוך מ-threshold מקבלת UNKNOWN_LABEL
    במקום להיכפות לאחת מ-5 הקטגוריות שהמודל הוכשר עליהן. זו הפונקציה
    המשותפת שגם run_classification (בזמן אימון/הערכה) וגם live_scorer.py
    (בזמן ציון אירועים חדשים, בלי אימון מחדש) קוראים לה — כדי שהתנהגות
    ה-unknown תהיה זהה בשני המקומות.

    מחזיר: (labels: np.array[str], max_proba: np.array[float])
    """
    proba = clf.predict_proba(X)
    classes = clf.classes_
    max_idx = proba.argmax(axis=1)
    max_proba = proba.max(axis=1)
    predicted = classes[max_idx]
    labels = np.where(max_proba >= threshold, predicted, UNKNOWN_LABEL)
    return labels, max_proba


def run_classification(X, y, dbscan_labels=None, unknown_threshold=DEFAULT_UNKNOWN_THRESHOLD,
                        cluster_ref=None, X_scaled=None):
    # חלוקה לפי דפוס, לא אקראית: 76% מהשורות הן העתקים, ובחלוקה אקראית אותו דפוס בדיוק נופל גם
    # באימון וגם בבדיקה — ואז הדוח ומטריצת הבלבול נראים מושלמים ("99%"). כאן כל ההעתקים באותו צד.
    from sklearn.model_selection import GroupShuffleSplit
    _, groups = np.unique(np.ascontiguousarray(X.to_numpy(dtype=float)), axis=0, return_inverse=True)
    groups = np.asarray(groups).ravel()
    if len(np.unique(groups)) >= 8:
        tr, te = next(GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=42).split(X, y, groups))
        X_train, X_test, y_train, y_test = X.iloc[tr], X.iloc[te], y.iloc[tr], y.iloc[te]
    else:
        X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.25, random_state=42)

    clf = RandomForestClassifier(n_estimators=200, max_depth=12, random_state=42, class_weight=CLASS_WEIGHT)
    clf.fit(X_train, y_train)
    y_pred = clf.predict(X_test)

    # labels = רק הסוגים שיש להם שורות בצד הבדיקה. בלי זה, סוג שהמודל ניחש
    # אבל אין לו אף שורה אמיתית בבדיקה נספר עם recall=0 ומוריד את הממוצע בלי סיבה.
    present = sorted(set(y_test))
    report = classification_report(y_test, y_pred, labels=present, output_dict=True, zero_division=0)
    report.pop("micro avg", None)   # עם labels= sklearn מחליף את accuracy ב-micro avg — מחזירים את accuracy
    report["accuracy"] = float((np.asarray(y_test) == np.asarray(y_pred)).mean())
    labels_sorted = sorted(y.unique())
    cm = confusion_matrix(y_test, y_pred, labels=labels_sorted)

    # מדידה בלבד: המודל של חלוקת 75/25. המודל שנשמר לשימוש מאומן אח"כ על כל הדאטה
    # (final_model) — וממנו גם חשיבות ה-features (מה שהמודל בשימוש באמת מסתמך עליו).

    # --- ניתוח unknown: כמה משורות ה-test היו מסומנות unknown (לא נכפה
    # עליהן תווית), ומה החפיפה שלהן עם "נקודות רעש" (-1) שה-DBSCAN מצא
    # בעצמו, ללא תלות בתוויות. חפיפה גבוהה = אימות נוסף (unsupervised)
    # לכך שסף ה-unknown תפס נקודות "באמת יוצאות דופן", לא רק חוסר-מזל
    # סטטיסטי של ה-RandomForest.
    unknown_labels, max_proba = predict_with_unknown(clf, X_test, unknown_threshold)
    n_unknown = int((unknown_labels == UNKNOWN_LABEL).sum())
    unknown_analysis = {
        "threshold": unknown_threshold,
        "test_rows_flagged_unknown": n_unknown,
        "test_rows_flagged_unknown_pct": round(100 * n_unknown / len(X_test), 2) if len(X_test) else 0.0,
        "mean_confidence_all_test_rows": round(float(max_proba.mean()), 4),
    }
    # דיוק אחרי הסרת ה-unknown: איך המודל מתפקד רק על השורות שבהן הוא כן בטוח
    confident_mask = unknown_labels != UNKNOWN_LABEL
    if confident_mask.any():
        confident_report = classification_report(
            y_test[confident_mask], unknown_labels[confident_mask],
            output_dict=True, zero_division=0,
        )
        unknown_analysis["accuracy_on_confident_rows_only"] = round(
            confident_report.get("accuracy", 0.0), 4
        )
    if dbscan_labels is not None:
        test_idx = X_test.index.to_numpy()
        dbscan_test_labels = np.asarray(dbscan_labels)[test_idx]
        is_noise = dbscan_test_labels == -1
        if n_unknown > 0:
            overlap = int((is_noise & (unknown_labels == UNKNOWN_LABEL)).sum())
            unknown_analysis["overlap_with_dbscan_noise_points"] = overlap
            unknown_analysis["overlap_with_dbscan_noise_pct"] = round(100 * overlap / n_unknown, 2)

    # --- שיטת המרחק-מקלאסטרים (predict_by_cluster_distance) על אותה
    # קבוצת test בדיוק — מריצים אותה בנפרד לגמרי מה-RandomForest (משתמשת
    # רק במרכזי ה-KMeans + הסף שלהם), ובודקים כמה היא מסכימה עם שיטת
    # הביטחון של ה-RandomForest על אילו שורות "לא מוכרות". הסכמה גבוהה
    # בין שתי שיטות שונות (שתיהן נבנו על אותם features) = חיזוק שה-unknown לא מקרי.
    if cluster_ref is not None and X_scaled is not None:
        # למדידה: scaler + KMeans + סף שנבנו על צד האימון בלבד
        test_idx = X_test.index.to_numpy()
        sc_tr = StandardScaler().fit(X_train)
        Xs_tr = sc_tr.transform(X_train)
        km_tr = KMeans(n_clusters=max(2, y_train.nunique()), n_init=10, random_state=42).fit(Xs_tr)
        ref_tr = build_cluster_distance_reference(Xs_tr, y_train.reset_index(drop=True), km_tr, km_tr.labels_,
                                                  threshold_percentile=cluster_ref["threshold_percentile"])
        Xs_te = sc_tr.transform(X_test)
        dist_labels = np.asarray([predict_by_cluster_distance(ref_tr, row)[0] for row in Xs_te])
        n_unknown_dist = int((dist_labels == UNKNOWN_LABEL).sum())
        unknown_analysis["cluster_distance_method"] = {
            "threshold_percentile": cluster_ref["threshold_percentile"],
            "test_rows_flagged_unknown": n_unknown_dist,
            "test_rows_flagged_unknown_pct": round(100 * n_unknown_dist / len(test_idx), 2) if len(test_idx) else 0.0,
        }
        if n_unknown > 0 and n_unknown_dist > 0:
            both_unknown = int(((unknown_labels == UNKNOWN_LABEL) & (dist_labels == UNKNOWN_LABEL)).sum())
            unknown_analysis["cluster_distance_method"]["agreement_with_rf_unknown_pct"] = round(
                100 * both_unknown / max(n_unknown, n_unknown_dist), 2
            )

    evaluation = {
        "classification_report": report,
        "confusion_matrix": cm.tolist(),
        "confusion_matrix_labels": labels_sorted,
        "train_rows": len(X_train),
        "test_rows": len(X_test),
        "unknown_analysis": unknown_analysis,
    }
    return clf, evaluation


# ---------------------------------------------------------------------------
# בדיקה מחמירה (honest evaluation)
# ---------------------------------------------------------------------------
# בדאטה של ה-Honeypot רוב השורות הן העתקים מדויקים (אותו דפוס חוזר מאות
# פעמים). בחלוקה אקראית רגילה, אותו דפוס בדיוק נכנס גם ל-train וגם ל-test —
# ואז חלק מהדיוק הוא "זיכרון" ולא הכללה. לכן מודדים בנוסף בשתי דרכים מחמירות:
#   1. דפוסים שלא נראו: כל ההעתקים של דפוס נכנסים כולם לאותו צד (GroupShuffleSplit),
#      כך שהמודל נבחן רק על דפוסים שלא ראה באימון.
#   2. חלוקה לפי זמן: מאמנים על 75% הישנים של כל קובץ ובוחנים על 25% החדשים
#      (השורות בקבצים נכתבות לפי סדר הזמן) — כמו בשימוש אמיתי: לומדים מהעבר,
#      מזהים את מה שמגיע אחר כך.
# אלה מדידות בלבד. המודל שנשמר ומשמש בזמן אמת מאומן על כל הדאטה (final_model).

UNSEEN_SPLITS = 5


def _mean_of_runs(runs):
    """ממוצע של כמה הרצות _fit_and_score, עם סטיית תקן וטווח למדדים העיקריים."""
    out = {"n_runs": len(runs)}
    for key in ("accuracy", "f1_weighted", "f1_macro", "balanced_accuracy", "baseline_accuracy"):
        vals = np.array([r[key] for r in runs], dtype=float)
        out[key] = round(float(vals.mean()), 4)
        out[key + "_std"] = round(float(vals.std()), 4)
        out[key + "_min"] = round(float(vals.min()), 4)
        out[key + "_max"] = round(float(vals.max()), 4)
    out["baseline_label"] = runs[0].get("baseline_label", "normal")
    out["train_rows"] = int(np.mean([r["train_rows"] for r in runs]))
    out["test_rows"] = int(np.mean([r["test_rows"] for r in runs]))
    labels = sorted({lab for r in runs for lab in r["recall_per_label"]})
    # לכל סוג — ממוצע רק על ההרצות שבהן הסוג הופיע בצד הבדיקה
    for key in ("recall_per_label", "precision_per_label"):
        out[key] = {lab: round(float(np.mean([r[key][lab] for r in runs if lab in r.get(key, {})])), 4)
                    for lab in labels if any(lab in r.get(key, {}) for r in runs)}
    out["support_per_label"] = {lab: int(np.mean([r.get("support_per_label", {}).get(lab, 0) for r in runs]))
                                for lab in labels}
    return out


def _fit_and_score(X_train, y_train, X_test, y_test):
    from sklearn.metrics import accuracy_score, f1_score
    clf = RandomForestClassifier(n_estimators=200, max_depth=12, random_state=42, class_weight=CLASS_WEIGHT, n_jobs=-1)
    clf.fit(X_train, y_train)
    pred = clf.predict(X_test)
    present = sorted(set(y_test))   # רק סוגים שיש להם שורות בבדיקה (ראה run_classification)
    report = classification_report(y_test, pred, labels=present, output_dict=True, zero_division=0)
    # "מודל טיפש" לצורך השוואה: תמיד התווית הנפוצה באימון (אצלנו normal, ~90% מהשורות).
    # accuracy לבד נראה גבוה גם כשהמודל לא תופס כמעט כלום — ולכן מדווחים גם balanced accuracy
    # (ממוצע ה-recall של כל הסוגים: "תמיד normal" מקבל בו 1/מספר הסוגים).
    majority = pd.Series(np.asarray(y_train)).mode().iloc[0]
    yt_arr = np.asarray(y_test)
    recalls = [float((np.asarray(pred)[yt_arr == lab] == lab).mean()) for lab in present]
    return {
        "baseline_accuracy": round(float((yt_arr == majority).mean()), 4),
        "baseline_label": str(majority),
        "balanced_accuracy": round(float(np.mean(recalls)), 4) if recalls else 0.0,
        "accuracy": round(float(accuracy_score(y_test, pred)), 4),
        "f1_weighted": round(float(f1_score(y_test, pred, labels=present, average="weighted", zero_division=0)), 4),
        "f1_macro": round(float(f1_score(y_test, pred, labels=present, average="macro", zero_division=0)), 4),
        "train_rows": int(len(X_train)),
        "test_rows": int(len(X_test)),
        "recall_per_label": {k: round(v["recall"], 4) for k, v in report.items()
                             if isinstance(v, dict) and k not in ("macro avg", "weighted avg", "micro avg")},
        "precision_per_label": {k: round(v["precision"], 4) for k, v in report.items()
                                if isinstance(v, dict) and k not in ("macro avg", "weighted avg", "micro avg")},
        "support_per_label": {k: int(v["support"]) for k, v in report.items()
                              if isinstance(v, dict) and k not in ("macro avg", "weighted avg", "micro avg")},
    }


def honest_evaluation(X, y, src_category):
    from sklearn.model_selection import GroupShuffleSplit
    y = y.reset_index(drop=True)
    X = X.reset_index(drop=True)
    _, groups = np.unique(np.ascontiguousarray(X.to_numpy(dtype=float)), axis=0, return_inverse=True)
    groups = np.asarray(groups).ravel()
    n_unique = int(groups.max() + 1) if len(groups) else 0
    result = {
        "total_rows": int(len(X)),
        "unique_patterns": n_unique,
        "duplicate_rows_pct": round(100 * (1 - n_unique / len(X)), 2) if len(X) else 0.0,
    }
    # "תקרה": דפוסים שמופיעים עם יותר מתווית אחת (אותם features בדיוק, תווית אחרת).
    # שום מודל לא יכול לצדוק בכולם — הכי טוב = התווית הנפוצה של כל דפוס. מדווחים לצד הדיוק.
    if len(X):
        pair = pd.DataFrame({"g": groups, "y": y.to_numpy()})
        per = pair.groupby(["g", "y"]).size()
        best = per.groupby(level=0).max().sum()
        n_labels = pair.groupby("g")["y"].nunique()
        conflicted = n_labels[n_labels > 1].index
        result["accuracy_ceiling"] = round(float(best) / len(X), 4)
        result["conflicting_patterns"] = int(len(conflicted))
        result["conflicting_rows_pct"] = round(100 * float(pair["g"].isin(conflicted).mean()), 2)
    if n_unique >= 8:
        # 5 חלוקות שונות ולא אחת: יש דפוסים עם אלפי העתקים, ולכן חלוקה אחת תלויה
        # מאוד באיזה דפוס "גדול" נפל לצד הבדיקה (ראינו קפיצה של 20 נקודות בין אימונים).
        # מדווחים ממוצע + סטיית תקן + טווח — מספר יציב שאפשר להציג.
        runs = []
        for split_no, (train_idx, test_idx) in enumerate(GroupShuffleSplit(
                n_splits=UNSEEN_SPLITS, test_size=0.25, random_state=42).split(X, y, groups)):
            runs.append(_fit_and_score(X.iloc[train_idx], y.iloc[train_idx], X.iloc[test_idx], y.iloc[test_idx]))
        result["unseen_patterns"] = _mean_of_runs(runs)

    cat = pd.Series(np.asarray(src_category)).reset_index(drop=True)
    position = cat.groupby(cat).cumcount() / cat.map(cat.value_counts())
    is_test = (position >= 0.75).to_numpy()
    if is_test.any() and (~is_test).any():
        result["time_split"] = _fit_and_score(X[~is_test], y[~is_test], X[is_test], y[is_test])
        seen = set(groups[~is_test].tolist())
        result["time_split"]["test_rows_with_pattern_seen_in_train_pct"] = round(
            100 * float(np.mean([g in seen for g in groups[is_test]])), 2)
    return result


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--datadir", default=".", help="תיקייה עם 4 קבצי ה-CSV")
    parser.add_argument("--outdir", default="models", help="תיקיית פלט למודל ולדוח")
    parser.add_argument("--demo", action="store_true", help="ייצור דאטה סינתטי לבדיקת ה-pipeline")
    args = parser.parse_args()

    data_dir = Path(args.datadir)
    out_dir = Path(args.outdir)
    out_dir.mkdir(parents=True, exist_ok=True)

    if args.demo:
        generate_demo_datasets(data_dir)

    print("טוען דאטה-סטים:")
    manual_labels = load_manual_labels()
    if manual_labels:
        print(f"  נמצאו {len(manual_labels)} דפוסים שתויגו ידנית ({MANUAL_LABELS_PATH.name})")
    merged = load_datasets(data_dir, manual_labels=manual_labels)
    print(f"סה\"כ {len(merged)} שורות מאוחדות, {merged['label'].nunique()} תוויות: "
          f"{sorted(merged['label'].unique())}")

    X, y, feature_cols = build_feature_matrix(merged)
    # עמודות שהערך שלהן זהה בכל הדאטה (בסביבת המעבדה: pcap, Tor, VPN, רשימה שחורה...) לא
    # נושאות מידע — לא נכנסות לאימון, ונרשמות בדוח כדי שיהיה ברור למה.
    constant_cols = [c for c in feature_cols if X[c].nunique(dropna=False) <= 1]
    if constant_cols:
        X = X.drop(columns=constant_cols)
        feature_cols = [c for c in feature_cols if c not in constant_cols]
        print(f"  {len(constant_cols)} features קבועים בכל הדאטה — לא נכנסים לאימון: {', '.join(constant_cols)}")
    label_counts = y.value_counts()
    too_small = {str(k): int(v) for k, v in label_counts.items() if v < MIN_CLASS_ROWS}
    if too_small:
        print(f"  [!] סוגים עם פחות מ-{MIN_CLASS_ROWS} דוגמאות לא נכנסים לאימון (עדיין): {too_small}")
        keep = ~y.isin(list(too_small)).to_numpy()
        X = X[keep].reset_index(drop=True)
        y = y[keep].reset_index(drop=True)
        src_category = merged["src_category"][keep].reset_index(drop=True)
        row_pids = merged["pattern_id"][keep].reset_index(drop=True)
    else:
        src_category = merged["src_category"].reset_index(drop=True)
        row_pids = merged["pattern_id"].reset_index(drop=True)

    pattern_library = build_pattern_library(row_pids, y)
    n_lib_rows = int(row_pids.isin(list(pattern_library)).sum())
    print(f"  מלאי הדפוסים (המסלול המהיר): {len(pattern_library)} דפוסים עם תווית עקבית, "
          f"מכסים {round(100 * n_lib_rows / max(1, len(row_pids)), 1)}% מהשורות")

    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    print("מריץ Clustering (KMeans + DBSCAN)...")
    n_clusters = max(2, y.nunique())
    clustering_result, kmeans_model, kmeans_labels, dbscan_labels = run_clustering(X_scaled, y, n_clusters)
    # "האם הקבוצות תואמות לסוגי התקיפה?" — מה יש בכל קבוצה לפי גלאי (לצד התווית).
    # KMeans לא רואה תוויות; הטבלאות האלה נבדקות אחרי, ולא משתתפות בהחלטה (שם רק המרחק).
    clustering_result["kmeans"]["cluster_vs_detector"] = _crosstab_to_json_dict(kmeans_labels, src_category)

    print("בונה מודל מרחק-מקלאסטרים (לזיהוי unknown לפי קרבה למרכזי KMeans)...")
    cluster_ref = build_cluster_distance_reference(X_scaled, y, kmeans_model, kmeans_labels)
    cluster_ref_json = json.dumps(cluster_ref, indent=2, ensure_ascii=False)

    print("מאמן IsolationForest (שיטה שלישית, בלי תוויות)...")
    iso, iso_threshold, iso_scores = build_isolation_forest(X_scaled)
    iso_flag = iso_scores < iso_threshold
    dist_unknown = np.zeros(len(X_scaled), dtype=bool)
    uniq_s, inv_s, _c = _unique_rows(X_scaled)
    uniq_far = np.array([predict_by_cluster_distance(cluster_ref, row)[0] == UNKNOWN_LABEL for row in uniq_s])
    dist_unknown = uniq_far[inv_s]
    anomaly_eval = {
        "method": "IsolationForest",
        "percentile": ANOMALY_PERCENTILE,
        "threshold": round(iso_threshold, 6),
        "rows_flagged_pct": round(100 * float(iso_flag.mean()), 2),
        "cluster_far_pct": round(100 * float(dist_unknown.mean()), 2),
        "both_pct_of_iso": round(100 * float((iso_flag & dist_unknown).sum()) / max(1, int(iso_flag.sum())), 2),
        "flagged_pct_by_label": {str(l): round(100 * float(iso_flag[np.asarray(y) == l].mean()), 2) for l in sorted(y.unique())},
        "normal_only_experiment": evaluate_isolation_forest(X_scaled, y),
    }

    print("מריץ Classification (RandomForest)...")
    clf, classification_result = run_classification(
        X, y, dbscan_labels=dbscan_labels, cluster_ref=cluster_ref, X_scaled=X_scaled,
    )

    print("בדיקה מחמירה (דפוסים שלא נראו + חלוקה לפי זמן)...")
    classification_result["honest_evaluation"] = honest_evaluation(X, y, src_category)

    # המודל לשימוש: כל המדידות למעלה נעשו על מודלים שלא ראו את צד הבדיקה.
    # עכשיו, אחרי שמדדנו, מאמנים את אותו מודל (אותם פרמטרים) על כל הדאטה — כך לא
    # "זורקים" 25% מהדוגמאות של המודל שבאמת רץ בזמן אמת.
    print("מאמן את המודל הסופי על כל הדאטה (לשימוש בזמן אמת)...")
    clf = RandomForestClassifier(n_estimators=200, max_depth=12, random_state=42, class_weight=CLASS_WEIGHT, n_jobs=-1)
    clf.fit(X, y)
    classification_result["feature_importance"] = dict(
        sorted(zip(X.columns, clf.feature_importances_.tolist()), key=lambda kv: -kv[1]))
    classification_result["deployed_model"] = {"trained_on_rows": int(len(X)),
                                               "note": "המדדים נמדדו על מודלים שלא ראו את צד הבדיקה; המודל השמור אומן על הכל"}

    evaluation = {
        "pattern_library": {"patterns": len(pattern_library), "rows_covered": n_lib_rows,
                            "rows_covered_pct": round(100 * n_lib_rows / max(1, len(row_pids)), 2),
                            "min_purity": PATTERN_MIN_PURITY,
                            "patterns_total": int(row_pids.nunique())},
        "dataset_summary": {
            "dropped_constant_features": constant_cols,
            "class_weight": str(CLASS_WEIGHT),
            "total_rows": len(merged),
            "rows_per_label": {k: int(v) for k, v in merged["label"].value_counts().items()},
            "feature_columns": feature_cols,
        },
        "clustering": clustering_result,
        "classification": classification_result,
        "anomaly": anomaly_eval,
    }
    if manual_labels:
        evaluation["dataset_summary"]["manual_labels"] = {
            "patterns_labeled": len(manual_labels),
            "rows_relabeled": LAST_MANUAL_ROWS,
        }

    if too_small:
        evaluation["dataset_summary"]["classes_not_trained_yet"] = too_small
        evaluation["dataset_summary"]["min_class_rows"] = MIN_CLASS_ROWS

    # שמירה "בבת אחת": קודם הכל לתיקייה זמנית, ורק בסוף מחליפים את הקבצים.
    # אם האימון נקטע באמצע (Ctrl+C / כיבוי) — המודל הקודם נשאר שלם.
    tmp_dir = out_dir / f".tmp_{os.getpid()}"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(clf, tmp_dir / "rf_classifier.joblib")
    joblib.dump(scaler, tmp_dir / "scaler.joblib")
    joblib.dump(feature_cols, tmp_dir / "feature_columns.joblib")
    joblib.dump({"model": iso, "threshold": iso_threshold, "percentile": ANOMALY_PERCENTILE},
                tmp_dir / "isolation_forest.joblib")
    (tmp_dir / "cluster_distance_model.json").write_text(cluster_ref_json, encoding="utf-8")
    (tmp_dir / "pattern_library.json").write_text(json.dumps(
        {"min_purity": PATTERN_MIN_PURITY, "patterns": pattern_library,
         "conflicts": build_pattern_conflicts(row_pids, y)}, separators=(",", ":")), encoding="utf-8")
    (tmp_dir / "evaluation.json").write_text(
        json.dumps(evaluation, indent=2, default=str, ensure_ascii=False), encoding="utf-8"
    )
    for name in ("rf_classifier.joblib", "scaler.joblib", "feature_columns.joblib",
                 "isolation_forest.joblib", "cluster_distance_model.json", "pattern_library.json",
                 "evaluation.json"):
        os.replace(tmp_dir / name, out_dir / name)
    tmp_dir.rmdir()

    print(f"\nדוח הערכה נשמר ב-{out_dir / 'evaluation.json'}")
    print(f"מודל שמור ב-{out_dir / 'rf_classifier.joblib'}")
    print("\n--- classification_report (summary) ---")
    for label, metrics in classification_result["classification_report"].items():
        if isinstance(metrics, dict):
            print(f"  {label}: precision={metrics['precision']:.2f} "
                  f"recall={metrics['recall']:.2f} f1={metrics['f1-score']:.2f}")

    ae = anomaly_eval
    print(f"\n--- IsolationForest (סף = {ANOMALY_PERCENTILE}% החריגים ביותר) ---")
    print(f"  {ae['both_pct_of_iso']}% מהחריגות שלו רחוקות גם מהקלאסטרים (שתי שיטות שונות)")
    if ae["normal_only_experiment"]:
        ex = ae["normal_only_experiment"]
        print(f"  ניסוי 'אומן רק על תקין': זיהה {ex['attacks_detected_pct']}% מהתקיפות, "
              f"אזעקות שווא {ex['false_alarm_pct']}% — " +
              ", ".join(f"{k}: {v['detected_pct']}%" for k, v in ex["per_label"].items()))

    ua = classification_result["unknown_analysis"]
    print(f"\n--- unknown_analysis (סף ביטחון={ua['threshold']}) ---")
    print(f"  {ua['test_rows_flagged_unknown']}/{classification_result['test_rows']} "
          f"({ua['test_rows_flagged_unknown_pct']}%) משורות ה-test סומנו unknown")
    if "overlap_with_dbscan_noise_pct" in ua:
        print(f"  {ua['overlap_with_dbscan_noise_pct']}% מהן חופפות לנקודות רעש שה-DBSCAN "
              f"זיהה בעצמו (ללא תלות בתוויות)")
    if "cluster_distance_method" in ua:
        cd = ua["cluster_distance_method"]
        print(f"\n--- שיטת מרחק-מקלאסטרים (אחוזון {cd['threshold_percentile']}) ---")
        print(f"  {cd['test_rows_flagged_unknown']}/{classification_result['test_rows']} "
              f"({cd['test_rows_flagged_unknown_pct']}%) סומנו unknown לפי מרחק מהמרכזים")
        if "agreement_with_rf_unknown_pct" in cd:
            print(f"  {cd['agreement_with_rf_unknown_pct']}% הסכמה עם שיטת ה-RandomForest "
                  f"(שתי שיטות שונות, על אותם features)")

    he = classification_result["honest_evaluation"]
    print(f"\n--- בדיקה מחמירה ---")
    print(f"  {he['total_rows']} שורות, רק {he['unique_patterns']} דפוסים שונים "
          f"({he['duplicate_rows_pct']}% מהשורות הן העתקים)")
    for key, title in (("unseen_patterns", "דפוסים שלא נראו באימון"), ("time_split", "אימון על העבר, בדיקה על החדש")):
        if key in he:
            r = he[key]
            print(f"  {title}: accuracy={r['accuracy']:.3f} (מודל שתמיד אומר {r.get('baseline_label', 'normal')}: "
                  f"{r['baseline_accuracy']:.3f}) balanced={r['balanced_accuracy']:.3f} f1_macro={r['f1_macro']:.3f}")


if __name__ == "__main__":
    main()
