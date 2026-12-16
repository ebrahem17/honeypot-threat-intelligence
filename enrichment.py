#!/usr/bin/env python3
"""
enrichment.py
שכבת העשרה (enrichment) ל-IP-ים ול-hash-ים של קבצים, עבור קטגוריית
ip_anomalies.csv (סעיף 4.4 במפרט). עוטפת 4 מקורות חיצוניים:

    - GeoIP  (MaxMind GeoLite2, ספריית geoip2)          -> geo_risk_score
    - AbuseIPDB API                                       -> is_blacklisted
    - Tor bulk exit list (check.torproject.org)            -> is_tor_node
    - IPQualityScore API                                   -> is_vpn_proxy
    - VirusTotal API                                       -> known_malware_hashes

כל אחד מהמקורות דורש מפתח API/קובץ חיצוני שלא תמיד זמין בסביבת פיתוח. לכן
כל פונקציה עובדת בשני מצבים, נשלטים ע"י USE_MOCK (או משתנה סביבה
ENRICHMENT_USE_MOCK):

    USE_MOCK = True   -> מחזירה ערך פסאודו-רנדומלי אך *דטרמיניסטי* (מבוסס
                         hash של ה-IP/hash עצמו), כדי שתוצאות יהיו עקביות
                         בין הרצות ואפשר לבדוק את שאר ה-pipeline בלי מפתחות.
    USE_MOCK = False  -> קוראת ל-API האמיתי (רק לכתובות ציבוריות),
                         כשיש מפתחות בקובץ .env. זו ברירת המחדל .

כל קריאת רשת (אמיתית) עוברת דרך cache מקומי (enrichment_cache.json) כדי
לא לבזבז quota בין הרצות חוזרות על אותם IP-ים.
"""

import hashlib
import ipaddress
import json
import os
import time
from pathlib import Path

import requests

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

# ברירת המחדל היא False: אם .env לא נטען (או python-dotenv חסר), המערכת לא עוברת בשקט למצב
# הבדיקה, שנותן לכתובות ערכים מומצאים (רשימה שחורה, Tor, VPN) ויכול לגרום לאזעקת שווא על משתמש רגיל.
# מצב הבדיקה נדלק רק כשמבקשים במפורש, ואז מודפסת אזהרה.
USE_MOCK = os.getenv("ENRICHMENT_USE_MOCK", "False").strip().lower() in ("true", "1", "yes")
if USE_MOCK:
    import sys as _sys
    print("!!! enrichment.py: ENRICHMENT_USE_MOCK=True — ערכי העשרה מומצאים (רשימה שחורה / Tor / VPN / GeoIP). "
          "רק לבדיקות, לא לנתונים אמיתיים.", file=_sys.stderr)

ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
IPQUALITYSCORE_API_KEY = os.getenv("IPQUALITYSCORE_API_KEY", "")
GEOLITE2_DB_PATH = os.getenv("GEOLITE2_DB_PATH", "GeoLite2-City.mmdb")

CACHE_PATH = Path(__file__).parent / "data" / "enrichment_cache.json"
TOR_LIST_PATH = Path(__file__).parent / "data" / "tor_exit_nodes.txt"
TOR_LIST_URL = "https://check.torproject.org/torbulkexitlist"
TOR_LIST_MAX_AGE_SECONDS = 3600  # רענון פעם בשעה

# VirusTotal free tier: 4 req/min. שומרים מרווח בטוח בין קריאות.
VT_MIN_INTERVAL_SECONDS = 15
_last_vt_call = 0.0


# ---------------------------------------------------------------------------
# Cache utilities
# ---------------------------------------------------------------------------

def _load_cache():
    if CACHE_PATH.exists():
        try:
            return json.loads(CACHE_PATH.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return {}
    return {}


def _save_cache(cache):
    CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
    CACHE_PATH.write_text(json.dumps(cache, indent=2), encoding="utf-8")


_cache = _load_cache()


def _cache_get_or_set(key, compute_fn):
    if key in _cache:
        return _cache[key]
    value = compute_fn()
    _cache[key] = value
    _save_cache(_cache)
    return value


def _deterministic_unit_float(seed_str):
    """ממיר מחרוזת ל-float דטרמיניסטי ב-[0, 1), עבור מצב mock."""
    digest = hashlib.sha256(seed_str.encode("utf-8")).hexdigest()
    return int(digest[:8], 16) / 0xFFFFFFFF


# ---------------------------------------------------------------------------
# 1. geo_risk_score  (מאפיין #1, IP Anomalies)
# ---------------------------------------------------------------------------

# מדינות עם דירוג סיכון גבוה יותר בסטטיסטיקות threat-intel נפוצות (לצרכי mock/דמו)
_HIGH_RISK_COUNTRIES = {"RU", "CN", "KP", "IR", "BR", "VN", "IN", "NG"}


def country_for_ip(ip):
    """מחזיר קוד מדינה (ISO) עבור IP. משמש גם ל-geo_risk_score וגם לחישוב
    geo_distribution_entropy ב-feature_extractor.py."""
    if USE_MOCK:
        countries = ["US", "IL", "RU", "CN", "DE", "FR", "KP", "IR", "BR", "NG"]
        idx = int(_deterministic_unit_float(f"country:{ip}") * len(countries))
        return countries[min(idx, len(countries) - 1)]

    # מימוש אמיתי: דורש הורדת GeoLite2-City.mmdb מ-MaxMind
    # (חשבון חינמי) והצבת הנתיב ב-GEOLITE2_DB_PATH ב-.env
    try:
        import geoip2.database
        with geoip2.database.Reader(GEOLITE2_DB_PATH) as reader:
            resp = reader.city(ip)
            return resp.country.iso_code or ""
    except Exception:
        return ""


def geo_risk_score(ip):
    """מחזיר ציון סיכון גיאוגרפי בין 1 ל-10, לפי מדינת המקור של ה-IP."""
    country = country_for_ip(ip)
    base = 8 if country in _HIGH_RISK_COUNTRIES else 3
    if USE_MOCK:
        jitter = int(_deterministic_unit_float(f"geo:{ip}") * 3)
        return min(10, max(1, base + jitter))
    return base if country else 5


# ---------------------------------------------------------------------------
# 2. is_blacklisted  (מאפיין #2, IP Anomalies) — AbuseIPDB
# ---------------------------------------------------------------------------

def is_blacklisted(ip):
    """0/1 — האם ה-IP מדווח כזדוני ב-AbuseIPDB (אחוז ביטחון > 50)."""
    if not USE_MOCK and not is_valid_public_ip(ip):
        return 0  # כתובת פרטית/מקומית — אין עליה מידע ב-AbuseIPDB; לא קוראים לרשת
    cache_key = f"abuseipdb:{ip}"

    def compute():
        if USE_MOCK:
            return 1 if _deterministic_unit_float(cache_key) > 0.7 else 0

        # מימוש אמיתי: דורש מפתח חינמי מ-abuseipdb.com
        # (1000 בקשות/יום בטיר החינמי)
        if not ABUSEIPDB_API_KEY:
            return 0
        try:
            resp = requests.get(
                "https://api.abuseipdb.com/api/v2/check",
                params={"ipAddress": ip, "maxAgeInDays": "90"},
                headers={"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"},
                timeout=5,
            )
            resp.raise_for_status()
            score = resp.json().get("data", {}).get("abuseConfidenceScore", 0)
            return 1 if score > 50 else 0
        except requests.RequestException:
            return 0

    return _cache_get_or_set(cache_key, compute)


# ---------------------------------------------------------------------------
# 3. is_tor_node  (מאפיין #3, IP Anomalies) — Tor bulk exit list
# ---------------------------------------------------------------------------

def _refresh_tor_list_if_stale():
    TOR_LIST_PATH.parent.mkdir(parents=True, exist_ok=True)
    if TOR_LIST_PATH.exists():
        age = time.time() - TOR_LIST_PATH.stat().st_mtime
        if age < TOR_LIST_MAX_AGE_SECONDS:
            return
    try:
        resp = requests.get(TOR_LIST_URL, timeout=10)
        resp.raise_for_status()
        TOR_LIST_PATH.write_text(resp.text, encoding="utf-8")
    except requests.RequestException:
        if not TOR_LIST_PATH.exists():
            TOR_LIST_PATH.write_text("", encoding="utf-8")
        else:
            # בלי אינטרנט: מעדכנים את זמן הקובץ כדי לנסות שוב רק בעוד שעה —
            # אחרת כל חלון (כל IP, כל 10 שניות) ניסה להוריד מחדש וחיכה 10 שניות.
            try:
                os.utime(TOR_LIST_PATH, None)
            except OSError:
                pass


def is_tor_node(ip):
    """0/1 — האם ה-IP מופיע ברשימת Tor exit nodes הרשמית."""
    if not USE_MOCK and not is_valid_public_ip(ip):
        return 0  # כתובת פרטית/מקומית לא יכולה להיות יציאת Tor; לא מורידים את הרשימה
    if USE_MOCK:
        return 1 if _deterministic_unit_float(f"tor:{ip}") > 0.9 else 0

    # מימוש אמיתי: הפעולה הבאה מתעדכנת אוטומטית מרשימת
    # torbulkexitlist הציבורית, ללא מפתח API
    _refresh_tor_list_if_stale()
    try:
        exit_nodes = set(TOR_LIST_PATH.read_text(encoding="utf-8").splitlines())
    except OSError:
        return 0
    return 1 if ip in exit_nodes else 0


# ---------------------------------------------------------------------------
# 4. is_vpn_proxy  (מאפיין #4, IP Anomalies) — IPQualityScore
# ---------------------------------------------------------------------------

def is_vpn_proxy(ip):
    """0/1 — האם ה-IP מזוהה כ-VPN/Proxy ידוע."""
    if not USE_MOCK and not is_valid_public_ip(ip):
        return 0
    cache_key = f"ipqs:{ip}"

    def compute():
        if USE_MOCK:
            return 1 if _deterministic_unit_float(cache_key) > 0.75 else 0

        # מימוש אמיתי: דורש מפתח מ-ipqualityscore.com
        # (טיר חינמי מוגבל)
        if not IPQUALITYSCORE_API_KEY:
            return 0
        try:
            resp = requests.get(
                f"https://ipqualityscore.com/api/json/ip/{IPQUALITYSCORE_API_KEY}/{ip}",
                timeout=5,
            )
            resp.raise_for_status()
            data = resp.json()
            return 1 if (data.get("vpn") or data.get("proxy")) else 0
        except requests.RequestException:
            return 0

    return _cache_get_or_set(cache_key, compute)


# ---------------------------------------------------------------------------
# 5. known_malware_hash  (מאפיין #7, IP Anomalies) — VirusTotal
# ---------------------------------------------------------------------------

def is_known_malware_hash(file_hash):
    """0/1 — האם ה-hash (MD5/SHA256) מזוהה כקובץ זדוני ידוע ב-VirusTotal."""
    cache_key = f"vt:{file_hash}"

    def compute():
        if USE_MOCK:
            return 1 if _deterministic_unit_float(cache_key) > 0.6 else 0

        # מימוש אמיתי: דורש מפתח חינמי מ-virustotal.com
        # (4 בקשות/דקה בטיר החינמי — מטופל ב-throttle למטה)
        global _last_vt_call
        if not VIRUSTOTAL_API_KEY:
            return 0
        elapsed = time.time() - _last_vt_call
        if elapsed < VT_MIN_INTERVAL_SECONDS:
            time.sleep(VT_MIN_INTERVAL_SECONDS - elapsed)
        try:
            resp = requests.get(
                f"https://www.virustotal.com/api/v3/files/{file_hash}",
                headers={"x-apikey": VIRUSTOTAL_API_KEY},
                timeout=10,
            )
            _last_vt_call = time.time()
            if resp.status_code == 404:
                return 0
            resp.raise_for_status()
            stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
            return 1 if stats.get("malicious", 0) > 0 else 0
        except (requests.RequestException, KeyError):
            return 0

    return _cache_get_or_set(cache_key, compute)


# ---------------------------------------------------------------------------
# 6. is_valid_public_ip — עזר משותף
# ---------------------------------------------------------------------------

def is_valid_public_ip(ip):
    try:
        addr = ipaddress.ip_address(ip)
        return not (addr.is_private or addr.is_loopback or addr.is_reserved)
    except ValueError:
        return False


if __name__ == "__main__":
    test_ip = "8.8.8.8"
    print(f"USE_MOCK={USE_MOCK}")
    print(f"geo_risk_score({test_ip}) = {geo_risk_score(test_ip)}")
    print(f"is_blacklisted({test_ip}) = {is_blacklisted(test_ip)}")
    print(f"is_tor_node({test_ip}) = {is_tor_node(test_ip)}")
    print(f"is_vpn_proxy({test_ip}) = {is_vpn_proxy(test_ip)}")
    print(f"is_known_malware_hash(<sample>) = {is_known_malware_hash('d41d8cd98f00b204e9800998ecf8427e')}")
