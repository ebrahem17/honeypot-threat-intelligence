#!/usr/bin/env python3
"""
cowrie_clock.py — שעון אחד לכל הפרויקט, שלא קופץ במעבר שעון חורף/קיץ.

הבעיה: Cowrie (ב-WSL) כותב ב-"timestamp" את השעה המקומית אבל מסמן אותה ב-Z,
למשל "2026-10-01T13:34:30Z" כשהשעה האמיתית ב-UTC היא 10:34:30. עד 1.10 כל הקוד
התייחס לזה כאילו זה UTC — "שעה מקומית כאילו UTC". בקיץ זה תמיד הזמן האמיתי + 3 שעות.
אבל ב-25.10 (מעבר לשעון חורף) השעה המקומית חוזרת אחורה מ-02:00 ל-01:00:
  * השעה 01:00–02:00 מופיעה פעמיים — אירועים של אותו IP בהפרש של שעה היו נופלים
    לאותו חלון של 10 שניות (והיומן היה חושב שהחלון כבר נכתב);
  * כל מה שאחרי המעבר "צעיר" בשעה, והחלונות היו נסגרים באיחור/בסדר שגוי.

הפתרון: "שעון הפרויקט" = הזמן האמיתי (UTC) + 3 שעות קבועות, כל השנה.
  * בקיץ זה בדיוק מה שהקוד חישב עד היום — לכן כל הנתונים הקיימים (מספרי החלונות
    ב-CSV-ים, ביומן וב-unknown) נשארים זהים, בלי שום המרה;
  * אחרי 25.10 השעון ממשיך ישר: בלי קפיצה ובלי שעה כפולה.
  * להצגה למשתמש ממירים חזרה לשעה המקומית האמיתית (חורף או קיץ) — local_str().

איך מגיעים מה-"timestamp" לזמן האמיתי: אם באירוע יש שדה epoch (מספר) — משתמשים בו.
אחרת: מפרשים את השעה כשעה מקומית לפי אזור הזמן של המחשב (אותו אזור זמן ש-Cowrie
כתב בו). בשעה הכפולה (01:00–02:00 בלילה של המעבר) בוחרים את האפשרות הראשונה שלא מוקדמת
מהאירוע הקודם — הלוג כתוב לפי הסדר. (בלוגים של Cowrie יש שדה epoch, ואז אין צורך בניחוש.)
"""

import os
import time
from datetime import datetime

# קיץ בישראל = UTC+3. אפשר לשנות במשתנה סביבה, אבל אז מספרי החלונות הישנים לא יתאימו.
OFFSET = int(os.environ.get("HONEYPOT_CLOCK_OFFSET", "10800"))

_last = None   # הזמן האחרון שחושב — להכרעה בשעה הכפולה


def _true_epoch_from_wall(naive, remember=True):
    """שעה מקומית (בלי אזור זמן) -> שניות אמיתיות. בשעה הכפולה — הקרובה לקודמת."""
    global _last
    a = naive.replace(fold=0).timestamp()
    b = naive.replace(fold=1).timestamp()
    if a != b and _last is not None:
        # הלוג נכתב לפי הסדר, אז הזמן לא חוזר אחורה: הראשונה שלא מוקדמת מהקודמת (2 דק' סובלנות).
        # (גם אחרי הפסקה של יותר מחצי שעה באמצע השעה הכפולה — שם "הקרובה" הייתה טועה)
        if remember:   # קריאה לפי סדר הלוג
            ok = [t for t in (a, b) if t >= _last - 120]
            t = min(ok) if ok else b
        else:          # חישוב צדדי (למשל משך בתוך חלון) — הקרובה לאירוע האחרון שנקרא
            t = a if abs(a - _last) <= abs(b - _last) else b
    else:
        t = a
    if remember:
        _last = t
    return t


def ts_to_clock(ts, remember=True):
    """'2026-10-01T13:34:30.123Z' (שעה מקומית עם Z, כמו ש-Cowrie כותב) -> שעון הפרויקט.
    מספר נשאר כמו שהוא (כבר בשעון הפרויקט). מחרוזת עם אזור זמן מפורש (+03:00) — לפיו.
    remember=False — לחישוב בודד שלא בא מקריאת לוג לפי הסדר (לא משפיע על ההכרעה בשעה הכפולה)."""
    if isinstance(ts, (int, float)):
        return float(ts)
    s = str(ts).strip()
    z = s.endswith("Z") or s.endswith("z")
    dt = datetime.fromisoformat(s[:-1] if z else s)
    if dt.tzinfo is not None:
        return dt.timestamp() + OFFSET
    return _true_epoch_from_wall(dt, remember) + OFFSET


def event_clock(ev):
    """אירוע של Cowrie -> שעון הפרויקט. משתמש בשדה epoch אם קיים (מדויק תמיד)."""
    global _last
    true = ev.get("epoch")
    if isinstance(true, (int, float)) and true > 0:
        t = true / 1000.0 if true > 1e11 else float(true)   # מילישניות או שניות
        _last = t
        return t + OFFSET
    return ts_to_clock(ev["timestamp"])


def now_clock():
    """'עכשיו' בשעון הפרויקט."""
    return time.time() + OFFSET


def to_true(clock):
    return clock - OFFSET


def local_struct(clock):
    """שעון הפרויקט -> struct_time בשעה המקומית האמיתית (חורף/קיץ)."""
    return time.localtime(clock - OFFSET)


def local_str(clock, fmt="%Y-%m-%d %H:%M:%S"):
    return time.strftime(fmt, local_struct(clock))


def local_hour(clock):
    return local_struct(clock).tm_hour


def wall_to_clock(text):
    """'2026-10-01T15:05:00' (שעה מקומית, כמו שהמשתמש מקליד) -> שעון הפרויקט."""
    return ts_to_clock(text, remember=False)
