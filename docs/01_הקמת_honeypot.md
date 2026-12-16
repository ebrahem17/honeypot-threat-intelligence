> **הערה:** זה מדריך ההקמה המקורי (שרת Linux נפרד / VM). בפועל הפרויקט רץ על WSL1
> במחשב המקומי, ו-`auto_retrain.py` (לא `attack_parser.py` ידנית) קורא את הלוג בזמן אמת;
> ההפעלה היא `bash start_all.sh`. המצב העדכני מתואר ב-[README.md](../README.md) ([עברית](README.he.md)). ההוראות להתקנת
> Cowrie עצמו (משתמש cowrie, virtualenv, `cowrie start`) עדיין נכונות.

# שלב 1: הקמת שרת Honeypot (Cowrie) עם מבנה לוגים

מטרת השלב: להריץ Cowrie עם שרת Linux (VM/ענן) כך שכל רישום כל מאורע (התחברות, ניסיון
כניסה כושל, פקודות) בקובץ `cowrie.json`, מוכן להיות מנותח למאפיינים ישימים.

---

## 0. הנחות מקדימות

- שרת Linux (Ubuntu 22.04 מומלץ) – VM מקומית (VirtualBox/VMware) או ענן (AWS
  Free Tier, DigitalOcean, Oracle Cloud Free Tier – לא חשוב איזה ספק).
- **חשוב ביותר:** אין להריץ את Cowrie עם משתמש פרודקשן/אמיתי שלכם. משתמשים ב-VM
  נפרדת ומבודדת (Snapshot לפני שינוי משמעותי, כדי שתוכלו לחזור אחורה אם משהו משתבש).
- גישת SSH לשרת (או וירטואל ניהול של ה-VM).

## 1. התקנת תלויות

```bash
sudo apt update && sudo apt upgrade -y
sudo apt install -y git python3-venv python3-pip libssl-dev libffi-dev build-essential authbind
```

## 2. יצירת משתמש ייעודי (לא להריץ כ-root)

```bash
sudo adduser --disabled-password --gecos "" cowrie
sudo su - cowrie
```

## 3. הורדת והתקנת Cowrie

```bash
git clone http://github.com/cowrie/cowrie
cd cowrie
python3 -m venv cowrie-env
source cowrie-env/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

## 4. הגדרת קובץ הקונפיגורציה

```bash
cp etc/cowrie.cfg.dist etc/cowrie.cfg
nano etc/cowrie.cfg
```

וודא שהחלק הבא מופעל (הסרת ההערה במידה וקיימת):

```ini
[output_jsonlog]
enabled = true
logfile = var/log/cowrie/cowrie.json
epoch_timestamp = true
```

זהו הקובץ שסקריפט `attack_parser.py` (שלב 3) קורא ממנו.

### פורטים: SSH ע"ג 22 ולא root

Cowrie מאזין כברירת מחדל על פורט 2222 (SSH) ו-2223 (Telnet), ולא ישירות
על פורט 22/23 האמיתיים ללא הגדרת iptables – כך שתוקף שמתחבר ל-22 יראה שזה
שרת honeypot:

```bash
# מחוץ ל-venv/למשתמש cowrie – חזרה למשתמש רגיל עם sudo
exit
sudo apt install -y iptables-persistent
sudo iptables -t nat -A PREROUTING -p tcp --dport 22 -j REDIRECT --to-port 2222
sudo iptables -t nat -A PREROUTING -p tcp --dport 23 -j REDIRECT --to-port 2223
sudo netfilter-persistent save
```

⚠️ אם נותן שירות לשרת עצמו דרך SSH רגיל (פורט 22), **וודאו שיש לכם דרך גישה
חלופית** (למשל קונסולת ה-VM בענן) לפני שאתם מפנים את פורט 22 – אחרת אתם
עלולים לנעול את עצמכם החוץ מהגישה הרגילה לשרת מלבד ה-honeypot המדמה שרת
אמיתי. מומלץ לבדוק ראשית את הגישה, ואפשר תמיד עם מדיניות שתמיד תישמר בגישה לפורט 2222.

## 5. הפעלת Cowrie

```bash
sudo su - cowrie
cd cowrie
source cowrie-env/bin/activate
cowrie start          # בגרסאות ישנות של Cowrie: bin/cowrie start
```

או בפקודה אחת, מהמשתמש הרגיל:

```bash
sudo su - cowrie -c "cd cowrie && . cowrie-env/bin/activate && cowrie start"
```

⚠️ ב-WSL: סגירת חלון ה-Ubuntu האחרון עוצרת את כל התהליכים ברקע (Cowrie,
auto_retrain.py, הדשבורד). להשאיר לפחות חלון אחד פתוח בזמן הרצה.

לוודא שהוא רץ:

```bash
cowrie status
tail -f var/log/cowrie/cowrie.json
```

## 6. בדיקה ראשונית – התחברות בדיקה

מהמחשב התוקף (המכונה שלכם – VM נפרדת):

```bash
ssh -p 2222 root@<כתובת_ה-IP_של_השרת>
# נסה כל סיסמה – Cowrie יקבל אותה ורושם מאורע
```

בטרמינל שבו הרצתם `tail -f`, אתם אמורים לראות שורות JSON חדשות עם שדות
עם `eventid: cowrie.login.failed` (או success), `src_ip`, `username`, `password`.

✅ **אם ראיתם את השורה הזו – שלב 1 הושלם בהצלחה.** אם משהו לא עובד והמערכת לא מוסיפה
נתונים, אפשר לבדוק את לוג ההרצה של Cowrie.
