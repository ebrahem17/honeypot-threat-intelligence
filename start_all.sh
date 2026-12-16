#!/usr/bin/env bash
# start_all.sh — מפעיל את כל המערכת בפקודה אחת:
#   Cowrie (ה-honeypot)  →  auto_retrain.py (סיווג בזמן אמת + אימון)  →  הדשבורד
# מה שכבר רץ — לא מופעל פעם שנייה.
#
#   bash start_all.sh            # הפעלה + פתיחת הדשבורד, והחלון נשאר פתוח:
#                                #   סגירת החלון (או Ctrl+C) = עצירת הכל, כולל Cowrie
#   bash start_all.sh status     # רק מציג מה רץ — לא משנה כלום
#   bash start_all.sh stop       # עוצר את auto_retrain ואת הדשבורד (Cowrie ממשיך לרוץ)
#   bash start_all.sh stop-all   # עוצר הכל, כולל Cowrie
#   bash start_all.sh restart    # stop ואז start — אחרי כל עדכון קוד
#   --no-browser                 # בלי לפתוח דפדפן
#   --background                 # להפעיל ולחזור לשורת הפקודה (סגירת החלון לא עוצרת כלום)

set -u
cd "$(dirname "${BASH_SOURCE[0]}")" || exit 1
PROJECT_DIR="$(pwd)"

PYTHON="${PYTHON:-python3}"
HOST="127.0.0.1"          # רק מהמחשב הזה — לא פתוח לרשת
PORT="${DASHBOARD_PORT:-8000}"
URL="http://${HOST}:${PORT}"
AR_LOG="/tmp/auto_retrain.log"
DASH_LOG="/tmp/dashboard.log"
COWRIE_START="${COWRIE_START:-sudo su - cowrie -c \"cd cowrie && . cowrie-env/bin/activate && cowrie start\"}"
COWRIE_STOP="${COWRIE_STOP:-sudo su - cowrie -c \"cd cowrie && . cowrie-env/bin/activate && cowrie stop\"}"
# "שומר" שרץ כ-root מרגע ההפעלה (סיסמת sudo פעם אחת, כשהחלון עוד פתוח). הוא מחכה שהחלון
# ייסגר ואז עוצר את Cowrie — כך העצירה לא תלויה ב-sudo אחרי שהחלון כבר נעלם.
HELPER_SUDO="${HELPER_SUDO:-sudo}"
HELPER_COWRIE_STOP="${HELPER_COWRIE_STOP:-su - cowrie -c \"cd cowrie && . cowrie-env/bin/activate && cowrie stop\"}"
WATCHER_PID_FILE="/tmp/honeypot_watcher.pid"            # איזה חלון "אחראי" על המערכת עכשיו

# "[a]uto_retrain.py" לבד תופס גם שמות כמו fix_auto_retrain.py, ולכן מחפשים רק את auto_retrain.py עצמו
# רק תהליך python שמריץ את הקובץ (לא עורך שפתוח עליו, ולא חלון shell שהשם מופיע בפקודה שלו)
AR_PATTERN='^[^ ]*python[0-9.]*( -[^ ]+)* ([^ ]*/)?auto_retrain\.py( |$)'
TRAIN_PATTERN='^[^ ]*python[0-9.]*( -[^ ]+)* ([^ ]*/)?ml_classifier\.py( |$)'
cowrie_running() { pgrep -f "[t]wistd.*cowrie" >/dev/null 2>&1; }
ar_running()     { pgrep -f "$AR_PATTERN" >/dev/null 2>&1; }
dash_running()   { pgrep -f "[u]vicorn dashboard_api:app" >/dev/null 2>&1; }

wait_for() {  # wait_for <seconds> <function> [not]
    local secs=$1 fn=$2 want=${3:-}
    for _ in $(seq 1 "$secs"); do
        if [ "$want" = "not" ]; then $fn || return 0; else $fn && return 0; fi
        sleep 1
    done
    return 1
}

health_field() {  # health_field <json-key> → true/false/""
    curl -sf -m 3 "$URL/api/health" 2>/dev/null | "$PYTHON" -c \
        "import json,sys
try: print(str(json.load(sys.stdin).get('$1')).lower())
except Exception: print('')" 2>/dev/null
}

show_status() {
    echo
    if cowrie_running; then
        case "$(health_field cowrie_ssh)" in
            true)  echo "[OK] Cowrie רץ ומאזין על 2222" ;;
            false) echo "[!] Cowrie רץ, אבל לא מאזין על 2222 (עוד עולה? בדוק את הלוג שלו)" ;;
            *)     echo "[OK] Cowrie רץ" ;;
        esac
    else
        echo "[X] Cowrie לא רץ"
    fi
    if ar_running; then
        if [ "$(health_field auto_retrain_alive)" = "true" ]; then
            echo "[OK] auto_retrain רץ          (לוג: $AR_LOG)"
        else
            echo "⏳ auto_retrain עולה — עוד לא סיים מחזור ראשון (לוג: $AR_LOG)"
        fi
    else
        echo "[X] auto_retrain לא רץ"
    fi
    if dash_running; then
        echo "[OK] הדשבורד רץ: $URL     (לוג: $DASH_LOG)"
    else
        echo "[X] הדשבורד לא רץ"
    fi
    echo
}

do_stop() {
    echo "עוצר את auto_retrain ואת הדשבורד (Cowrie ממשיך לרוץ)..."
    pkill -f "$AR_PATTERN" 2>/dev/null
    pkill -f "$TRAIN_PATTERN" 2>/dev/null   # אימון שרץ ברקע — השמירה שלו אטומית, אז עצירה באמצע בטוחה
    pkill -f "[u]vicorn dashboard_api:app" 2>/dev/null
    wait_for 60 ar_running not   || echo "[!] auto_retrain לא נעצר תוך 60 שניות"
    wait_for 10 dash_running not || echo "[!] הדשבורד לא נעצר תוך 10 שניות"
    ar_running || dash_running || echo "[OK] נעצרו."
}

do_start() {
    local open_browser=$1 started_dash=0

    # 1) Cowrie
    if cowrie_running; then
        echo "• Cowrie כבר רץ."
    else
        echo "• מפעיל את Cowrie (תתבקש סיסמת sudo)..."
        eval "$COWRIE_START"
        if wait_for 20 cowrie_running; then echo "  Cowrie עלה."
        else echo "  [X] Cowrie לא עלה — בדוק: sudo tail /home/cowrie/cowrie/var/log/cowrie/cowrie.log"; fi
    fi

    # 2) auto_retrain
    if ar_running; then
        echo "• auto_retrain כבר רץ."
    else
        echo "• מפעיל את auto_retrain.py ..."
        echo "===== $(date '+%Y-%m-%d %H:%M:%S') start_all =====" >> "$AR_LOG"
        nohup "$PYTHON" -u auto_retrain.py >> "$AR_LOG" 2>&1 &
        sleep 2
        ar_running || { echo "  [X] auto_retrain נפל מיד. סוף הלוג:"; tail -5 "$AR_LOG"; }
    fi

    # 3) הדשבורד
    if dash_running; then
        echo "• הדשבורד כבר רץ."
    else
        echo "• מפעיל את הדשבורד על $URL ..."
        nohup "$PYTHON" -m uvicorn dashboard_api:app --host "$HOST" --port "$PORT" > "$DASH_LOG" 2>&1 &
        started_dash=1
    fi

    # 4) מחכים שהדשבורד יענה (וש-auto_retrain יסיים מחזור ראשון, עד 40 שנ')
    if curl -sf -m 2 "$URL/api/health" >/dev/null 2>&1 || {
        for _ in $(seq 1 20); do sleep 1; curl -sf -m 2 "$URL/api/health" >/dev/null 2>&1 && break; done
        curl -sf -m 2 "$URL/api/health" >/dev/null 2>&1; }; then
        for _ in $(seq 1 40); do
            [ "$(health_field auto_retrain_alive)" = "true" ] && break
            ar_running || break
            sleep 1
        done
    else
        echo "  [X] הדשבורד לא עונה. סוף הלוג:"; tail -5 "$DASH_LOG"
    fi

    show_status

    # 5) פתיחה בדפדפן של Windows (רק אם הדשבורד הופעל עכשיו — לא פותחים לשונית כפולה)
    if [ "$open_browser" = "1" ] && [ "$started_dash" = "1" ] && dash_running; then
        (cd /mnt/c 2>/dev/null && cmd.exe /c start "" "$URL") >/dev/null 2>&1 || true
    fi
}

do_stop_cowrie() {
    cowrie_running || return 0
    echo "עוצר את Cowrie..."
    eval "$COWRIE_STOP" >/dev/null 2>&1
    if wait_for 10 cowrie_running not; then echo "[OK] Cowrie נעצר."
    else echo "[!] Cowrie לא נעצר (צריך sudo). אפשר מ-PowerShell: wsl --shutdown"; fi
}

# --- מצב "החלון הוא המתג": סגירת החלון / Ctrl+C עוצרים הכל ---
i_am_watcher() { [ "$(cat "$WATCHER_PID_FILE" 2>/dev/null)" = "$$" ]; }

# השומר (רץ כ-root): כל 2 שניות בודק שהחלון עדיין חי. כשהחלון נעלם — אם אין חלון אחר
# שלקח אחריות — עוצר את auto_retrain, הדשבורד ו-Cowrie. מתעלם מ-SIGHUP (סגירת החלון).
HELPER='trap "" HUP
W="$1"; F="$2"; STOP="$3"
while [ -d "/proc/$W" ]; do sleep 2; done
P="$(cat "$F" 2>/dev/null)"
if [ -n "$P" ] && [ "$P" != "$W" ] && [ -d "/proc/$P" ]; then exit 0; fi
pkill -f "^[^ ]*python[0-9.]*( -[^ ]+)* ([^ ]*/)?auto_retrain\.py( |$)"; pkill -f "^[^ ]*python[0-9.]*( -[^ ]+)* ([^ ]*/)?ml_classifier\.py( |$)"; pkill -f "[u]vicorn dashboard_api:app"
eval "$STOP" >/dev/null 2>&1
exit 0'

shutdown_all() {
    trap - HUP INT TERM EXIT
    if i_am_watcher; then
        rm -f "$WATCHER_PID_FILE"
        echo; echo "עוצר הכל..."
        # מה שלא צריך sudo — מיד. את Cowrie עוצר השומר (כ-root) תוך 2–3 שניות.
        pkill -f "$AR_PATTERN" 2>/dev/null
        pkill -f "$TRAIN_PATTERN" 2>/dev/null
        pkill -f "[u]vicorn dashboard_api:app" 2>/dev/null
    fi
    exit 0
}

watch_loop() {
    echo "$$" > "$WATCHER_PID_FILE"
    # השומר — סיסמת sudo פעם אחת (אם הוקלדה זה עתה בהפעלת Cowrie, לא תישאל שוב)
    if ! $HELPER_SUDO -b bash -c "$HELPER" honeypot-guard "$$" "$WATCHER_PID_FILE" "$HELPER_COWRIE_STOP" >/dev/null 2>&1 </dev/null; then
        echo "[!] בלי sudo: בסגירה ייעצרו auto_retrain והדשבורד, ו-Cowrie ימשיך לרוץ."
    fi
    trap shutdown_all HUP INT TERM EXIT
    echo "[OK] המערכת רצה. החלון הזה הוא המתג: סגירה שלו (או Ctrl+C) עוצרת הכל, כולל Cowrie."
    echo "   (אם תפעיל start_all.sh בחלון אחר — הוא יהפוך למתג, והחלון הזה ישתחרר.)"
    while true; do
        sleep 5 & wait $!          # wait (ולא sleep ישיר) — כדי שסגירת החלון תטופל מיד
        if ! i_am_watcher; then     # חלון אחר לקח אחריות / stop-all — יוצאים בלי לעצור כלום
            trap - HUP INT TERM EXIT
            echo; echo "החלון הזה כבר לא המתג (חלון אחר אחראי, או שהמערכת נעצרה)."
            exit 0
        fi
        printf "\r[%s]  Cowrie %s · auto_retrain %s · דשבורד %s   " "$(date +%H:%M:%S)" \
            "$(cowrie_running && echo OK || echo X)" "$(ar_running && echo OK || echo X)" "$(dash_running && echo OK || echo X)"
    done
}

ACTION="start"; OPEN_BROWSER=1; BACKGROUND=0
for arg in "$@"; do
    case "$arg" in
        start|stop|stop-all|status|restart) ACTION="$arg" ;;
        --no-browser) OPEN_BROWSER=0 ;;
        --background) BACKGROUND=1 ;;
        -h|--help) sed -n '2,13p' "$0"; exit 0 ;;
        *) echo "פקודה לא מוכרת: $arg  (start | status | stop | stop-all | restart | --no-browser | --background)"; exit 1 ;;
    esac
done

case "$ACTION" in
    status)   show_status ;;
    stop)     do_stop ;;
    stop-all) rm -f "$WATCHER_PID_FILE"; do_stop; do_stop_cowrie ;;
    restart)  do_stop; do_start "$OPEN_BROWSER"; [ "$BACKGROUND" = 1 ] || watch_loop ;;
    start)    do_start "$OPEN_BROWSER"; [ "$BACKGROUND" = 1 ] || watch_loop ;;
esac
