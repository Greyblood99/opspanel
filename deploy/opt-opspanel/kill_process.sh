#!/usr/bin/env bash
set -euo pipefail

# Arrêt encadré d'un processus non système et non protégé (SIGTERM puis SIGKILL)
source /opt/opspanel/_common.sh

if [[ $# -ne 1 ]]; then
    exit 2
fi

PID="$1"
if ! [[ "$PID" =~ ^[1-9][0-9]{0,6}$ ]] || [[ "$PID" -le 1 ]]; then
    exit 2
fi

PROC_DIR="/proc/$PID"
if [[ ! -d "$PROC_DIR" ]]; then
    exit 3
fi

PROC_UID="$(awk '/^Uid:/{print $2; exit}' "$PROC_DIR/status" 2>/dev/null || true)"
PROC_PPID="$(awk '/^PPid:/{print $2; exit}' "$PROC_DIR/status" 2>/dev/null || true)"

if [[ -z "$PROC_UID" || "$PROC_UID" -lt 1000 || "$PROC_PPID" == "2" ]]; then
    exit 7
fi

COMM="$(tr -d '\n' < "$PROC_DIR/comm" 2>/dev/null || true)"
CMDLINE="$(tr '\0' ' ' < "$PROC_DIR/cmdline" 2>/dev/null || true)"
if [[ -z "$CMDLINE" ]]; then
    exit 7
fi

COMM_LOWER="${COMM,,}"
CMD_LOWER="${CMDLINE,,}"

PROTECTED_DEFAULT="systemd init kthreadd sshd apache2 httpd mysqld mariadbd mariadb rsyslogd syslogd systemd-journald cron crond dbus-daemon paie paie-server delphi"
for svc in $PROTECTED_DEFAULT; do
    if [[ "$COMM_LOWER" == "$svc" || "$CMD_LOWER" == *"$svc"* ]]; then
        exit 8
    fi
done

if [[ -r "$PROTECTED_SERVICES_FILE" ]]; then
    while IFS= read -r svc; do
        [[ -z "$svc" || "$svc" == \#* ]] && continue
        svc_lower="${svc,,}"
        if [[ "$COMM_LOWER" == "$svc_lower" || "$CMD_LOWER" == *"$svc_lower"* ]]; then
            exit 8
        fi
    done < "$PROTECTED_SERVICES_FILE"
fi

# Envoi d'un signal propre (SIGTERM)
if ! kill -TERM "$PID" 2>/dev/null; then
    [[ ! -d "$PROC_DIR" ]] && { echo "OK"; exit 0; }
    exit 9
fi

for _ in $(seq 1 10); do
    if [[ ! -d "$PROC_DIR" ]]; then
        echo "OK"
        exit 0
    fi
    sleep 0.2
done

# Si toujours vivant, signal forcé (SIGKILL)
kill -KILL "$PID" 2>/dev/null || true
sleep 0.3

if [[ -d "$PROC_DIR" ]]; then
    exit 9
fi

echo "OK"
