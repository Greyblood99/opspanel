#!/usr/bin/env bash
set -euo pipefail

# Invite de commande F5 : abandonne immédiatement les privilèges vers l'utilisateur Linux demandé (RG03)
source /opt/opspanel/_common.sh

if [[ $# -ne 2 ]]; then
    exit 2
fi

LOGIN="$1"
CWD="$2"

validate_ident "$LOGIN" || exit 2

UID_VAL="$(get_user_uid "$LOGIN" || true)"
[[ -n "$UID_VAL" ]] || exit 3
[[ "$UID_VAL" -ge 1000 ]] || exit 7

USER_HOME="$(getent passwd "$LOGIN" | cut -d: -f6)"
[[ -n "$USER_HOME" && -d "$USER_HOME" ]] || exit 3

exec runuser -u "$LOGIN" -- /usr/bin/env -i \
    HOME="$USER_HOME" \
    USER="$LOGIN" \
    LOGNAME="$LOGIN" \
    PATH="/usr/local/bin:/usr/bin:/bin" \
    LANG="C.UTF-8" \
    /usr/bin/python3 /opt/opspanel/exec_worker.py "$CWD"
