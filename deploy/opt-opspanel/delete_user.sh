#!/usr/bin/env bash
set -euo pipefail

# Suppression d'un compte Linux non système (et de son dossier personnel)
source /opt/opspanel/_common.sh

if [[ $# -ne 1 ]]; then
    exit 2
fi

LOGIN="$1"
validate_ident "$LOGIN" || exit 2

UID_VAL="$(get_user_uid "$LOGIN" || true)"
[[ -n "$UID_VAL" ]] || exit 3
[[ "$UID_VAL" -ge 1000 ]] || exit 7
is_protected_user "$LOGIN" && exit 8

if ! userdel -r "$LOGIN" >/dev/null 2>&1; then
    exit 9
fi

echo "OK"
