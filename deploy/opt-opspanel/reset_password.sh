#!/usr/bin/env bash
set -euo pipefail

# Réinitialisation de mot de passe Linux via stdin (RG04, RG08)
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

IFS= read -r PASSWORD || true
if [[ -z "$PASSWORD" || ${#PASSWORD} -lt 10 || ${#PASSWORD} -gt 128 ]]; then
    exit 4
fi

printf '%s:%s\n' "$LOGIN" "$PASSWORD" | chpasswd

echo "OK"
