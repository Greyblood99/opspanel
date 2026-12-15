#!/usr/bin/env bash
set -euo pipefail

# Création d'un compte Linux avec groupe autorisé et mot de passe via stdin (RG02, RG04, RG08)
source /opt/opspanel/_common.sh

if [[ $# -ne 2 ]]; then
    exit 2
fi

LOGIN="$1"
GROUPE="$2"

validate_ident "$LOGIN" || exit 2
validate_ident "$GROUPE" || exit 5
is_protected_user "$LOGIN" && exit 7

if id "$LOGIN" >/dev/null 2>&1; then
    exit 3
fi

is_allowed_group "$GROUPE" || exit 5
GID_VAL="$(get_group_gid "$GROUPE" || true)"
if [[ -z "$GID_VAL" || "$GID_VAL" -lt 1000 ]]; then
    exit 5
fi

IFS= read -r PASSWORD || true
if [[ -z "$PASSWORD" || ${#PASSWORD} -lt 10 || ${#PASSWORD} -gt 128 ]]; then
    exit 4
fi

useradd -m -s /bin/bash -g "$GROUPE" "$LOGIN"
printf '%s:%s\n' "$LOGIN" "$PASSWORD" | chpasswd

# Vérification post-création
NEW_UID="$(get_user_uid "$LOGIN" || true)"
if [[ -z "$NEW_UID" || "$NEW_UID" -lt 1000 ]]; then
    exit 9
fi
[[ "$(id -gn "$LOGIN")" == "$GROUPE" ]] || exit 9

echo "OK"
