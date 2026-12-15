#!/usr/bin/env bash
set -euo pipefail

# Changement du groupe principal d'un utilisateur Linux
source /opt/opspanel/_common.sh

if [[ $# -ne 2 ]]; then
    exit 2
fi

LOGIN="$1"
GROUPE="$2"

validate_ident "$LOGIN" || exit 2
validate_ident "$GROUPE" || exit 2

UID_VAL="$(get_user_uid "$LOGIN" || true)"
[[ -n "$UID_VAL" ]] || exit 3
[[ "$UID_VAL" -ge 1000 ]] || exit 7
is_protected_user "$LOGIN" && exit 7

GID_VAL="$(get_group_gid "$GROUPE" || true)"
[[ -n "$GID_VAL" ]] || exit 4
[[ "$GID_VAL" -ge 1000 ]] || exit 7
is_allowed_group "$GROUPE" || exit 7

usermod -g "$GROUPE" "$LOGIN"

# Vérification du résultat
[[ "$(id -gn "$LOGIN")" == "$GROUPE" ]] || exit 9

echo "OK"
