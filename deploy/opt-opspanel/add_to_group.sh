#!/usr/bin/env bash
set -euo pipefail

# Ajout d'un utilisateur Linux à un groupe secondaire autorisé
source /opt/opspanel/_common.sh

if [[ $# -ne 2 ]]; then
    exit 2
fi

LOGIN="$1"
GROUPE="$2"

validate_ident "$LOGIN" || exit 2
validate_ident "$GROUPE" || exit 5

UID_VAL="$(get_user_uid "$LOGIN" || true)"
[[ -n "$UID_VAL" ]] || exit 3
[[ "$UID_VAL" -ge 1000 ]] || exit 7
is_protected_user "$LOGIN" && exit 8

GID_VAL="$(get_group_gid "$GROUPE" || true)"
[[ -n "$GID_VAL" ]] || exit 4
[[ "$GID_VAL" -ge 1000 ]] || exit 5
is_allowed_group "$GROUPE" || exit 5

if id -nG "$LOGIN" | tr ' ' '\n' | grep -Fxq -- "$GROUPE"; then
    exit 10
fi

usermod -aG "$GROUPE" "$LOGIN"

# Vérification du résultat
if ! id -nG "$LOGIN" | tr ' ' '\n' | grep -Fxq -- "$GROUPE"; then
    exit 9
fi

echo "OK"
