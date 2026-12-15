#!/usr/bin/env bash
set -euo pipefail

# Création d'un groupe Linux et inscription dans la liste blanche OpsPanel
source /opt/opspanel/_common.sh

if [[ $# -ne 1 ]]; then
    exit 2
fi

GROUPE="$1"
validate_ident "$GROUPE" || exit 2

if getent group "$GROUPE" >/dev/null 2>&1; then
    EXISTING_GID="$(get_group_gid "$GROUPE" || true)"
    if [[ -n "$EXISTING_GID" && "$EXISTING_GID" -lt 1000 ]]; then
        exit 7
    fi
    exit 3
fi

groupadd "$GROUPE"

NEW_GID="$(get_group_gid "$GROUPE" || true)"
if [[ -z "$NEW_GID" || "$NEW_GID" -lt 1000 ]]; then
    exit 7
fi

mkdir -p "$(dirname "$ALLOWED_GROUPS_FILE")"
if ! grep -Fxq -- "$GROUPE" "$ALLOWED_GROUPS_FILE" 2>/dev/null; then
    printf '%s\n' "$GROUPE" >> "$ALLOWED_GROUPS_FILE" || exit 6
    chmod 0644 "$ALLOWED_GROUPS_FILE" || exit 6
fi

echo "OK"
