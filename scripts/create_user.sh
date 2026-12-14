#!/bin/bash
set -euo pipefail

LOGIN="${1:-}"

# Le login doit respecter ce motif strict, sinon on refuse
if ! [[ "$LOGIN" =~ ^[a-z][a-z0-9_-]{2,31}$ ]]; then
    echo "LOGIN_INVALIDE"; exit 2
fi

# Refuse un compte déjà existant (donc aussi root, www-data...)
if getent passwd "$LOGIN" >/dev/null; then
    echo "EXISTE"; exit 3
fi

# Le mot de passe arrive par l'entrée standard, jamais en argument
IFS= read -r MDP || true
if [ -z "$MDP" ]; then
    echo "MDP_VIDE"; exit 4
fi

useradd -m -s /bin/bash -- "$LOGIN"
printf '%s:%s\n' "$LOGIN" "$MDP" | chpasswd
echo "OK"
