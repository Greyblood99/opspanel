#!/usr/bin/env bash
set -euo pipefail

# Script de déploiement système d'OpsPanel (à exécuter en root sur SRV-OPS01)
if [[ "${EUID}" -ne 0 ]]; then
    echo "Ce script doit être exécuté en root." >&2
    exit 1
fi

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# 1. Installation des scripts d'encadrement dans /opt/opspanel (possédés par root, non modifiables par www-data)
install -d -o root -g root -m 0755 /opt/opspanel
install -o root -g root -m 0644 "$REPO_DIR/deploy/opt-opspanel/_common.sh" /opt/opspanel/_common.sh
for script in create_user.sh reset_password.sh delete_user.sh create_group.sh add_to_group.sh set_primary_group.sh kill_process.sh auth_linux.sh exec_user.sh fs_action.sh; do
    install -o root -g root -m 0750 "$REPO_DIR/deploy/opt-opspanel/$script" "/opt/opspanel/$script"
done
for py in exec_worker.py fs_worker.py; do
    install -o root -g root -m 0755 "$REPO_DIR/deploy/opt-opspanel/$py" "/opt/opspanel/$py"
done

# 2. Registres /etc/opspanel (possédés par root, lecture seule pour www-data)
install -d -o root -g root -m 0755 /etc/opspanel
for cfg in groups.allowed protected_users protected_services; do
    if [[ ! -f "/etc/opspanel/$cfg" ]]; then
        install -o root -g root -m 0644 "$REPO_DIR/deploy/etc-opspanel/$cfg" "/etc/opspanel/$cfg"
    fi
done

# 3. Configuration sudoers nominative
install -o root -g root -m 0440 "$REPO_DIR/deploy/sudoers/opspanel" /etc/sudoers.d/opspanel
visudo -cf /etc/sudoers.d/opspanel

# 4. Override systemd Apache pour la lecture de /proc (F3)
if command -v systemctl >/dev/null 2>&1; then
    install -d -o root -g root -m 0755 /etc/systemd/system/apache2.service.d
    install -o root -g root -m 0644 "$REPO_DIR/deploy/systemd/apache2-opspanel.conf" /etc/systemd/system/apache2.service.d/opspanel.conf
    systemctl daemon-reload
    systemctl restart apache2
fi

echo "Installation système terminée."
echo "Vérifier ensuite : base MariaDB (sql/schema.sql, roles.sql, droits.sql), config/database.php et VirtualHost Apache."
