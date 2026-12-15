# Fonctions communes de validation — possédé par root:root (0644), non modifiable par www-data

ALLOWED_GROUPS_FILE="/etc/opspanel/groups.allowed"
PROTECTED_USERS_FILE="/etc/opspanel/protected_users"
PROTECTED_SERVICES_FILE="/etc/opspanel/protected_services"

validate_ident() {
    local val="$1"
    [[ "$val" =~ ^[a-z][a-z0-9_-]{2,31}$ ]]
}

is_protected_user() {
    local login="$1"
    case "$login" in
        root|www-data|daemon|bin|sys|sync|games|man|lp|mail|news|uucp|proxy|backup|list|irc|_apt|nobody|systemd-*|mysql|mariadb|sshd|paie|opspanel)
            return 0
            ;;
    esac
    if [[ -r "$PROTECTED_USERS_FILE" ]] && grep -Fxq -- "$login" "$PROTECTED_USERS_FILE"; then
        return 0
    fi
    return 1
}

is_allowed_group() {
    local grp="$1"
    [[ -r "$ALLOWED_GROUPS_FILE" ]] && grep -Fxq -- "$grp" "$ALLOWED_GROUPS_FILE"
}

get_user_uid() {
    id -u "$1" 2>/dev/null
}

get_group_gid() {
    getent group "$1" | cut -d: -f3
}
