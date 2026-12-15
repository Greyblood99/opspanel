#!/usr/bin/env bash
set -euo pipefail

# Vérification réelle du mot de passe Linux via PAM (sans pam_rootok, mot de passe sur stdin)
source /opt/opspanel/_common.sh

if [[ $# -ne 1 ]]; then
    exit 2
fi

LOGIN="$1"
validate_ident "$LOGIN" || exit 2

UID_VAL="$(get_user_uid "$LOGIN" || true)"
[[ -n "$UID_VAL" ]] || exit 3
[[ "$UID_VAL" -ge 1000 ]] || exit 7

IFS= read -r PASSWORD || true
if [[ -z "$PASSWORD" || ${#PASSWORD} -gt 256 ]]; then
    exit 4
fi

# On exécute su sous l'identité nobody pour que pam_rootok ne court-circuite pas la vérification PAM
if printf '%s\n' "$PASSWORD" | runuser -u nobody -- /usr/bin/python3 -c '
import os, pty, select, sys, time

user = sys.argv[1]
pw = sys.stdin.readline().rstrip("\r\n")
if not pw:
    sys.exit(4)

pid, fd = pty.fork()
if pid == 0:
    os.execve("/bin/su", ["/bin/su", "-s", "/bin/sh", user, "-c", "/bin/true"], {"PATH": "/bin:/usr/bin", "LC_ALL": "C"})

sent = False
deadline = time.monotonic() + 8.0
buf = b""
try:
    while time.monotonic() < deadline:
        r, _, _ = select.select([fd], [], [], 0.5)
        if not r:
            continue
        try:
            chunk = os.read(fd, 1024)
        except OSError:
            break
        if not chunk:
            break
        buf += chunk
        if not sent and (b"Password:" in buf or b"password:" in buf):
            os.write(fd, (pw + "\n").encode("utf-8"))
            sent = True
finally:
    try:
        os.close(fd)
    except OSError:
        pass

_, status = os.waitpid(pid, 0)
rc = os.waitstatus_to_exitcode(status) if hasattr(os, "waitstatus_to_exitcode") else (status >> 8)
sys.exit(0 if rc == 0 else 1)
' "$LOGIN"; then
    echo "OK"
    exit 0
fi

exit 1
