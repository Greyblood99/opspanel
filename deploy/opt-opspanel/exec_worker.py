#!/usr/bin/env python3
"""
Exécute une commande reçue sur stdin sous l'identité de l'utilisateur Linux courant (F5 / RG03).
La commande n'apparaît jamais en argument de ligne de commande.
"""

import json
import os
import subprocess
import sys

MAX_OUTPUT_BYTES = 32768
TIMEOUT_SECONDS = 10


def main() -> int:
    if os.geteuid() == 0:
        print(json.dumps({"error": "Exécution interdite en tant que root."}))
        return 7

    home = os.environ.get("HOME") or "/"
    req_cwd = sys.argv[1] if len(sys.argv) > 1 and sys.argv[1] else home
    cwd = req_cwd if os.path.isdir(req_cwd) else home

    command = sys.stdin.read()
    if not command.strip():
        print(json.dumps({"code": 0, "stdout": "", "stderr": "", "cwd": cwd, "truncated": False}))
        return 0

    r_pwd, w_pwd = os.pipe()
    os.set_inheritable(w_pwd, True)

    script = f"trap 'printf \"%s\" \"$PWD\" >&{w_pwd}' EXIT\n{command}\n"

    truncated = False
    try:
        proc = subprocess.Popen(
            ["/bin/bash", "--noprofile", "--norc"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=cwd,
            pass_fds=(w_pwd,),
        )
        os.close(w_pwd)
        w_pwd = -1

        try:
            out_b, err_b = proc.communicate(input=script.encode("utf-8", errors="replace"), timeout=TIMEOUT_SECONDS)
            rc = proc.returncode
        except subprocess.TimeoutExpired:
            proc.kill()
            out_b, err_b = proc.communicate()
            rc = 124
            err_b += f"\n[Temps d'exécution dépassé : limite {TIMEOUT_SECONDS} s]".encode("utf-8")

        new_cwd_bytes = b""
        while True:
            chunk = os.read(r_pwd, 4096)
            if not chunk:
                break
            new_cwd_bytes += chunk
        os.close(r_pwd)
        r_pwd = -1

        new_cwd = new_cwd_bytes.decode("utf-8", errors="replace").strip()
        if not new_cwd or not os.path.isdir(new_cwd):
            new_cwd = cwd

        if len(out_b) > MAX_OUTPUT_BYTES:
            out_b = out_b[:MAX_OUTPUT_BYTES]
            truncated = True
        if len(err_b) > MAX_OUTPUT_BYTES:
            err_b = err_b[:MAX_OUTPUT_BYTES]
            truncated = True

        print(json.dumps({
            "code": rc,
            "stdout": out_b.decode("utf-8", errors="replace"),
            "stderr": err_b.decode("utf-8", errors="replace"),
            "cwd": new_cwd,
            "truncated": truncated,
        }))
        return 0
    finally:
        if w_pwd != -1:
            os.close(w_pwd)
        if r_pwd != -1:
            os.close(r_pwd)


if __name__ == "__main__":
    sys.exit(main())
