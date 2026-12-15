#!/usr/bin/env python3
"""
Opérations du gestionnaire de fichiers F4 exécutées sous l'identité du compte Linux authentifié.
Le noyau Linux applique les permissions ; ce script vérifie uniquement le confinement dans base_dir
(protection contre la traversée de répertoire, y compris via liens symboliques).
"""

from datetime import datetime
import grp
import json
import os
import pwd
import shutil
import stat
import sys
import tempfile

MAX_TEXT_SIZE = 524288  # 512 Kio


def respond(ok: bool, **kwargs) -> int:
    payload = {"ok": ok}
    payload.update(kwargs)
    print(json.dumps(payload, ensure_ascii=False))
    return 0 if ok else 1


def resolve_base(base_raw: str) -> str:
    if not base_raw or not os.path.isabs(base_raw):
        raise ValueError("Dossier racine invalide.")
    real_base = os.path.realpath(base_raw)
    if not os.path.isdir(real_base):
        raise FileNotFoundError("Dossier racine introuvable.")
    return real_base


def is_within(real_base: str, real_path: str) -> bool:
    return os.path.commonpath([real_base, real_path]) == real_base


def resolve_existing(real_base: str, rel_or_path: str) -> tuple[str, str]:
    """Résout un chemin relatif à base_dir (ou absolu) et vérifie qu'il reste dans real_base (liens inclus)."""
    if "\x00" in rel_or_path:
        raise PermissionError("Chemin invalide (caractère nul).")
    rel = rel_or_path.lstrip("/") if not os.path.isabs(rel_or_path) else rel_or_path
    candidate = os.path.join(real_base, rel) if not os.path.isabs(rel_or_path) else rel_or_path
    real_target = os.path.realpath(candidate)
    if not is_within(real_base, real_target):
        raise PermissionError("Hors périmètre autorisé (traversée de répertoire refusée).")
    rel_clean = os.path.relpath(real_target, real_base)
    if rel_clean == ".":
        rel_clean = ""
    return real_target, rel_clean


def resolve_new_child(real_base: str, parent_rel: str, name: str) -> tuple[str, str]:
    """Résout la création d'une entrée dans parent_rel/name en bloquant traversal et liens sortants."""
    if not name or name in (".", "..") or "/" in name or "\\" in name or "\x00" in name:
        raise ValueError("Nom invalide.")
    real_parent, clean_parent = resolve_existing(real_base, parent_rel)
    if not os.path.isdir(real_parent):
        raise NotADirectoryError("Le dossier parent n'est pas un répertoire.")
    candidate = os.path.join(real_parent, name)
    if os.path.islink(candidate):
        real_link = os.path.realpath(candidate)
        if not is_within(real_base, real_link):
            raise PermissionError("Lien symbolique sortant du périmètre refusé.")
    real_target = os.path.realpath(candidate)
    if not is_within(real_base, real_target):
        raise PermissionError("Hors périmètre autorisé.")
    rel_clean = os.path.join(clean_parent, name) if clean_parent else name
    return real_target, rel_clean


def format_size(size: int) -> str:
    val = float(size)
    for unit in ("o", "Kio", "Mio", "Gio"):
        if val < 1024.0 or unit == "Gio":
            return f"{int(val)} o" if unit == "o" else f"{val:.1f} {unit}"
        val /= 1024.0
    return f"{size} o"


def op_list(real_base: str, rel: str) -> int:
    real_dir, clean_rel = resolve_existing(real_base, rel)
    if not os.path.isdir(real_dir):
        return respond(False, error="Ce chemin n'est pas un dossier.", code="NOT_DIR")

    names = sorted(os.listdir(real_dir), key=lambda n: (not os.path.isdir(os.path.join(real_dir, n)), n.lower()))
    entries = []
    for name in names:
        full = os.path.join(real_dir, name)
        st = os.lstat(full)
        is_link = stat.S_ISLNK(st.st_mode)
        if stat.S_ISDIR(st.st_mode):
            etype = "dir"
        elif is_link:
            etype = "link"
        elif stat.S_ISREG(st.st_mode):
            etype = "file"
        else:
            etype = "other"

        try:
            owner = pwd.getpwuid(st.st_uid).pw_name
        except KeyError:
            owner = str(st.st_uid)
        try:
            group = grp.getgrgid(st.st_gid).gr_name
        except KeyError:
            group = str(st.st_gid)

        entries.append({
            "name": name,
            "rel": (clean_rel + "/" + name) if clean_rel else name,
            "type": etype,
            "size": st.st_size,
            "size_human": "-" if etype == "dir" else format_size(st.st_size),
            "mtime": datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
            "owner": owner,
            "group": group,
            "perms": stat.filemode(st.st_mode),
        })

    return respond(True, rel=clean_rel, base=real_base, entries=entries)


def op_read(real_base: str, rel: str) -> int:
    real_file, clean_rel = resolve_existing(real_base, rel)
    if not os.path.isfile(real_file):
        return respond(False, error="Fichier introuvable ou non régulier.", code="NOT_FILE")

    st = os.stat(real_file)
    if st.st_size > MAX_TEXT_SIZE:
        return respond(False, error=f"Fichier trop volumineux (max {MAX_TEXT_SIZE} octets).", code="TOO_LARGE")

    with open(real_file, "rb") as f:
        raw = f.read(MAX_TEXT_SIZE + 1)

    if len(raw) > MAX_TEXT_SIZE:
        return respond(False, error=f"Fichier trop volumineux (max {MAX_TEXT_SIZE} octets).", code="TOO_LARGE")
    if b"\x00" in raw:
        return respond(False, error="Fichier non-texte (binaire) refusé.", code="BINARY_FILE")

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return respond(False, error="Fichier non-texte (encodage UTF-8 invalide) refusé.", code="BINARY_FILE")

    return respond(True, rel=clean_rel, content=text, size=len(raw))


def op_mkdir(real_base: str, parent_rel: str, name: str) -> int:
    real_target, clean_rel = resolve_new_child(real_base, parent_rel, name)
    os.mkdir(real_target)
    return respond(True, rel=clean_rel)


def op_touch(real_base: str, parent_rel: str, name: str) -> int:
    real_target, clean_rel = resolve_new_child(real_base, parent_rel, name)
    fd = os.open(real_target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
    os.close(fd)
    return respond(True, rel=clean_rel)


def op_write(real_base: str, rel: str) -> int:
    real_target, clean_rel = resolve_existing(real_base, rel)
    if not os.path.isfile(real_target):
        return respond(False, error="Fichier introuvable ou non régulier.", code="NOT_FILE")

    raw = sys.stdin.buffer.read(MAX_TEXT_SIZE + 1)
    if len(raw) > MAX_TEXT_SIZE:
        return respond(False, error=f"Contenu trop volumineux (max {MAX_TEXT_SIZE} octets).", code="TOO_LARGE")
    if b"\x00" in raw:
        return respond(False, error="Contenu binaire (octet nul) refusé.", code="BINARY_FILE")
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError:
        return respond(False, error="Encodage UTF-8 invalide refusé.", code="BINARY_FILE")

    st = os.stat(real_target)
    parent_dir = os.path.dirname(real_target)
    fd, tmp_path = tempfile.mkstemp(prefix=".opspanel_tmp_", dir=parent_dir)
    try:
        with os.fdopen(fd, "wb") as tmp_f:
            tmp_f.write(raw)
            tmp_f.flush()
            os.fsync(tmp_f.fileno())
        os.chmod(tmp_path, stat.S_IMODE(st.st_mode))
        os.replace(tmp_path, real_target)
    except Exception:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise

    return respond(True, rel=clean_rel, size=len(raw))


def op_rename(real_base: str, src_rel: str, dst_parent_rel: str, dst_name: str) -> int:
    real_src, clean_src = resolve_existing(real_base, src_rel)
    if clean_src == "":
        return respond(False, error="Impossible de renommer la racine.", code="FORBIDDEN")
    real_dst, clean_dst = resolve_new_child(real_base, dst_parent_rel, dst_name)
    if os.path.exists(real_dst):
        return respond(False, error="La destination existe déjà.", code="EXISTS")
    os.replace(real_src, real_dst)
    return respond(True, src=clean_src, dst=clean_dst)


def op_delete(real_base: str, rel: str, recursive: bool) -> int:
    real_target, clean_rel = resolve_existing(real_base, rel)
    if clean_rel == "":
        return respond(False, error="Impossible de supprimer la racine.", code="FORBIDDEN")

    candidate = os.path.join(real_base, rel.lstrip("/")) if not os.path.isabs(rel) else rel
    if os.path.islink(candidate):
        os.unlink(candidate)
        return respond(True, rel=clean_rel)

    if os.path.isdir(real_target):
        if recursive:
            shutil.rmtree(real_target)
        else:
            os.rmdir(real_target)
    else:
        os.unlink(real_target)
    return respond(True, rel=clean_rel)


def main() -> int:
    if os.geteuid() == 0:
        return respond(False, error="Exécution interdite en tant que root.", code="FORBIDDEN")

    if len(sys.argv) < 3:
        return respond(False, error="Arguments insuffisants.", code="BAD_ARGS")

    op = sys.argv[1]
    base_raw = sys.argv[2]

    try:
        real_base = resolve_base(base_raw)
        if op == "list":
            return op_list(real_base, sys.argv[3] if len(sys.argv) > 3 else "")
        if op == "read":
            return op_read(real_base, sys.argv[3])
        if op == "mkdir":
            return op_mkdir(real_base, sys.argv[3], sys.argv[4])
        if op == "touch":
            return op_touch(real_base, sys.argv[3], sys.argv[4])
        if op == "write":
            return op_write(real_base, sys.argv[3])
        if op == "rename":
            return op_rename(real_base, sys.argv[3], sys.argv[4], sys.argv[5])
        if op == "delete":
            return op_delete(real_base, sys.argv[3], False)
        if op == "delete_rec":
            return op_delete(real_base, sys.argv[3], True)
        return respond(False, error="Opération inconnue.", code="BAD_OP")
    except PermissionError as e:
        return respond(False, error=f"Accès refusé par le système : {e}", code="EACCES")
    except FileNotFoundError as e:
        return respond(False, error=f"Élément introuvable : {e}", code="ENOENT")
    except FileExistsError:
        return respond(False, error="Un élément portant ce nom existe déjà.", code="EEXIST")
    except OSError as e:
        return respond(False, error=f"Erreur système : {e.strerror or e}", code="OS_ERR")
    except ValueError as e:
        return respond(False, error=str(e), code="BAD_ARGS")


if __name__ == "__main__":
    sys.exit(main())
