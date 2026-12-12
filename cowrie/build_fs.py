import os
import pickle
import stat
import sys
import time
from importlib.resources import files

NAME, TYPE, UID, GID, SIZE, MODE, CTIME, CONTENTS, TARGET, REALFILE = range(10)
T_DIR, T_FILE = 1, 2


def child(node, name):
    return next((c for c in node[CONTENTS] if c[NAME] == name), None)


def add_tree(root, src, now):
    for dirpath, _dirs, names in os.walk(src):
        rel = os.path.relpath(dirpath, src).replace(os.sep, "/")
        node = root
        for part in [p for p in rel.split("/") if p not in ("", ".")]:
            nxt = child(node, part)
            if nxt is None:
                nxt = [part, T_DIR, 0, 0, 4096, stat.S_IFDIR | 0o755, now, [], None, None]
                node[CONTENTS].append(nxt)
            if nxt[TYPE] != T_DIR:
                raise SystemExit(f"{rel}: {part} не каталог")
            node = nxt
        for name in sorted(names):
            with open(os.path.join(dirpath, name), "rb") as f:
                data = f.read().replace(b"\r\n", b"\n")
            mode = 0o755 if name.endswith(".sh") else 0o600 if name in (".env", "backup.conf") else 0o644
            old = child(node, name)
            if old is not None:
                node[CONTENTS].remove(old)
            node[CONTENTS].append(
                [name, T_FILE, 0, 0, len(data), stat.S_IFREG | mode, now, data, None, None]
            )


def main(src, dst, base=None):
    if base:
        raw = open(base, "rb").read()
    else:
        sys.path.insert(0, "/cowrie/cowrie-git/src")
        raw = (files("cowrie.data") / "fs.pickle").read_bytes()
    root = pickle.loads(raw)
    add_tree(root, src, time.time() - 40 * 86400)
    with open(dst, "wb") as f:
        pickle.dump(root, f)
    os.chmod(dst, 0o644)
    print(f"OK: {dst}")


if __name__ == "__main__":
    main(*sys.argv[1:])
