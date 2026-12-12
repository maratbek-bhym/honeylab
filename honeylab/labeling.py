from __future__ import annotations

import csv
import random
from pathlib import Path
from typing import Any

from sqlalchemy import Engine, select

from honeylab import SEED, db
from honeylab.attack import save_result, session_techniques, techniques

FIELDS = ["session_id", "commands", "techniques", "comment"]


def sample(engine: Engine, folder: Path, n: int = 100) -> int:
    targets = [folder / "annotator_A.csv", folder / "annotator_B.csv"]
    if any(p.exists() for p in targets):
        raise SystemExit(f"В {folder} уже есть файлы разметки; удалите их сами, если не нужны")
    c = db.commands
    scripts: dict[str, list[str]] = {}
    with engine.connect() as conn:
        for sid, norm in conn.execute(
            select(c.c.session_id, c.c.normalized).order_by(c.c.session_id, c.c.seq)
        ):
            scripts.setdefault(sid, []).append(norm)
    ids = sorted(scripts)
    chosen = random.Random(SEED).sample(ids, min(n, len(ids)))
    folder.mkdir(parents=True, exist_ok=True)
    for path in targets:
        _write(path, [
            {"session_id": s, "commands": "\n".join(scripts[s]), "techniques": "", "comment": ""}
            for s in chosen
        ])
    return len(chosen)


def _write(path: Path, rows: list[dict[str, str]]) -> None:
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, FIELDS)
        writer.writeheader()
        writer.writerows(rows)


def read(path: Path) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    with path.open(encoding="utf-8-sig", newline="") as f:
        head = f.readline()
        f.seek(0)
        delimiter = ";" if head.count(";") > head.count(",") else ","
        for number, row in enumerate(csv.DictReader(f, delimiter=delimiter), start=1):
            cell = row["techniques"].strip()
            if not cell or "?" in cell:
                raise SystemExit(f"{path.name}, запись {number}: не размечено ({cell or 'пусто'})")
            labels = (
                set() if cell == "-"
                else {t.strip().upper() for t in cell.replace(",", ";").split(";") if t.strip()}
            )
            unknown = labels - set(techniques())
            if unknown:
                raise SystemExit(f"{path.name}, запись {number}: нет техник {sorted(unknown)}")
            out[row["session_id"]] = labels
    return out


def merge(folder: Path) -> tuple[int, int]:
    target = folder / "gold.csv"
    if target.exists():
        raise SystemExit(f"{target} уже существует")
    a, b = read(folder / "annotator_A.csv"), read(folder / "annotator_B.csv")
    with (folder / "annotator_A.csv").open(encoding="utf-8-sig", newline="") as f:
        head = f.readline()
        f.seek(0)
        delimiter = ";" if head.count(";") > head.count(",") else ","
        scripts = {r["session_id"]: r["commands"] for r in csv.DictReader(f, delimiter=delimiter)}
    rows, agreed = [], 0
    for sid in a:
        same = a[sid] == b[sid]
        agreed += same
        rows.append({
            "session_id": sid, "commands": scripts[sid],
            "techniques": (";".join(sorted(a[sid])) or "-") if same else "?",
            "comment": "" if same else
            f"A: {';'.join(sorted(a[sid])) or '-'} | B: {';'.join(sorted(b[sid])) or '-'}",
        })
    _write(target, rows)
    return agreed, len(rows) - agreed


def kappa(a: list[bool], b: list[bool]) -> float | None:
    n = len(a)
    observed = sum(x == y for x, y in zip(a, b, strict=True)) / n
    pa, pb = sum(a) / n, sum(b) / n
    expected = pa * pb + (1 - pa) * (1 - pb)
    return None if expected == 1 else (observed - expected) / (1 - expected)


def agreement(a: dict[str, set[str]], b: dict[str, set[str]]) -> dict[str, Any]:
    if set(a) != set(b):
        raise SystemExit("В файлах разметчиков разные сессии")
    ids = sorted(a)
    used = sorted(set().union(*a.values(), *b.values()))
    per, all_a, all_b = {}, [], []
    for tech in used:
        va, vb = [tech in a[s] for s in ids], [tech in b[s] for s in ids]
        per[tech] = kappa(va, vb)
        all_a += va
        all_b += vb
    defined = [k for k in per.values() if k is not None]
    return {
        "n_sessions": len(ids),
        "exact_match": sum(a[s] == b[s] for s in ids) / len(ids),
        "kappa_pooled": kappa(all_a, all_b) if all_a else None,
        "kappa_macro": sum(defined) / len(defined) if defined else None,
        "kappa_by_technique": per,
    }


def quality(gold: dict[str, set[str]], auto: dict[str, set[str]]) -> dict[str, Any]:
    missing = set(gold) - set(auto)
    if missing:
        raise SystemExit(f"Нет в базе размеченных сессий: {len(missing)}")
    used = sorted(set().union(*gold.values(), *(auto[s] for s in gold)))
    per, tp_all, fp_all, fn_all = {}, 0, 0, 0
    for tech in used:
        tp = sum(tech in gold[s] and tech in auto[s] for s in gold)
        fp = sum(tech not in gold[s] and tech in auto[s] for s in gold)
        fn = sum(tech in gold[s] and tech not in auto[s] for s in gold)
        per[tech] = {"support": tp + fn, **_prf(tp, fp, fn)}
        tp_all, fp_all, fn_all = tp_all + tp, fp_all + fp, fn_all + fn
    return {"micro": _prf(tp_all, fp_all, fn_all), "by_technique": per}


def _prf(tp: int, fp: int, fn: int) -> dict[str, float | None]:
    p = tp / (tp + fp) if tp + fp else None
    r = tp / (tp + fn) if tp + fn else None
    f1 = 2 * tp / (2 * tp + fp + fn) if tp + fp + fn else None
    return {"precision": p, "recall": r, "f1": f1}


def evaluate(engine: Engine, folder: Path) -> dict[str, Any]:
    result: dict[str, Any] = {
        "agreement": agreement(read(folder / "annotator_A.csv"), read(folder / "annotator_B.csv"))
    }
    if (folder / "gold.csv").exists():
        result["quality"] = quality(read(folder / "gold.csv"), session_techniques(engine))
    save_result(engine, "labeling", result)
    return result
