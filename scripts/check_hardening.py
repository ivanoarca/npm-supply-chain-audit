#!/usr/bin/env python3
"""
check_hardening.py — Verifica configurazioni di hardening per progetto npm.

Controlli:
1. .npmrc ha ignore-scripts=true
2. .npmrc ha min-release-age impostato
3. package.json non usa caret/tilde liberalmente in dependencies critiche
4. lockfile presente
5. engines field in package.json (pin di Node version)
6. overrides field per dipendenze critiche
7. .gitignore contiene node_modules (sanity check)
8. Nessun script lifecycle sospetto in package.json (preinstall/postinstall custom)

Output: audit-output/hardening.json con check + severity + raccomandazione.

Uso:
    python3 scripts/check_hardening.py [--cwd PATH] [--output PATH]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

# Severity scale: HIGH = attacco previene direttamente, MEDIUM = aumenta rischio,
# LOW = best practice non critica.

CHECKS: list[dict] = []


def add_check(name: str, passed: bool, severity: str, message: str, fix: str = "") -> None:
    CHECKS.append({
        "name": name,
        "passed": passed,
        "severity": severity if not passed else "ok",
        "message": message,
        "fix": fix if not passed else "",
    })


def parse_npmrc(path: Path) -> dict[str, str]:
    """Parsing minimale di .npmrc (ignore commenti e righe vuote)."""
    config: dict[str, str] = {}
    if not path.exists():
        return config
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if "=" in line:
            key, value = line.split("=", 1)
            config[key.strip()] = value.strip().strip('"').strip("'")
    return config


def check_npmrc_ignore_scripts(cwd: Path) -> None:
    """ignore-scripts=true previene esecuzione di postinstall malevoli."""
    npmrc_local = parse_npmrc(cwd / ".npmrc")
    npmrc_home = parse_npmrc(Path.home() / ".npmrc")

    local_val = npmrc_local.get("ignore-scripts", "").lower()
    home_val = npmrc_home.get("ignore-scripts", "").lower()
    is_set = local_val == "true" or home_val == "true"

    add_check(
        name="npmrc.ignore-scripts",
        passed=is_set,
        severity="HIGH",
        message=(
            "ignore-scripts=true blocca l'esecuzione automatica degli script "
            "postinstall/preinstall, principale vettore di attacchi supply-chain "
            "(axios, Shai-Hulud, ecc.)."
        ),
        fix=(
            "Aggiungi 'ignore-scripts=true' a .npmrc del progetto o ~/.npmrc.\n"
            "Comando: npm config set ignore-scripts true"
        ),
    )


def check_npmrc_min_release_age(cwd: Path) -> None:
    """min-release-age impedisce di installare pacchetti pubblicati da poco."""
    npmrc_local = parse_npmrc(cwd / ".npmrc")
    npmrc_home = parse_npmrc(Path.home() / ".npmrc")

    val = npmrc_local.get("min-release-age") or npmrc_home.get("min-release-age", "")
    is_set = bool(val)

    add_check(
        name="npmrc.min-release-age",
        passed=is_set,
        severity="MEDIUM",
        message=(
            "min-release-age=7 (giorni) evita l'installazione di pacchetti "
            "pubblicati molto di recente, che potrebbero non essere ancora "
            "stati identificati come malevoli (la finestra dell'attacco axios "
            "fu di 3 ore)."
        ),
        fix="Aggiungi 'min-release-age=7' a .npmrc",
    )


def check_lockfile_present(cwd: Path) -> None:
    has_lock = any((cwd / name).exists() for name in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml"))
    add_check(
        name="lockfile.present",
        passed=has_lock,
        severity="HIGH",
        message=(
            "Lockfile assente: senza lockfile non c'è riproducibilità delle "
            "installazioni e diventa impossibile verificare cosa è stato "
            "effettivamente installato."
        ),
        fix="Esegui `npm install` per generare package-lock.json e committalo.",
    )


def check_package_json_pinning(cwd: Path) -> None:
    """Verifica se le dependencies usano caret/tilde liberalmente."""
    pkg_path = cwd / "package.json"
    if not pkg_path.exists():
        add_check("package.json.exists", False, "HIGH",
                  "package.json non trovato.", "Inizializza il progetto con `npm init`.")
        return

    try:
        pkg = json.loads(pkg_path.read_text())
    except json.JSONDecodeError as e:
        add_check("package.json.valid", False, "HIGH",
                  f"package.json non è JSON valido: {e}", "Sistema il file manualmente.")
        return

    deps = {}
    deps.update(pkg.get("dependencies", {}))
    deps.update(pkg.get("devDependencies", {}))

    if not deps:
        return

    flexible = [name for name, ver in deps.items() if isinstance(ver, str) and ver.startswith(("^", "~"))]
    pct = (len(flexible) / len(deps)) * 100 if deps else 0

    # Se più del 70% delle deps sono flessibili, segnala (default npm è ^, quindi
    # è normale averne tante; ma in setup hardenizzato si pinna almeno le critiche)
    too_flexible = pct > 70
    add_check(
        name="package.json.version-pinning",
        passed=not too_flexible,
        severity="MEDIUM",
        message=(
            f"Il {pct:.0f}% delle dipendenze usa caret (^) o tilde (~), che permette "
            f"auto-upgrade a minor/patch — vettore principale per attacchi che "
            f"compromettono nuove versioni di pacchetti già fidati."
        ),
        fix=(
            "Considera di pinnare a versione esatta le dipendenze critiche "
            "(rimuovi ^ e ~). Il lockfile aiuta, ma viene rigenerato a ogni install. "
            "In alternativa, usa il campo 'overrides' per fissare le versioni "
            "delle transitive critiche."
        ),
    )


def check_engines_field(cwd: Path) -> None:
    pkg_path = cwd / "package.json"
    if not pkg_path.exists():
        return
    try:
        pkg = json.loads(pkg_path.read_text())
    except json.JSONDecodeError:
        return

    has_engines = bool(pkg.get("engines", {}).get("node"))
    add_check(
        name="package.json.engines.node",
        passed=has_engines,
        severity="LOW",
        message=(
            "Campo 'engines.node' assente. Pinnare la versione di Node garantisce "
            "che build deterministiche girino sulla stessa runtime."
        ),
        fix='Aggiungi a package.json: "engines": { "node": ">=20.0.0" }',
    )


def check_overrides_field(cwd: Path) -> None:
    pkg_path = cwd / "package.json"
    if not pkg_path.exists():
        return
    try:
        pkg = json.loads(pkg_path.read_text())
    except json.JSONDecodeError:
        return

    has_overrides = bool(pkg.get("overrides") or pkg.get("resolutions") or pkg.get("pnpm", {}).get("overrides"))
    add_check(
        name="package.json.overrides",
        passed=has_overrides,
        severity="LOW",
        message=(
            "Nessun campo 'overrides' (npm/pnpm) o 'resolutions' (yarn). "
            "Questi campi sono l'unico modo per forzare versioni di dipendenze "
            "transitive — utili per neutralizzare velocemente un compromesso senza "
            "aspettare che le dipendenze dirette aggiornino."
        ),
        fix=(
            'Esempio (npm): "overrides": { "axios": "1.14.0" }\n'
            "Da popolare quando serve, non sempre."
        ),
    )


def check_gitignore_node_modules(cwd: Path) -> None:
    gitignore = cwd / ".gitignore"
    if not gitignore.exists():
        add_check("gitignore.exists", False, "MEDIUM",
                  ".gitignore mancante: rischio di committare node_modules o file sensibili.",
                  "Crea .gitignore e includi almeno: node_modules/, .env, *.log")
        return

    content = gitignore.read_text()
    has_node_modules = bool(re.search(r"^/?node_modules/?", content, re.MULTILINE))
    add_check(
        name="gitignore.node_modules",
        passed=has_node_modules,
        severity="LOW",
        message=".gitignore non esclude node_modules — rischio di committare dipendenze.",
        fix="Aggiungi 'node_modules/' a .gitignore.",
    )


def check_lifecycle_scripts(cwd: Path) -> None:
    """Verifica che package.json non abbia script lifecycle sospetti."""
    pkg_path = cwd / "package.json"
    if not pkg_path.exists():
        return
    try:
        pkg = json.loads(pkg_path.read_text())
    except json.JSONDecodeError:
        return

    scripts = pkg.get("scripts", {}) or {}
    suspicious = {}
    suspicious_lifecycle = ("preinstall", "install", "postinstall", "prepare", "prepublish")
    for hook in suspicious_lifecycle:
        cmd = scripts.get(hook)
        if cmd:
            # Pattern di comando potenzialmente pericoloso
            danger = any(p in cmd.lower() for p in ("curl ", "wget ", "| sh", "| bash", "eval ", "base64", "node -e"))
            if danger:
                suspicious[hook] = cmd

    add_check(
        name="package.json.lifecycle-scripts",
        passed=not suspicious,
        severity="HIGH" if suspicious else "ok",
        message=(
            f"Script lifecycle sospetti rilevati: {list(suspicious.keys())}. "
            "Comandi che includono curl, wget, eval, o pipe a shell durante "
            "install sono il pattern classico di payload malevoli."
            if suspicious
            else "Nessun script lifecycle con pattern sospetti."
        ),
        fix=(
            "Verifica manualmente questi script. Se non li hai messi tu, "
            "il package.json potrebbe essere stato manomesso."
            if suspicious
            else ""
        ),
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Hardening check per progetto npm")
    parser.add_argument("--cwd", type=Path, default=Path.cwd())
    parser.add_argument("--output", type=Path, default=Path("audit-output/hardening.json"))
    args = parser.parse_args()

    cwd = args.cwd

    check_npmrc_ignore_scripts(cwd)
    check_npmrc_min_release_age(cwd)
    check_lockfile_present(cwd)
    check_package_json_pinning(cwd)
    check_engines_field(cwd)
    check_overrides_field(cwd)
    check_gitignore_node_modules(cwd)
    check_lifecycle_scripts(cwd)

    summary = {
        "total": len(CHECKS),
        "passed": sum(1 for c in CHECKS if c["passed"]),
        "failed_high": sum(1 for c in CHECKS if not c["passed"] and c["severity"] == "HIGH"),
        "failed_medium": sum(1 for c in CHECKS if not c["passed"] and c["severity"] == "MEDIUM"),
        "failed_low": sum(1 for c in CHECKS if not c["passed"] and c["severity"] == "LOW"),
    }

    output = {"summary": summary, "checks": CHECKS}

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(output, indent=2, ensure_ascii=False))
    print(f"[check_hardening.py] {summary['passed']}/{summary['total']} check OK")
    print(f"[check_hardening.py] Failed: HIGH={summary['failed_high']} MEDIUM={summary['failed_medium']} LOW={summary['failed_low']}")
    print(f"[check_hardening.py] Output: {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
