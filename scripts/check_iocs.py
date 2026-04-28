#!/usr/bin/env python3
"""
check_iocs.py — Confronta il lockfile e la cache npm contro lista IOC nota.

Legge references/recent_iocs.json (lista di pacchetti+versioni compromessi
da campagne note) e cerca match in:
1. package-lock.json / yarn.lock / pnpm-lock.yaml della directory corrente
2. ~/.npm/_cacache (cache locale di pacchetti scaricati, anche se non installati)

Output: audit-output/ioc-matches.json

Uso:
    python3 scripts/check_iocs.py [--iocs PATH] [--output PATH]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SKILL_DIR = Path(__file__).resolve().parent.parent
DEFAULT_IOC_FILE = SKILL_DIR / "references" / "recent_iocs.json"


def load_iocs(path: Path) -> list[dict]:
    data = json.loads(path.read_text())
    return data.get("compromised_packages", [])


def search_in_lockfile(lockfile: Path, ioc_name: str, ioc_versions: list[str]) -> list[dict]:
    """Cerca name@version nel testo del lockfile. Lockfile-format-agnostic."""
    text = lockfile.read_text()
    matches: list[dict] = []

    for version in ioc_versions:
        # Pattern robusti per i 3 formati di lockfile
        # package-lock.json: "axios": { ... "version": "1.14.1" ... }
        # yarn.lock: axios@^1.14.1, axios@1.14.1: ... version "1.14.1"
        # pnpm-lock.yaml: /axios/1.14.1: ... oppure axios@1.14.1
        patterns = [
            # package-lock.json: name come chiave, version come valore vicino
            rf'"{re.escape(ioc_name)}"\s*:\s*\{{[^}}]*"version"\s*:\s*"{re.escape(version)}"',
            # yarn.lock entry header
            rf'"?{re.escape(ioc_name)}@[^"\n,]*",?\s*\n[^\n]*\n\s*version\s+"{re.escape(version)}"',
            # pnpm-lock.yaml
            rf'/{re.escape(ioc_name)}/{re.escape(version)}[:(]',
            # Fallback generico: version dichiarata adiacente al nome
            rf'{re.escape(ioc_name)}.{{0,200}}"version":\s*"{re.escape(version)}"',
        ]
        for pattern in patterns:
            if re.search(pattern, text, re.DOTALL):
                matches.append({"version": version, "method": "lockfile"})
                break  # Una conferma basta per questa versione

    return matches


def search_in_npm_cache(cache_dir: Path, ioc_name: str, ioc_versions: list[str]) -> list[dict]:
    """
    Cerca pacchetti compromessi nella cache npm locale.
    Anche se sono stati disinstallati, il tarball potrebbe essere ancora qui
    e aver eseguito postinstall durante un install precedente.
    """
    if not cache_dir.exists():
        return []

    matches: list[dict] = []
    # La cache npm tiene file tipo content-v2/sha512/.../...tgz
    # Per cercare un pacchetto specifico, controlliamo l'index (cache-v9)
    index_dir = cache_dir / "_cacache" / "index-v5"
    if not index_dir.exists():
        return []

    # Gli index file contengono righe JSON con "key": "make-fetch-happen:request-cache:<url>"
    # dove l'URL include il nome del tarball
    for index_file in index_dir.rglob("*"):
        if not index_file.is_file():
            continue
        try:
            content = index_file.read_text(errors="ignore")
        except OSError:
            continue
        for version in ioc_versions:
            # Pattern del tarball npm: nome-versione.tgz, con nome scoped che diventa @scope%2fname
            tarball_patterns = [
                f"{ioc_name}-{version}.tgz",
                f"{ioc_name.replace('/', '%2f')}-{version}.tgz",
                f"{ioc_name.replace('/', '/-/')}-{version}.tgz",
            ]
            for pat in tarball_patterns:
                if pat in content:
                    matches.append({"version": version, "method": "npm-cache", "evidence": pat})
                    break
    return matches


def find_lockfile(start: Path) -> Path | None:
    for name in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml"):
        candidate = start / name
        if candidate.exists():
            return candidate
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="IOC check contro lockfile e cache npm")
    parser.add_argument("--iocs", type=Path, default=DEFAULT_IOC_FILE)
    parser.add_argument("--output", type=Path, default=Path("audit-output/ioc-matches.json"))
    parser.add_argument("--cwd", type=Path, default=Path.cwd())
    parser.add_argument("--npm-cache", type=Path, default=Path.home() / ".npm")
    parser.add_argument("--skip-cache", action="store_true", help="Salta scan della cache npm (più veloce)")
    args = parser.parse_args()

    iocs = load_iocs(args.iocs)
    print(f"[check_iocs.py] IOC caricati: {len(iocs)} pacchetti tracciati")

    lockfile = find_lockfile(args.cwd)
    if lockfile:
        print(f"[check_iocs.py] Scan lockfile: {lockfile}")
    else:
        print("[check_iocs.py] Nessun lockfile trovato — solo scan cache.")

    findings: list[dict] = []
    for ioc in iocs:
        name = ioc["name"]
        versions = ioc.get("versions", [])
        if not versions:
            continue

        all_matches: list[dict] = []
        if lockfile:
            all_matches.extend(search_in_lockfile(lockfile, name, versions))
        if not args.skip_cache:
            all_matches.extend(search_in_npm_cache(args.npm_cache, name, versions))

        if all_matches:
            findings.append({
                "package": name,
                "campaign": ioc.get("campaign", "unknown"),
                "discovered": ioc.get("discovered", ""),
                "matches": all_matches,
                "remediation": ioc.get("remediation", "Rimuovere immediatamente, ruotare credenziali."),
                "references": ioc.get("references", []),
            })
            print(f"[check_iocs.py] ⚠️  MATCH: {name} ({ioc.get('campaign')})")

    output = {
        "iocs_checked": len(iocs),
        "matches_found": len(findings),
        "findings": findings,
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(output, indent=2, ensure_ascii=False))
    print(f"[check_iocs.py] Output: {args.output}")

    if findings:
        print(f"[check_iocs.py] ⚠️  TROVATI {len(findings)} PACCHETTI COMPROMESSI")
        return 1  # Exit code != 0 per CI
    return 0


if __name__ == "__main__":
    sys.exit(main())
