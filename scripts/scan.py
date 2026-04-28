#!/usr/bin/env python3
"""
scan.py — Scansiona il lockfile npm contro OSV.dev API.

Funziona con package-lock.json (npm), yarn.lock (yarn classic + berry),
pnpm-lock.yaml (pnpm). Usa solo stdlib Python — nessuna dipendenza esterna.

Output: audit-output/osv-results.json con la lista delle vulnerabilità
trovate, dettagli completi (severity, summary, fix versions), e mapping
pacchetto → vulns.

Uso:
    python3 scripts/scan.py [--lockfile PATH] [--output PATH]

Senza argomenti, cerca automaticamente il lockfile nella directory corrente.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Iterable

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{vuln_id}"
BATCH_SIZE = 1000  # OSV batch limit ~1000 query per richiesta
HTTP_TIMEOUT = 30

# ---------------------------------------------------------------------------
# Lockfile parsing
# ---------------------------------------------------------------------------


def find_lockfile(start: Path) -> Path | None:
    """Trova il lockfile più appropriato nella directory data."""
    for name in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml"):
        candidate = start / name
        if candidate.exists():
            return candidate
    return None


def parse_package_lock(path: Path) -> list[tuple[str, str]]:
    """Estrae (nome, versione) da package-lock.json (npm v7+ con 'packages')."""
    data = json.loads(path.read_text())
    pkgs: list[tuple[str, str]] = []

    # Schema npm v7+: chiave 'packages' con percorsi tipo "node_modules/foo"
    for key, meta in data.get("packages", {}).items():
        if not key or key == "":
            continue  # root del progetto
        # Estrai il nome del pacchetto dall'ultimo segmento "node_modules/..."
        parts = key.split("node_modules/")
        if len(parts) < 2:
            continue
        name = parts[-1]
        version = meta.get("version")
        if name and version:
            pkgs.append((name, version))

    # Fallback per lockfile npm v6 (schema 'dependencies' ricorsivo)
    if not pkgs and "dependencies" in data:
        def walk(deps: dict) -> None:
            for name, meta in deps.items():
                version = meta.get("version")
                if version:
                    pkgs.append((name, version))
                if "dependencies" in meta:
                    walk(meta["dependencies"])
        walk(data["dependencies"])

    return pkgs


def parse_yarn_lock(path: Path) -> list[tuple[str, str]]:
    """Estrae (nome, versione) da yarn.lock (yarn classic v1)."""
    text = path.read_text()
    pkgs: list[tuple[str, str]] = []
    # Yarn v1 entry: chiave su una riga (può essere "name@version, name@version")
    # poi un blocco indentato che include "version "X.Y.Z""
    blocks = re.split(r"\n(?=\S)", text)
    for block in blocks:
        if not block.strip() or block.startswith("#"):
            continue
        header_match = re.match(r'^"?([^@\s]+(?:@[^@\s]+)?)@', block)
        version_match = re.search(r'\n  version "([^"]+)"', block)
        if header_match and version_match:
            name = header_match.group(1)
            # Gestisci scoped packages tipo "@scope/name"
            if name.startswith("@") and name.count("@") == 1:
                # È solo lo scope, prendi tutto fino al prossimo @
                full_match = re.match(r'^"?(@[^@\s]+/[^@\s]+)@', block)
                if full_match:
                    name = full_match.group(1)
            pkgs.append((name, version_match.group(1)))
    return pkgs


def parse_pnpm_lock(path: Path) -> list[tuple[str, str]]:
    """Estrae (nome, versione) da pnpm-lock.yaml (parsing minimale, no PyYAML)."""
    text = path.read_text()
    pkgs: list[tuple[str, str]] = []
    # pnpm v6+: chiavi tipo "/foo/1.2.3:" o "/@scope/foo/1.2.3:"
    pattern = re.compile(r"^\s*/(@?[^/\s]+(?:/[^/\s]+)?)/([^:\s(]+)[:(]", re.MULTILINE)
    for match in pattern.finditer(text):
        name, version = match.group(1), match.group(2)
        pkgs.append((name, version))
    return pkgs


def extract_packages(lockfile: Path) -> list[tuple[str, str]]:
    """Dispatch al parser corretto in base al nome del lockfile."""
    name = lockfile.name
    if name == "package-lock.json":
        pkgs = parse_package_lock(lockfile)
    elif name == "yarn.lock":
        pkgs = parse_yarn_lock(lockfile)
    elif name == "pnpm-lock.yaml":
        pkgs = parse_pnpm_lock(lockfile)
    else:
        raise ValueError(f"Lockfile non supportato: {name}")

    # Dedup mantenendo l'ordine
    seen: set[tuple[str, str]] = set()
    unique = []
    for pkg in pkgs:
        if pkg not in seen:
            seen.add(pkg)
            unique.append(pkg)
    return unique


# ---------------------------------------------------------------------------
# OSV API
# ---------------------------------------------------------------------------


def http_post(url: str, payload: dict) -> dict:
    """POST JSON, ritorna il body parsato."""
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:
        return json.loads(resp.read().decode("utf-8"))


def http_get(url: str) -> dict:
    req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:
        return json.loads(resp.read().decode("utf-8"))


def chunked(seq: list, size: int) -> Iterable[list]:
    for i in range(0, len(seq), size):
        yield seq[i : i + size]


def query_osv_batch(packages: list[tuple[str, str]]) -> list[list[dict]]:
    """
    Query batch a OSV.dev. Ritorna una lista parallela a `packages` dove
    ogni elemento è la lista di {id, modified} delle vulns trovate
    (può essere vuota).
    """
    results: list[list[dict]] = []
    for batch in chunked(packages, BATCH_SIZE):
        payload = {
            "queries": [
                {
                    "package": {"name": name, "ecosystem": "npm"},
                    "version": version,
                }
                for name, version in batch
            ]
        }
        try:
            response = http_post(OSV_BATCH_URL, payload)
        except urllib.error.HTTPError as e:
            print(f"[scan.py] Errore HTTP {e.code} da OSV: {e.reason}", file=sys.stderr)
            # Se fallisce un batch, riempi con liste vuote per allineamento
            results.extend([[] for _ in batch])
            continue
        for entry in response.get("results", []):
            results.append(entry.get("vulns") or [])
        time.sleep(0.1)  # cortesia
    return results


def fetch_vuln_details(vuln_ids: set[str]) -> dict[str, dict]:
    """Per ogni ID di vulnerabilità, fetcha il record completo."""
    details: dict[str, dict] = {}
    for vuln_id in sorted(vuln_ids):
        try:
            details[vuln_id] = http_get(OSV_VULN_URL.format(vuln_id=vuln_id))
        except urllib.error.HTTPError as e:
            print(f"[scan.py] Errore fetching {vuln_id}: {e.code}", file=sys.stderr)
            details[vuln_id] = {"id": vuln_id, "_error": str(e)}
        time.sleep(0.05)
    return details


# ---------------------------------------------------------------------------
# Severity extraction
# ---------------------------------------------------------------------------


def extract_severity(vuln: dict) -> str:
    """Estrae la severity in formato leggibile (CRITICAL/HIGH/MEDIUM/LOW/UNKNOWN)."""
    # Prova database_specific (GHSA mette qui la severity testuale)
    db_specific = vuln.get("database_specific", {}) or {}
    if "severity" in db_specific:
        return str(db_specific["severity"]).upper()

    # Prova severity[].score (CVSS vector)
    for sev in vuln.get("severity", []):
        score = sev.get("score", "")
        if "CVSS" in score:
            # Estrai il base score se possibile
            match = re.search(r"CVSS:[\d.]+/[A-Z:/]+", score)
            if match:
                return f"CVSS ({score})"
            return score

    return "UNKNOWN"


def extract_fix_versions(vuln: dict, package_name: str) -> list[str]:
    """Estrae le versioni 'fixed' per il pacchetto specifico."""
    fixes: list[str] = []
    for affected in vuln.get("affected", []):
        if affected.get("package", {}).get("name") != package_name:
            continue
        for r in affected.get("ranges", []):
            for event in r.get("events", []):
                if "fixed" in event:
                    fixes.append(event["fixed"])
    return fixes


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main() -> int:
    parser = argparse.ArgumentParser(description="Scansione OSV.dev per progetto npm")
    parser.add_argument("--lockfile", type=Path, help="Path al lockfile (auto-detect se omesso)")
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("audit-output/osv-results.json"),
        help="File di output (default: audit-output/osv-results.json)",
    )
    parser.add_argument("--cwd", type=Path, default=Path.cwd(), help="Directory di lavoro")
    args = parser.parse_args()

    lockfile = args.lockfile or find_lockfile(args.cwd)
    if lockfile is None:
        print("[scan.py] Nessun lockfile trovato (package-lock.json, yarn.lock, pnpm-lock.yaml)", file=sys.stderr)
        return 2

    print(f"[scan.py] Lockfile: {lockfile}")

    packages = extract_packages(lockfile)
    print(f"[scan.py] Pacchetti unici: {len(packages)}")
    if not packages:
        print("[scan.py] Lockfile vuoto o non parsabile.", file=sys.stderr)
        return 2

    print(f"[scan.py] Query OSV.dev ({len(packages)} pacchetti)...")
    batch_results = query_osv_batch(packages)

    # Raccogli tutti gli ID univoci
    all_ids: set[str] = set()
    for vulns in batch_results:
        for v in vulns:
            all_ids.add(v["id"])

    print(f"[scan.py] Vulnerabilità trovate: {len(all_ids)}")

    if all_ids:
        print(f"[scan.py] Fetching dettagli per {len(all_ids)} vuln...")
        details = fetch_vuln_details(all_ids)
    else:
        details = {}

    # Costruisci output strutturato
    findings: list[dict] = []
    for (name, version), vulns in zip(packages, batch_results):
        if not vulns:
            continue
        for v in vulns:
            full = details.get(v["id"], {})
            findings.append({
                "package": name,
                "installed_version": version,
                "vuln_id": v["id"],
                "summary": full.get("summary", ""),
                "severity": extract_severity(full),
                "fix_versions": extract_fix_versions(full, name),
                "modified": v.get("modified", ""),
                "references": [r.get("url") for r in full.get("references", [])][:5],
            })

    output = {
        "lockfile": str(lockfile),
        "scanned_packages": len(packages),
        "vulnerabilities_found": len(findings),
        "unique_vuln_ids": len(all_ids),
        "findings": findings,
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(output, indent=2, ensure_ascii=False))
    print(f"[scan.py] Output: {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
