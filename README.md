# npm Supply Chain Audit

A Claude Code skill that runs supply-chain security audits on npm/Node.js projects. It combines official vulnerability databases, a curated list of known compromised packages, live web search and hardening checks to detect malicious code in your dependencies and gaps in your project setup.

> Italian version: [README.it.md](README.it.md)

## Why it exists

Supply-chain attacks against npm have become frequent and sophisticated. Just in 2025-2026:

- **March 2026** — `axios@1.14.1` and `axios@0.30.4` distributed compromised for 3 hours, cross-platform RAT payload attributed to Sapphire Sleet (North Korea)
- **April 2026** — `@bitwarden/cli@2026.4.0` distributed malicious for ~1.5 hours (TeamPCP / Shai-Hulud campaign)
- **September 2025** — `chalk@5.6.1` and `debug@4.4.2` shipped with crypto-clipper malware
- **August 2025** — Nx s1ngularity attack, exfiltration of GitHub tokens and secrets
- **Shai-Hulud worm** — self-replicating, multiple waves since 2025

All these attacks shared one trait: anyone with `ignore-scripts=true` in `.npmrc` or pinned versions was not infected. This skill tells you whether you're exposed and whether you're configured to resist future attacks.

## What it does

The audit runs in 6 automatic steps:

1. **OSV.dev scan** — batch query against Google's official open source vulnerability database
2. **`npm audit`** — second opinion using GitHub Advisory Database
3. **Local IOC check** — compares lockfile and npm cache against `references/recent_iocs.json`, a list of known compromised packages
4. **Live web search** — queries Socket.dev, Aikido, StepSecurity, CISA for IOCs published in the last 72 hours
5. **Hardening check** — verifies `.npmrc`, `package.json`, lockfile presence, lifecycle scripts
6. **Markdown report** — final summary with findings ordered by severity and concrete remediation steps

## Requirements

- **Claude Code** installed on your system
- **Python 3** (preinstalled on macOS and Linux)
- Internet connection (for OSV.dev and web search)
- An npm project with `package.json` and a lockfile (`package-lock.json`, `yarn.lock` or `pnpm-lock.yaml`)

No external Python dependencies — scripts use only the standard library.

## Installation

### From `.skill` file

```bash
cd ~/Downloads
unzip npm-supply-chain-audit.skill
mv npm-supply-chain-audit ~/.claude/skills/
```

### From git repository

```bash
git clone <repo-url> ~/.claude/skills/npm-supply-chain-audit
```

### Verification

```bash
ls ~/.claude/skills/npm-supply-chain-audit/
# You should see: SKILL.md, references/, scripts/
```

Restart Claude Code if it was already running.

## Usage

Inside an npm project, launch Claude Code and say something like:

> "Run a supply-chain audit on this project"

or

> "Check if my dependencies are safe"

or

> "Scan for npm vulnerabilities before deploy"

The skill description is written to trigger on conversational phrasing too. If it doesn't auto-activate, type `/` and pick `npm-supply-chain-audit` from the slash command list.

Output is saved to `audit-output/` in the current directory:

```
audit-output/
├── osv-results.json       # OSV.dev vulnerabilities
├── npm-audit.json         # npm audit output
├── ioc-matches.json       # known IOC matches
├── hardening.json         # hardening checks
└── REPORT.md              # final readable report
```

## Updating the IOC list

`references/recent_iocs.json` contains IOCs known at skill release time. When new attacks emerge, add an entry with this schema:

```json
{
  "name": "package-name",
  "versions": ["1.2.3", "1.2.4"],
  "campaign": "Campaign or threat actor name",
  "discovered": "YYYY-MM-DD",
  "remediation": "What to do if installed",
  "references": ["source-url-1", "source-url-2"]
}
```

Only add IOCs confirmed by at least 2 authoritative sources (see `references/sources.md`). Keep the list short (~50 entries max) — older IOCs are already covered by OSV.dev and can be removed.

## What it does **not** do

By design:

- **No automatic fixes.** `npm audit fix --force` or `osv-scanner fix` can break your project. This skill diagnoses and recommends — you decide the fix.
- **No continuous monitoring.** Built for on-demand runs before deploys, after `npm install`, or when news of a compromise breaks. For continuous monitoring use GitHub Dependabot or a cron with `osv-scanner`.
- **No package content analysis.** It checks names+versions against databases and IOCs. It does not run static analysis on installed JavaScript code. For that, use tools like Socket.dev or Phylum.

## Architecture

```
npm-supply-chain-audit/
├── SKILL.md                    # instructions for the LLM
├── README.md                   # this file (English)
├── README.it.md                # Italian readme
├── scripts/
│   ├── scan.py                 # OSV.dev API queries
│   ├── check_iocs.py           # local IOC matching
│   └── check_hardening.py      # configuration checks
└── references/
    ├── recent_iocs.json        # known IOCs, updatable
    ├── hardening.md            # explanation of each check
    └── sources.md              # authoritative sources for refresh
```

## Sources and credits

Vulnerability data comes from:

- [OSV.dev](https://osv.dev) — Google Open Source Vulnerabilities database (free public API)
- [GitHub Advisory Database](https://github.com/advisories) — via `npm audit`
- Live web search: Socket.dev, Aikido Security, StepSecurity, Unit 42 (Palo Alto), Elastic Security Labs, CISA

The seed IOC list includes attacks publicly documented by these sources. See `references/sources.md` for the full list and recommended query patterns.

## License

MIT. Use it, modify it, share it freely.

## Contributing

Pull requests welcome especially for:

- New confirmed IOCs (with references)
- New hardening checks
- Support for other package managers (Bun, Deno)
- Report localization to other languages
