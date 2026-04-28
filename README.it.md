# npm Supply Chain Audit

Skill per Claude Code che esegue audit di sicurezza supply-chain su progetti npm/Node.js. Combina database ufficiali di vulnerabilità, una lista di pacchetti compromessi noti, ricerca web live e verifiche di hardening per individuare codice malevolo nelle dipendenze e gap nella configurazione del progetto.

> Versione inglese: [README.md](README.md)

## Perché serve

Negli ultimi anni gli attacchi supply-chain su npm sono diventati frequenti e sofisticati. Solo nel 2025-2026:

- **Marzo 2026** — `axios@1.14.1` e `axios@0.30.4` distribuiti compromessi per 3 ore, payload RAT cross-platform attribuito a Sapphire Sleet (Nord Corea)
- **Aprile 2026** — `@bitwarden/cli@2026.4.0` distribuito malevolo per ~1.5 ore (campagna TeamPCP / Shai-Hulud)
- **Settembre 2025** — `chalk@5.6.1` e `debug@4.4.2` con crypto-clipper malware
- **Agosto 2025** — Nx s1ngularity attack, esfiltrazione di GitHub tokens e secrets
- **Worm Shai-Hulud** — auto-replicante, in più ondate dal 2025

Tutti questi attacchi avevano una caratteristica in comune: chi aveva `ignore-scripts=true` nel `.npmrc` o usava versioni pinnate non è stato infettato. Questa skill ti dice se sei esposto e se sei configurato per resistere ad attacchi futuri.

## Cosa fa

L'audit si articola in 6 step automatici:

1. **Scansione OSV.dev** — query batch contro il database ufficiale Google delle vulnerabilità open source
2. **`npm audit`** — secondo parere usando il GitHub Advisory Database
3. **IOC check locale** — confronta lockfile e cache npm contro la lista `references/recent_iocs.json` di pacchetti compromessi noti
4. **Web search live** — ricerca su Socket.dev, Aikido, StepSecurity, CISA per IOC pubblicati nelle ultime 72 ore
5. **Hardening check** — verifica configurazione `.npmrc`, `package.json`, lockfile, script lifecycle
6. **Report markdown** — sintesi finale con findings ordinati per severità e raccomandazioni concrete

## Requisiti

- **Claude Code** installato sul tuo sistema
- **Python 3** (preinstallato su macOS e Linux)
- Connessione internet (per OSV.dev e web search)
- Un progetto npm con `package.json` e lockfile (`package-lock.json`, `yarn.lock` o `pnpm-lock.yaml`)

Nessuna dipendenza Python esterna: gli script usano solo la stdlib.

## Installazione

### Da file `.skill`

```bash
cd ~/Downloads
unzip npm-supply-chain-audit.skill
mv npm-supply-chain-audit ~/.claude/skills/
```

### Da repository git

```bash
git clone <repo-url> ~/.claude/skills/npm-supply-chain-audit
```

### Verifica

```bash
ls ~/.claude/skills/npm-supply-chain-audit/
# Devi vedere: SKILL.md, references/, scripts/
```

Riavvia Claude Code se era già aperto.

## Uso

In una repo npm, lancia Claude Code e di' qualcosa come:

> "Fai un audit supply-chain di questo progetto"

oppure

> "Controlla se le dipendenze sono sicure"

oppure

> "Scansiona le vulnerabilità npm prima del deploy"

La description della skill è scritta per attivarsi anche su frasi colloquiali. Se non si attiva da sola, scrivi `/` e seleziona `npm-supply-chain-audit` dalla lista delle slash command.

L'output viene salvato in `audit-output/` nella directory corrente:

```
audit-output/
├── osv-results.json       # vulnerabilità da OSV.dev
├── npm-audit.json         # output di npm audit
├── ioc-matches.json       # match con IOC noti
├── hardening.json         # check di hardening
└── REPORT.md              # report finale leggibile
```

## Aggiornare la lista IOC

`references/recent_iocs.json` contiene gli IOC noti al momento del rilascio della skill. Quando emergono nuovi attacchi, aggiungi una entry con questo schema:

```json
{
  "name": "nome-pacchetto",
  "versions": ["1.2.3", "1.2.4"],
  "campaign": "Nome campagna o threat actor",
  "discovered": "YYYY-MM-DD",
  "remediation": "Cosa fare se installato",
  "references": ["url-fonte-1", "url-fonte-2"]
}
```

Aggiungi solo IOC confermati da almeno 2 fonti autorevoli (vedi `references/sources.md`). Mantieni la lista breve (~50 entry max) — gli IOC più vecchi sono già coperti da OSV.dev e possono essere rimossi.

## Cosa **non** fa

Per scelta di design:

- **Non applica fix automatici.** `npm audit fix --force` o `osv-scanner fix` possono rompere il progetto. La skill diagnostica e raccomanda — il fix lo decidi tu.
- **Non fa monitoring continuo.** È pensata per esecuzione on-demand prima di deploy, dopo `npm install`, o quando emerge una notizia di compromise. Per monitoring continuo usa GitHub Dependabot o un cron con `osv-scanner`.
- **Non analizza il contenuto dei pacchetti.** Verifica nomi+versioni contro database e IOC. Non fa analisi statica del codice JavaScript installato. Per quello servono tool come Socket.dev o Phylum.

## Architettura

```
npm-supply-chain-audit/
├── SKILL.md                    # istruzioni per l'LLM
├── README.md                   # readme inglese (primario)
├── README.it.md                # questo file
├── scripts/
│   ├── scan.py                 # query OSV.dev API
│   ├── check_iocs.py           # match contro IOC list locale
│   └── check_hardening.py      # verifiche di configurazione
└── references/
    ├── recent_iocs.json        # IOC noti, aggiornabile
    ├── hardening.md            # spiegazione di ogni check
    └── sources.md              # fonti autorevoli per refresh
```

## Fonti e attribuzioni

I dati di vulnerabilità arrivano da:

- [OSV.dev](https://osv.dev) — Google Open Source Vulnerabilities database (API pubblica gratuita)
- [GitHub Advisory Database](https://github.com/advisories) — via `npm audit`
- Web search live: Socket.dev, Aikido Security, StepSecurity, Unit 42 (Palo Alto), Elastic Security Labs, CISA

La lista IOC seed include attacchi documentati pubblicamente da queste fonti. Vedi `references/sources.md` per la lista completa e i pattern di query consigliati.

## Licenza

MIT. Usala, modificala, condividila liberamente.

## Contributi

Pull request benvenute soprattutto per:

- Nuovi IOC confermati (con riferimenti)
- Nuovi check di hardening
- Supporto per altri package manager (Bun, Deno)
- Localizzazione del report in altre lingue
