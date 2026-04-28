# Fonti autorevoli per supply-chain npm

Queste sono le fonti che lo Step 4 della skill (web search live) deve consultare. Sono ordinate per priorità e velocità di pubblicazione.

## Database vulnerabilità (machine-readable)

- **OSV.dev** — https://osv.dev — gestito da Google, aggrega GHSA/CVE/npm advisories. API pubblica gratuita senza chiavi: https://api.osv.dev/v1/query
- **GitHub Advisory Database** — https://github.com/advisories — fonte upstream di OSV per npm
- **npm registry advisories** — accessibili via `npm audit --json`

## Security research (velocità di pubblicazione: ore-giorni)

Spesso pubblicano per primi su nuovi attacchi, prima ancora che arrivino su OSV/GHSA.

- **Socket.dev blog** — https://socket.dev/blog — rilevazione automatica di pacchetti malevoli, spesso pubblicano entro ore dalla scoperta
- **Aikido Security blog** — https://www.aikido.dev/blog — coverage molto rapida sugli npm compromise
- **StepSecurity blog** — https://www.stepsecurity.io/blog — focus supply chain CI/CD
- **JFrog Security Research** — https://jfrog.com/blog/category/security-research/
- **ReversingLabs (Phylum)** — https://www.reversinglabs.com/blog
- **Snyk Security blog** — https://snyk.io/blog/category/security-research/

## Autorità e advisory ufficiali (velocità: giorni)

Più lenti ma pubblicano solo dopo conferma multipla. Quando questi pubblicano, è confermato.

- **CISA Alerts and Advisories** — https://www.cisa.gov/news-events/cybersecurity-advisories/all
- **CSA Singapore** — https://www.csa.gov.sg/alerts-and-advisories/advisories
- **Microsoft Security Blog** — https://www.microsoft.com/en-us/security/blog/ (per attacchi nation-state)
- **Google TAG / Mandiant** — https://cloud.google.com/blog/topics/threat-intelligence
- **Unit 42 (Palo Alto)** — https://unit42.paloaltonetworks.com/ (analisi tecniche profonde)
- **Elastic Security Labs** — https://www.elastic.co/security-labs (analisi di payload)
- **Huntress** — https://www.huntress.com/blog/category/threat-analysis

## Avvisi degli ecosistemi

- **GitHub Security Lab** — https://securitylab.github.com/advisories/
- **OpenSSF Alerts** — https://openssf.org/blog/category/security/
- **Red Hat Customer Portal** — https://access.redhat.com/security/supply-chain-attacks-NPM-packages (panoramica curata multi-attacco)

## Campagne/worm noti da monitorare

Queste sono famiglie di attacchi attivi/ricorrenti — vale la pena cercarli per nome periodicamente:

- **Shai-Hulud** — worm npm self-replicating (prima ondata settembre 2025, terza aprile 2026)
- **TeamPCP** — actor dietro Bitwarden CLI compromise
- **Sapphire Sleet / UNC1069** — APT nord-coreano dietro axios
- **s1ngularity** — attacco Nx
- **Popular packages phishing** — campagna ricorrente che hijacka maintainer di pacchetti molto scaricati (chalk, debug, ecc.)

## Pattern di query utili per web search

Quando lo Step 4 della skill cerca IOC freschi, queste sono le query più produttive:

- `npm supply chain attack last 7 days`
- `npm package compromised <mese corrente> <anno>`
- `site:socket.dev malicious package`
- `site:aikido.dev compromised npm`
- `site:cisa.gov npm advisory`
- `npm postinstall malware <anno>`
- `Shai-Hulud worm npm` (se sospetto worm attivo)

## Mantenere `recent_iocs.json` aggiornato

Quando un attacco è confermato da almeno 2 fonti tra quelle sopra (e idealmente è in OSV o ha un GHSA), proponi all'utente di aggiungere l'IOC a `recent_iocs.json`. Schema:

```json
{
  "name": "package-name",
  "versions": ["1.2.3"],
  "campaign": "Nome campagna o actor",
  "discovered": "YYYY-MM-DD",
  "remediation": "Cosa fare se installato",
  "references": ["url1", "url2"]
}
```

Mantieni la lista breve (<50 entry). Una volta che un IOC è in OSV/GHSA da settimane, lo Step 1 della skill lo cattura automaticamente — puoi rimuoverlo dalla lista locale.
