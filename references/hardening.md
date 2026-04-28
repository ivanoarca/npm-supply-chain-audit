# Hardening — perché ogni check conta

Spiegazione dettagliata di ogni controllo eseguito da `check_hardening.py`. Da consultare quando il report segnala un gap, per capire la motivazione e applicare il fix con consapevolezza.

## 1. `ignore-scripts=true` in `.npmrc` (HIGH)

**Cosa fa**: blocca l'esecuzione automatica degli script `preinstall`, `install`, `postinstall`, `prepare` e `prepublish` durante `npm install`.

**Perché conta**: questi hook sono il principale vettore degli attacchi supply-chain. Nel compromise di axios di marzo 2026, il pacchetto malevolo `plain-crypto-js@4.2.1` aveva un postinstall che scaricava ed eseguiva un RAT cross-platform. Lo stesso pattern in Shai-Hulud, Nx s1ngularity e nelle campagne TeamPCP. Senza questo flag, basta un `npm install` per essere infettati.

**Trade-off**: alcuni pacchetti legittimi richiedono build durante install (es. `bcrypt`, pacchetti con binding nativi). Soluzione: lascia `ignore-scripts=true` come default e abilita esplicitamente solo i pacchetti che ti servono con `npm rebuild <package>`.

**Fix**:
```bash
# Locale al progetto:
echo "ignore-scripts=true" >> .npmrc

# Globale per il tuo utente:
npm config set ignore-scripts true
```

## 2. `min-release-age` in `.npmrc` (MEDIUM)

**Cosa fa**: rifiuta l'installazione di pacchetti pubblicati da meno di N giorni.

**Perché conta**: quasi tutti gli attacchi supply-chain vengono scoperti e rimossi entro poche ore. Il compromise di axios fu rimosso dopo ~3 ore. Aspettare 7 giorni prima di accettare nuove versioni significa che qualcun altro ha già trovato il problema al posto tuo.

**Trade-off**: leggero ritardo nell'adozione di security patch legittime. Mitigazione: in caso di patch urgente, abbassi temporaneamente il valore o lo bypassi con `--ignore-min-release-age`.

**Fix**:
```bash
echo "min-release-age=7" >> .npmrc
# 7 giorni è un buon compromesso. Setup paranoici usano 14.
```

## 3. Lockfile presente (HIGH)

**Cosa fa**: il lockfile (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`) registra le versioni esatte di tutte le dipendenze, dirette e transitive.

**Perché conta**: senza lockfile, `npm install` potrebbe installare versioni diverse ogni volta, basandosi sui range in `package.json`. Questo:
- Rende impossibile audit retrospettivi ("cosa avevamo installato la settimana scorsa?")
- Permette ad attacchi di cambiare le versioni installate senza che tu te ne accorga
- Rende le build non riproducibili

**Fix**: esegui `npm install` (o equivalente) e committa il lockfile generato. Mai aggiungerlo a `.gitignore`.

## 4. Pinning di versione in `package.json` (MEDIUM)

**Cosa fa**: i prefissi `^` (caret) e `~` (tilde) permettono auto-upgrade. `^1.2.3` accetta qualsiasi `1.x.y >= 1.2.3`. `~1.2.3` accetta qualsiasi `1.2.y >= 1.2.3`.

**Perché conta**: il lockfile ti protegge solo finché esiste e non viene rigenerato. Quando un nuovo sviluppatore clona la repo e fa `npm install`, il lockfile esistente viene rispettato. Ma se il lockfile manca o viene cancellato, npm risolve dai range in `package.json` — e prende l'ultima versione che li soddisfa, **incluso un pacchetto compromesso pubblicato 3 ore fa**.

Microsoft raccomanda esplicitamente di rimuovere `^` e `~` per dipendenze critiche dopo l'attacco axios.

**Trade-off**: aggiornamenti manuali. Mitigazione: usa Dependabot/Renovate con auto-merge solo per patch e con CI che gira `osv-scanner` prima del merge.

**Fix**: per le dipendenze davvero critiche (HTTP client, crypto, auth), pinna a versione esatta:
```json
"dependencies": {
  "axios": "1.14.0",  // niente ^ o ~
  "express": "5.0.1"
}
```

## 5. `engines.node` in `package.json` (LOW)

**Cosa fa**: dichiara la versione di Node.js richiesta. Con `engine-strict=true` in `.npmrc`, npm rifiuta di installare se la versione non corrisponde.

**Perché conta**: garantisce che build e test girino sulla stessa runtime. Ridotta superficie di attacco se un compromise sfrutta API specifiche di una versione di Node.

**Fix**:
```json
"engines": {
  "node": ">=20.0.0 <22.0.0"
}
```

## 6. `overrides` / `resolutions` (LOW)

**Cosa fa**: permette di forzare la versione di una dipendenza transitiva, indipendentemente da cosa chiedono le dipendenze dirette.

**Perché conta**: quando un pacchetto profondo nell'albero (es. usato da una libreria che usi tu) viene compromesso, di solito non puoi aggiornarlo direttamente — devi aspettare che la libreria intermedia rilasci. Con `overrides`, sblocchi il fix subito.

**Fix** (npm/pnpm):
```json
"overrides": {
  "axios": "1.14.0"
}
```

**Fix** (yarn):
```json
"resolutions": {
  "axios": "1.14.0"
}
```

Da popolare reattivamente, non preventivamente.

## 7. `.gitignore` esclude `node_modules` (LOW)

**Cosa fa**: impedisce di committare `node_modules/` in git.

**Perché conta**: committare `node_modules` in repo pubbliche espone potenzialmente credenziali (alcune librerie le cachano), gonfia la storia git, e può triggerare scanner falsi positivi su file di terze parti.

**Fix**:
```bash
echo "node_modules/" >> .gitignore
```

## 8. Script lifecycle sospetti in `package.json` (HIGH se trovati)

**Cosa fa**: rileva pattern noti di payload malevoli negli script di lifecycle (`preinstall`, `install`, `postinstall`, `prepare`, `prepublish`).

**Pattern sospetti**:
- `curl ... | sh` o `wget ... | bash` — download ed esecuzione di codice esterno
- `eval ...` — esecuzione di stringhe come codice
- `node -e "..."` con codice non banale
- Decoding di `base64` durante install

**Perché conta**: se il tuo `package.json` contiene questi pattern e non li hai messi tu, è un'emergenza — il file è stato manomesso, possibilmente da un compromise di un editor/tool che hai usato.

**Cosa fare**: se rilevati e non li riconosci, NON eseguire `npm install`. Verifica `git log` per vedere quando sono stati introdotti, ruota le credenziali della macchina/account che ha fatto il commit.
