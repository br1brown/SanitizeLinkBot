# SanitizeLinkBot

[![Python Tests](https://github.com/br1brown/SanitizeLinkBot/actions/workflows/pytest.yml/badge.svg)](https://github.com/br1brown/SanitizeLinkBot/actions/workflows/pytest.yml)

**SanitizeLinkBot** è un bot Telegram progettato per migliorare la qualità e la privacy dei link condivisi.
Rimuove automaticamente i parametri di tracciamento, segue i redirect, valida i risultati e può reindirizzare verso frontend alternativi privacy-friendly.
Con `/scan` analizza un link sospetto tramite ScanMalware.com (malware, phishing, truffe) senza bisogno di API key, se abilitato nelle impostazioni della chat.

Funziona in chat private, gruppi e modalità inline.

> Novità e modifiche rilevanti (incluse le note di migrazione Docker): vedi [CHANGELOG.md](CHANGELOG.md).


## 🚀 Caratteristiche principali

### Pulizia e sicurezza

* Rimozione automatica dei parametri di tracking (`utm_*`, `fbclid`, `gclid`, ecc.)
* Supporto a regole avanzate per dominio tramite database **ClearURLs** e **Debounce** (Brave)
* Estrazione dell’URL reale da link wrapper (es. `l.facebook.com`, link di affiliazione, pagine AMP)
* Regole dedicate alle piattaforme più condivise (Instagram, TikTok, X, Spotify, Amazon, Reddit, LinkedIn, Pinterest, eBay, Vinted…)
* Smontaggio dei wrapper con codifica propria (Bing, Yahoo, Proofpoint, Substack) e di quelli aziendali (Outlook/Teams Safe Links, Slack)
* Validazione del link finale per garantire coerenza con l’originale
* URL firmati (S3, Azure, CloudFront, CDN di Discord e Facebook) lasciati intatti

### Gestione avanzata dei link

* Follow automatico dei redirect (HTTP, meta refresh, alcuni JS)
* Gestione delle pagine di consenso cookie (es. Google) fino alla destinazione reale
* Recupero del link vero quando il sito risponde con un login o un captcha
* Pagine AMP riportate alla versione normale
* Retry automatico sui blip di rete transitori durante l'elaborazione
* Estrazione intelligente dai messaggi Telegram (testo, caption, entità cliccabili, pulsanti)
* Elaborazione batch con concorrenza e deduplicazione
* Cache LRU con scadenza; richieste contemporanee dello stesso link elaborate una volta sola

### Privacy e frontend alternativi

* Possibilità di reindirizzare a versioni alternative dei siti:

  * YouTube → Invidious
  * Twitter/X → xcancel
  * TikTok → ProxiTok
  * Wikipedia → mirror privacy-friendly
  * Google → DuckDuckGo / OpenStreetMap

### Integrazione e strumenti

* Modalità inline (`@NomeBot <link>`)
* Utilizzo nei gruppi con modalità manuale o automatica
* Analisi di sicurezza dei link tramite `/scan` (ScanMalware.com, senza API key)
* Sistema di preferenze configurabili per chat


## 🧭 Utilizzo

### Chat privata

Invia uno o più link: il bot risponderà con le versioni pulite o confermerà che sono già corretti.

### Gruppi

* Usa `/sanifica` rispondendo a un messaggio con link
* Oppure attiva la **modalità automatica** da `/settings`

Comportamento in modalità automatica:

* 👀 mentre elabora il messaggio
* 👨‍💻 se il link è già pulito (reaction "tecnica", non un giudizio sul contenuto — nessun messaggio in chat)
* Risposta con link modificato se necessario
* ❌ in caso di errore durante l'elaborazione
* Nessun messaggio per contenuti senza link

### Modalità inline

```
@NomeDelBot <link>
```

### Analisi link

```
/scan <link>
```

Restituisce verdetto di sicurezza, screenshot e link al report completo su ScanMalware.com. Non richiede alcuna API key.

L'URL viene inviato a ScanMalware, che lo conserva. Il bot usa scansioni **unlisted**: non compaiono nella ricerca del sito, nell'elenco per dominio né nei feed, ma il report resta accessibile a chiunque abbia il link (verificato sull'API, settembre 2026). Per questo `/scan` è **disattivato di default** e va abilitato per chat da `/settings` → **Scan esterno**: in un gruppo evita che chiunque possa mandare a un servizio terzo un link riservato postato da altri.

### Altri comandi

| Comando     | Descrizione                          |
| ----------- | ------------------------------------ |
| `/start`    | Messaggio di benvenuto               |
| `/help`     | Guida rapida e lista funzionalità    |
| `/settings` | Impostazioni della chat corrente     |
| `/sanifica` | Pulisci i link (in risposta a un messaggio) |
| `/scan`     | Analisi di sicurezza tramite ScanMalware.com *(da abilitare in `/settings`)* |


## ⚙️ Configurazione BotFather

Prima dell’utilizzo, abilita queste opzioni:

* Inline Mode → Enable
* Allow Groups → Enable
* Group Privacy → Disable

## 🐍 Installazione senza Docker

### Prerequisiti

* Python 3.11+
* Token bot Telegram

### Avvio

```bash
git clone https://github.com/br1brown/SanitizeLinkBot.git
cd SanitizeLinkBot

pip install -r requirements.txt

echo "TELEGRAM_BOT_TOKEN=il_tuo_token" > .env

python -m sanitizelinkbot
```

> Su Linux/macOS viene usato automaticamente `uvloop` per migliori performance. Su Windows si usa l'event loop standard di asyncio.
>
> `aiodns` (resolver DNS asincrono) e `Brotli` (compressione HTTP aggiuntiva) sono usati automaticamente se installati — se mancano o non sono compatibili con la piattaforma, il bot funziona comunque con le alternative di default.


## 🐳 Installazione con Docker (consigliata)

### Prerequisiti

* Docker
* Docker Compose
* Token bot Telegram

### Avvio

```bash
git clone https://github.com/br1brown/SanitizeLinkBot.git
cd SanitizeLinkBot

echo "TELEGRAM_BOT_TOKEN=il_tuo_token" > .env

docker compose up -d --build
docker logs -f sanitizelinkbot
```

### Token

Può essere fornito tramite:

* Variabile ambiente `TELEGRAM_BOT_TOKEN` (consigliato)
* File `token.txt` (sconsigliato per sicurezza)

## 🔧 Configurazione

### ClearURLs

* Scaricato automaticamente al primo avvio
* Aggiornamento periodico automatico
* Funziona anche senza (modalità fallback)

### Debounce (Brave)

* Lista di redirector/bounce-tracker mantenuta da Brave, complementare a ClearURLs
  (copre ad es. lo smontaggio delle pagine AMP di Google)
* Stesso comportamento di ClearURLs: download automatico, aggiornamento periodico,
  funziona anche senza

### keys.json

Definisce le regole di pulizia:

```json
{
  "EXACT_KEYS": ["utm_source", "utm_medium", "fbclid", "gclid"],
  "PREFIX_KEYS": ["utm_", "mc_"],
  "ENDS_WITH": ["_clid", "clickid"],
  "AMBIGUOUS_KEYS": ["cid", "variant"],
  "AMBIGUOUS_ENDS_WITH": ["_id"],
  "CONTENT_KEYS": ["id", "v", "page"],
  "FRAG_KEYS": ["utm", "ref"],
  "DOMAIN_WHITELIST": ["esempio.com"]
}
```

* `EXACT_KEYS`, `PREFIX_KEYS`, `ENDS_WITH`: tracker certi, rimossi ovunque
* `AMBIGUOUS_*`: a volte tracker, a volte contenuto; rimossi solo se la pagina risulta provatamente la stessa
* `CONTENT_KEYS`: identificano il contenuto; mai rimossi per tentativi

### custom_providers.json

Regole per singolo sito, nello stesso formato di ClearURLs (`urlPattern`, `rules`, `rawRules`, `redirections`, `exceptions`), con in più `keep`: parametri che su quel sito sono contenuto anche se altrove sono tracker (es. `ref` su GitHub).

---

### Variabili ambiente

| Variabile                     | Default | Descrizione                  |
| ----------------------------- | ------- | ---------------------------- |
| TELEGRAM_BOT_TOKEN            | —       | Token del bot                |
| SCANMALWARE_API_KEY           | —       | Opzionale: alza il rate limit di `/scan` (che funziona anche senza) |
| BATCH_MAX_CONCURRENCY         | 6       | Link processati in parallelo |
| CACHE_MAX_SIZE                | 1000    | Dimensione cache             |
| CACHE_TTL_SEC                 | 86400   | Validità di un risultato in cache (secondi) |
| HTTP_CONSENTI_RETE_PRIVATA    | false   | Apre anche i link verso localhost e reti private. Da lasciare spento: chiunque scriva al bot leggerebbe i titoli delle tue pagine interne |
| HTTP_MAX_REDIRECTS            | 30      | Limite redirect              |
| HTTP_TIMEOUT_SEC              | 30      | Timeout richieste            |
| HTTP_CONNECTIONS_PER_HOST     | 10      | Connessioni simultanee       |
| HTTP_TTL_DNS_CACHE            | 60      | Cache DNS                    |
| HTTP_VALIDA_LINK_POST_PULIZIA | true    | Validazione link             |
| HTTP_AGGRESSIVE_QUERY_STRIP   | true    | Prova a rimuovere l'intera query string (anche tracker sconosciuti/non ancora in keys.json), validando con la stessa verifica di HTTP_VALIDA_LINK_POST_PULIZIA |
| MAX_UNWRAP_HOPS                | 3       | Hop massimi smontaggio link wrapper (ClearURLs + Debounce) |
| MAX_CONSENT_HOPS               | 3       | Hop massimi interstitial di consenso incatenati |
| LOG_LEVEL                     | INFO    | Livello log                  |


## 🧩 Frontend alternativi

### Attivi

| Sito          | Alternativa   |
| ------------- | ------------- |
| YouTube       | Invidious     |
| Twitter/X     | xcancel       |
| TikTok        | ProxiTok      |
| Wikipedia     | wl.vern.cc    |
| Google Search | DuckDuckGo    |
| Google Maps   | OpenStreetMap |

### Disabilitati (frontend non disponibili)

* Reddit
* Instagram
* Tumblr
* Genius
* Goodreads

> Nota: l’ecosistema dei frontend alternativi è instabile e soggetto a cambiamenti.


## 📁 Struttura del progetto

```
sanitizelinkbot/
├── app_config.py        # configurazione da variabili d'ambiente
├── chat_prefs.py        # preferenze per chat (persistenza su file)
├── clearurls_loader.py  # download e aggiornamento del database ClearURLs
├── debounce_loader.py   # download e aggiornamento della lista Debounce (Brave)
├── getter_url.py        # estrazione degli URL dai messaggi Telegram
├── head_parser.py       # canonical, titoli, AMP e redirect lato pagina
├── http_session.py      # sessione HTTP condivisa: TLS, DNS, limiti
├── link_rescue.py       # wrapper codificati, consensi, muri di login e captcha
├── page_fetcher.py      # scarica la <head> di una pagina e segue i redirect interni
├── page_signals.py      # confronto tra pagine: è la stessa?
├── query_tools.py       # filtro della query senza ricodificarla, URL firmati
├── result_cache.py      # cache LRU con scadenza
├── sanitizer.py         # orchestra la pulizia di un link
├── url_cleaner.py       # applica le regole agli URL, senza rete
├── telegram_handlers.py # handler dei comandi e messaggi Telegram
├── telegram_io.py       # parsing messaggi e formatting risposte
├── url_translator.py    # traduzione verso frontend alternativi
├── scanmalware_client.py # client per le API ScanMalware.com
└── utils.py             # utilità condivise (logger, render template, …)

data/                    # cache di ClearURLs e Debounce (generata automaticamente)
templates/               # template HTML per i messaggi del bot
tests/
```


## 🧠 Filosofia del progetto

SanitizeLinkBot nasce con tre obiettivi principali:

* **Privacy** → eliminare tracking e redirect inutili
* **Chiarezza** → rendere i link leggibili e condivisibili
* **Automazione** → funzionare senza intervento manuale

---

## 📄 Licenza

Il codice di questo progetto è distribuito sotto licenza **MIT**.

### Dipendenze di terze parti

| Libreria | Licenza |
| -------- | ------- |
| [python-telegram-bot](https://github.com/python-telegram-bot/python-telegram-bot) | LGPL-3.0 |
| [aiohttp](https://github.com/aio-libs/aiohttp) | Apache-2.0 |
| [certifi](https://github.com/certifi/python-certifi) | MPL-2.0 |
| [tldextract](https://github.com/john-kurkowski/tldextract) | BSD-3-Clause |
| [uvloop](https://github.com/MagicStack/uvloop) | MIT / Apache-2.0 |
| [aiodns](https://github.com/aio-libs/aiodns) | MIT |
| [Brotli](https://github.com/google/brotli) | MIT |
| [ClearURLs Rules DB](https://github.com/ClearURLs/Rules) | LGPL-3.0 |
| [Brave adblock-lists (debounce.json)](https://github.com/brave/adblock-lists) | MPL-2.0 |

Per i dettagli vedere il file [NOTICE](NOTICE).
