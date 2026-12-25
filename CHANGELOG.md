# Changelog

## 2026-12-25

Correzioni nate provando il bot su internet e contro un server ostile. Ogni caso ha il suo test in `tests/test_regressioni.py`.

### Sicurezza

- Il bot non apre più localhost, reti private e metadata cloud, nemmeno tramite redirect o nomi che puntano a IP interni: prima chiunque poteva leggere il titolo di quelle pagine. Per riattivarlo in casa: `HTTP_CONSENTI_RETE_PRIVATA=true`. Serve aiohttp 3.12 o successivo.
- Un `meta refresh` costruito ad arte bloccava ancora il bot per parecchi secondi.
- I cookie valgono solo dentro una singola visita: non passano più da un link, o da un utente, all'altro.

### Link che si rompevano

- Le ricerche perdevano la scheda o la pagina (`udm`, `tbs` su Google, `first` su Bing); quelle di DuckDuckGo perdevano la ricerca intera.
- Google Maps, Traduttore, News e ricerca nei canali YouTube finivano sulla pagina del consenso ai cookie.
- `wa.me/<numero>?text=...` perdeva il numero.
- Canonical con l'ID nella query (`/scheda?id=77`) scambiato per quello senza.
- Il `#...` si perdeva nel passaggio a https, a "www." o in un redirect.
- In modalità inline gli `&` diventavano `&amp;`.
- Un link copiato dalla pagina di login (`tiktok.com/login?redirect_url=...`) perdeva la destinazione: ora diventa il link della pagina dietro, se è dello stesso sito.

### Robustezza

- Un messaggio pieno di link lenti occupa al massimo metà dei posti: le altre chat non aspettano. Ogni link ha anche un tempo massimo complessivo.
- Se il sito risponde 429 o 5xx durante la verifica, i tracker certi si tolgono lo stesso e il risultato non va in cache.

## 2026-12-24

### Link che prima si rompevano

- Parametri come `product_id`, `cid`, `sig`, `variant` erano trattati da tracker e tolti anche quando identificavano la pagina. Ora sono "ambigui": spariscono solo se la pagina risulta provatamente la stessa.
- Se il sito manda il bot su un login o un captcha (Facebook, Google, YouTube, X, LinkedIn...), il bot restituisce il link vero invece di quello della pagina di accesso.
- I link Bing (`/ck/a`) perdevano la destinazione; gli URL firmati (S3, Azure, CloudFront) potevano perdere la firma.
- I parametri che restano mantengono la codifica originale (`?foo` non diventa più `?foo=`).
- Un `location = "..."` dentro una normale pagina di contenuto non viene più scambiato per un redirect.

### Nuove casistiche

- Regole dedicate a una trentina di piattaforme in `custom_providers.json`; per i contenuti con l'ID nel percorso (post, video, prodotti) sparisce qualunque parametro, anche futuro.
- Wrapper: Bing, Yahoo, Proofpoint v1/v2/v3, Substack, Outlook/Teams Safe Links, Slack, Threads, WhatsApp, TikTok, Pinterest, Medium, Steam, VK, Google Immagini, Instant View di Telegram.
- Pagine AMP riportate alla versione normale; meta refresh e redirect JS riconosciuti in più forme e seguiti fino a 3 passaggi.
- Tracker incollati male (`?id=1?utm_source=x`, `&amp;utm_source=x`, `/pagina&utm_source=x`), nelle rotte `#/...` e `;jsessionid=` nel percorso.
- Link nei pulsanti dei post inoltrati; punteggiatura finale esclusa; "fatto.Poi" e "readme.md" non sono più presi per link.
- Frontend alternativi: YouTube live/embed, ricerche e hashtag di X, Google nazionale (`google.it`), schede immagini/video/notizie, luoghi e coordinate di Google Maps.

### Robustezza (prove avversarie)

- Una pagina costruita ad arte (es. migliaia di `<meta` mai chiusi) bloccava il bot per tutte le chat: ora la `<head>` si analizza in un solo passaggio, in tempo lineare.
- Canonical o porte malformati non impediscono più la pulizia; URL malformati tornano invariati, anche in modalità inline.
- Una pagina AMP o di login non può sostituire il link con quello di un sito estraneo.
- Titoli oltre 300 caratteri troncati; URL oltre 8192 non analizzati.
- `tests/test_avversari.py` ripete queste prove contro un server locale ostile.

### Struttura

- `sanitizer.py` (oltre 1200 righe) diviso per responsabilità: regole, rete, confronto tra pagine, cache, sessione. Vedi la struttura nel README.

### Efficienza

- Se la pagina dichiara come canonical proprio il link pulito, non serve una seconda richiesta di verifica; con 403/429 non si tentano confronti inutili e i tracker certi vengono tolti comunque.
- Richieste contemporanee dello stesso link condivise; cache da 1000 voci con scadenza (`CACHE_TTL_SEC`); i fallimenti di rete non vengono più memorizzati.

### Per chi ha un `keys.json` personalizzato

Le nuove voci `AMBIGUOUS_KEYS`, `AMBIGUOUS_ENDS_WITH` e `CONTENT_KEYS` sono facoltative, ma senza di esse il file continua a comportarsi come prima sui parametri ambigui: conviene riprenderle da quello del repo.

## 2026-09-25

### `/scan` ora usa ScanMalware.com al posto di urlscan.io

- Il comando `/scan` non richiede più alcuna API key né account: l'API di [ScanMalware.com](https://scanmalware.com) è anonima. `/scan` è quindi **sempre attivo**.
- La variabile `URLSCAN_API_KEY` non è più letta. Al suo posto esiste `SCANMALWARE_API_KEY`, **opzionale**: serve solo ad alzare il rate limit (600 → 3000 richieste/minuto), non a sbloccare il comando.
- La risposta include il verdetto di sicurezza (malevolo / rischio alto / sospetto / nessuna minaccia) con punteggio di rischio e i principali fattori di rischio, lo screenshot della pagina (sotto spoiler) e il link al report completo.
- Le scansioni sono inviate come **unlisted** (prima, con urlscan, erano pubbliche): non compaiono nella ricerca, negli elenchi né nei feed di ScanMalware, ma il report resta visibile a chi ha il link e l'URL è comunque conservato dal servizio (nessuna politica di retention dichiarata). Per questo `/scan` è ora **disattivato di default** e si abilita per chat da `/settings` → **Scan esterno** (nuova preferenza `scan_enabled`, migrazione automatica del DB): in un gruppo nessuno può mandare a un servizio terzo un link riservato postato da altri senza che la chat l'abbia scelto.
- Il verdetto viene calcolato da ScanMalware dopo la cattura della pagina: il bot attende fino a 2 minuti; se il verdetto non è ancora pronto risponde comunque con il link al report.

## 2026-09-02

### ⚠️ Azione richiesta per chi ha già un deploy Docker in produzione

Il container ora gira come utente non-root (`botuser`, uid 999) invece che come `root`. Se hai già un volume `bot-data` esistente (creato quando il container girava da root), i file al suo interno sono di proprietà di `root` e `botuser` non potrà scriverci: `chat_prefs.db` e gli aggiornamenti automatici di ClearURLs/Debounce falliranno in silenzio.

**Prima di aggiornare a questa immagine su un volume esistente**, sistema i permessi una volta sola:

```bash
docker run --rm -v bot-data:/data alpine chown -R 999:999 /data
```

Un volume nuovo (mai usato prima) non ha bisogno di questo passaggio: l'immagine crea `/app/data` già di proprietà di `botuser`, quindi Docker inizializza il volume con i permessi corretti in automatico al primo mount.

### Sicurezza e infrastruttura

- Il container Docker gira ora come utente non privilegiato (`botuser`) invece che come `root`.
- Immagine base aggiornata da Python 3.10 a 3.12.
- `data/` esclusa da `.dockerignore`: prima un build locale poteva infornare nell'immagine regole ClearURLs/Debounce datate presenti sul disco dello sviluppatore.

### Affidabilità

- I redirect HTTP ora rispettano davvero `HTTP_MAX_REDIRECTS`: il parametro era già in configurazione ma non veniva passato ad aiohttp, che si fermava al suo default di 10 hop — le catene di redirect più lunghe (pubblicità, shortener) fallivano.
- Aggiunto un retry automatico per errori di rete transitori (connessione rifiutata, reset, timeout) durante il recupero dei segnali di una pagina.
- Gli handler Telegram principali (gruppo, chat privata, `/sanifica`) ora gestiscono gli errori imprevisti: prima potevano lasciare la reaction 👀 bloccata e nessuna risposta, senza alcun segnale visibile all'utente.
- Corretto un bug nell'estrazione del link reale dalle pagine di consenso cookie di Google/YouTube: un `+` letterale nell'URL di destinazione (comune nei link Google Foto/Drive/Maps) veniva convertito in uno spazio, rompendo il link.
- Le pagine di consenso concatenate (fino a 3 in sequenza) vengono ora seguite tutte, non solo la prima.

### Nuove funzionalità

- Integrata la lista Debounce di Brave come fonte complementare a ClearURLs per lo smontaggio dei link wrapper — copre, tra gli altri casi, lo smontaggio delle pagine AMP di Google.
- La reaction per "link già pulito" nei gruppi è cambiata da 👍 a 👨‍💻: un pollice in su su un link con contenuto negativo poteva leggersi come un giudizio su quel contenuto.

### Performance

- Resolver DNS asincrono (`aiodns`) al posto del resolver di default a thread-pool di aiohttp, se disponibile.
- Supporto alla compressione Brotli nelle risposte HTTP, se disponibile.

### Configurazione

- Nuove variabili d'ambiente `MAX_UNWRAP_HOPS` e `MAX_CONSENT_HOPS` (default 3 entrambe) per i limiti anti-loop nello smontaggio dei link wrapper e degli interstitial di consenso.
