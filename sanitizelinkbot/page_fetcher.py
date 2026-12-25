from __future__ import annotations

# page_fetcher.py — scarica quanto basta di una pagina per ricavarne i PageSignals.
# Legge solo la <head>, segue i redirect lato pagina e recupera il titolo vero quando il
# sito lo mostra solo ai bot di anteprima.

import asyncio
import hashlib
import re
from collections.abc import Awaitable, Callable
from email.message import Message as _EmailMessage
from typing import Optional
from urllib.parse import urlsplit

import aiohttp

from .app_config import AppConfig
from .chat_prefs import SanitizerOpts
from .head_parser import leggi_head
from .http_session import nuova_visita
from .page_signals import PageSignals, title_matches_hostname
from .utils import logger

# I pattern _B operano su bytes: servono prima della decodifica
_RE_HEAD_CLOSE_B = re.compile(
    rb"</head\s*>", re.IGNORECASE
)  # segnale di stop lettura
_RE_TITLE_CLOSE_B = re.compile(
    rb"</title\s*>", re.IGNORECASE
)  # stop alternativo: vedi _leggi_testa
_RE_META_CHARSET_B = re.compile(
    rb'<meta[^>]+charset=["\']?\s*([a-zA-Z0-9_\-]+)\s*["\'>]', re.IGNORECASE
)

# Alcuni siti (es. YouTube) hanno una <head> da centinaia di KB col titolo all'inizio: dopo
# </title> leggiamo ancora fino a questa soglia, dove di norma si trovano canonical e og:*
_BYTE_DOPO_TITOLO = 64 * 1024

# Hop massimi seguiti dentro le pagine (meta refresh / redirect JS), oltre ai 3xx di aiohttp
_MAX_HOP_PAGINA = 3

# Alcune pagine (tipicamente app JS come Instagram, X/Twitter, TikTok, Threads, Facebook)
# mostrano il vero titolo/didascalia solo ai bot di anteprima dei client di messaggistica
# (è lo stesso motivo per cui incollare uno di questi link direttamente in Telegram mostra
# l'anteprima completa): a chiunque altro servono un placeholder col nome del sito, spesso
# con una tagline fissa dietro ("TikTok - Make Your Day", "Facebook - log in or sign up").
# Invece di enumerare i domini, il segnale è parametrico: consideriamo placeholder un
# titolo che, per intero o nel suo primo segmento prima di un separatore, non è altro che
# il nome host stesso (i trattini contano come separatori di parola, es. "cool-app.com" →
# "cool app"). Rilevato questo, un secondo GET con quello User-Agent — nessun servizio
# esterno, nessuna scansione — recupera il titolo reale.
_CRAWLER_UA = "TelegramBot (like TwitterBot)"


async def _leggi_testa(resp, max_bytes: int, chunk_size: int) -> bytes:
    """Legge la risposta fino a </head>, o quanto basta per averne le parti utili.

    Il taglio cade sempre nello stesso punto della pagina, non dove capita il confine di un
    chunk di rete: altrimenti due letture della stessa pagina darebbero hash diversi.
    """
    letti = bytearray()
    fine_titolo = -1
    async for blocco in resp.content.iter_chunked(chunk_size):
        # Ripartiamo poco prima del nuovo blocco: un tag può essere a cavallo tra due
        da = max(0, len(letti) - 16)
        letti += blocco
        if fine_titolo < 0:
            titolo = _RE_TITLE_CLOSE_B.search(letti, da)
            fine_titolo = titolo.end() if titolo else -1
        head = _RE_HEAD_CLOSE_B.search(letti, da)
        limite = max_bytes
        if fine_titolo >= 0:
            limite = min(limite, max(fine_titolo, _BYTE_DOPO_TITOLO))
        if head and head.end() <= limite:
            return bytes(letti[: head.end()])
        if len(letti) >= limite:
            return bytes(letti[:limite])
    return bytes(letti)


class PageFetcher:
    """Scarica una pagina e ne restituisce i segnali."""

    def __init__(
        self,
        conf: AppConfig,
        get_session: Callable[[], Awaitable[aiohttp.ClientSession]],
        unwrap: Callable[[str], str],
    ) -> None:
        self._conf = conf
        self._get_session = get_session
        self._unwrap = unwrap  # smonta i wrapper trovati nei redirect lato pagina

    @staticmethod
    def _pick_charset(raw_ct_header: str | None) -> str:
        """Estrae charset da Content-Type con email.Message invece di split manuale.
        email.Message gestisce correttamente tutte le varianti RFC 2045:
        'text/html; charset=utf-8', 'text/html;charset=\"UTF-8\"', ecc.
        Default: utf-8 (standard del web moderno, funziona sulla maggior parte delle pagine).
        """
        msg = _EmailMessage()
        msg["content-type"] = raw_ct_header or ""
        return msg.get_param("charset") or "utf-8"

    async def _fetch_title_with_crawler_ua(self, url: str) -> Optional[str]:
        """Rifà il GET con lo User-Agent dei bot di anteprima (vedi _CRAWLER_UA sopra) per
        recuperare il titolo reale sui domini che lo nascondono ai browser generici.
        Best-effort: qualunque errore lascia semplicemente il titolo già trovato invariato.
        """
        headers = {
            "User-Agent": _CRAWLER_UA,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        }
        try:
            session = await self._get_session()
            request_timeout = aiohttp.ClientTimeout(
                total=self._conf.timeout_sec, connect=self._conf.timeout_sec / 3
            )
            async with session.get(
                url,
                headers=headers,
                timeout=request_timeout,
                max_redirects=self._conf.max_redirects,
            ) as resp:
                if not (200 <= resp.status < 300):
                    return None

                head_bytes = await _leggi_testa(resp, 1_048_576, 16_384)

                charset = self._pick_charset(resp.headers.get("Content-Type"))
                try:
                    head_text = head_bytes.decode(charset, errors="strict")
                except Exception:
                    head_text = head_bytes.decode("utf-8", errors="ignore")

                for grezzo in leggi_head(head_text, str(resp.url)).titoli:
                    titolo = PageSignals._normalize_title(grezzo)
                    if titolo:
                        return titolo
                return None
        except Exception as err:
            logger.debug(
                "Fallback User-Agent crawler per il titolo fallito: %s", type(err).__name__
            )
            return None

    async def fetch(
        self,
        url: str,
        opts: SanitizerOpts,
        _depth: int = 0,
        _retry_left: int = 1,
    ) -> "PageSignals | None":
        """Richiesta HTTP leggera che raccoglie i segnali della pagina.

        Legge solo i byte necessari (vedi _leggi_testa): canonical, titolo e meta-refresh
        sono tutti nella <head>. I redirect HTTP 3xx sono già seguiti da aiohttp in automatico.
        _depth è interno: conta gli hop lato pagina, massimo _MAX_HOP_PAGINA contro i loop.
        _retry_left è interno: numero di retry residui sugli errori di rete transitori.
        """
        MAX_BYTES = 512 * 1024  # oltre 512KB non scarichiamo (PDF, video, ecc.)

        canonical_url: Optional[str] = None
        og_url: Optional[str] = None
        titolo_pagina: Optional[str] = None
        amp = False

        # User-Agent da browser reale: alcuni siti rispondono 403 agli user-agent non riconosciuti,
        # il che farebbe fallire la validazione pur non essendo un problema dell'URL pulito.
        # Non possiamo sapere in anticipo se questo dominio nasconderà il titolo reale (lo
        # scopriamo solo guardando il risultato, vedi title_matches_hostname più sotto),
        # quindi la prima richiesta usa sempre questo User-Agent "sicuro ovunque".
        headers = {
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/126.0.0.0 Safari/537.36"
            ),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "it-IT,it;q=0.9,en-US;q=0.8,en;q=0.7",
        }

        if opts.show_title:
            # Titolo richiesto: leggiamo fino a 1MB pur di trovarlo.
            # Non mandiamo Range perché non sappiamo a che offset si troverà il titolo.
            max_bytes = 1_048_576
            chunk_size = 16_384
        else:
            # Solo validazione: 128KB bastano quasi sempre per trovare </head>
            headers["Range"] = "bytes=0-131071"
            max_bytes = 131_072
            chunk_size = 8_192

        if _depth == 0:
            nuova_visita()
        try:
            session = await self._get_session()
            # ClientTimeout per-richiesta: quello della sessione non si applica alle singole get()
            request_timeout = aiohttp.ClientTimeout(
                total=self._conf.timeout_sec, connect=self._conf.timeout_sec / 3
            )
            async with session.get(
                url,
                headers=headers,
                timeout=request_timeout,
                max_redirects=self._conf.max_redirects,
            ) as resp:

                raw_cl = resp.headers.get("Content-Length")
                raw_ct = resp.headers.get("Content-Type")
                content_type = (raw_ct or "").split(";")[0].strip().lower()
                # URL finale dopo i redirect HTTP; real_url conserva il "#..." di un Location
                final_url = str(resp.real_url)

                if not (200 <= resp.status < 300):
                    return PageSignals._no_content(
                        final_url,
                        resp.status,
                        content_type,
                        resp.headers.get("ETag"),
                        resp.headers.get("Last-Modified"),
                    )

                # File grandi (PDF, video...): evitiamo di aprire lo stream. Per l'HTML non serve,
                # la lettura si ferma comunque alla <head>
                if raw_cl and "html" not in content_type:
                    try:
                        if int(raw_cl) > MAX_BYTES:
                            return PageSignals._no_content(
                                final_url,
                                resp.status,
                                content_type,
                                resp.headers.get("ETag"),
                                resp.headers.get("Last-Modified"),
                            )
                    except (ValueError, TypeError):
                        pass  # Content-Length malformato: ignoriamo e proviamo comunque

                primo_chunk = await _leggi_testa(resp, max_bytes, chunk_size)

                # Charset: prima lo leggiamo dall'header HTTP, poi lo sovrascriviamo
                # con quello dichiarato nel <meta charset>  se presente (più affidabile)
                charset = self._pick_charset(raw_ct)

                if "html" in content_type and primo_chunk:
                    meta_cs = _RE_META_CHARSET_B.search(primo_chunk[:8192])
                    if meta_cs:
                        try:
                            cand = meta_cs.group(1).decode("ascii", "ignore").lower()
                            if cand:
                                charset = cand
                        except Exception:
                            pass

                    # Tre tentativi di decodifica in ordine di affidabilità:
                    # 1. charset dichiarato strict — se fallisce, il file è mal-dichiarato
                    # 2. UTF-8 ignore — salta byte invalidi ma recupera il testo
                    # 3. latin-1 — non fallisce mai (mappa ogni byte 0-255)
                    try:
                        head_text = primo_chunk.decode(charset, errors="strict")
                    except Exception:
                        try:
                            head_text = primo_chunk.decode("utf-8", errors="ignore")
                        except Exception:
                            head_text = primo_chunk.decode("latin-1", errors="ignore")

                    info = leggi_head(head_text, final_url)
                    canonical_url, og_url, amp = info.canonical, info.og_url, info.amp

                    # Redirect lato pagina: aiohttp non li segue (non è un browser). Prima del
                    # titolo, così non si va a cercare quello di una pagina di passaggio
                    if info.redirect and _depth < _MAX_HOP_PAGINA:
                        seguito = await self.fetch(
                            self._unwrap(info.redirect),
                            opts,
                            _depth=_depth + 1,
                        )
                        if seguito:
                            return seguito

                    # Titolo: <title> è preferito; og:title e twitter:title sono fallback
                    # per siti che popolano il <title> via JavaScript (vuoto nel HTML statico).
                    titoli = [
                        t for t in map(PageSignals._normalize_title, info.titoli) if t
                    ]
                    titolo_pagina = titoli[0] if titoli else None

                    # Titolo che è solo il nome del sito stesso: placeholder, non contenuto
                    # reale (vedi title_matches_hostname sopra).
                    if opts.show_title:
                        domain_no_www = re.sub(
                            r"^www\.", "", urlsplit(final_url).netloc, flags=re.IGNORECASE
                        ).lower()
                        if title_matches_hostname(titolo_pagina, domain_no_www):
                            # Primo tentativo: le fonti alternative già scaricate in questa
                            # stessa risposta, senza ulteriori richieste di rete.
                            alternativa = next(
                                (
                                    candidato
                                    for candidato in titoli[1:]
                                    if candidato
                                    and not title_matches_hostname(
                                        candidato, domain_no_www
                                    )
                                ),
                                None,
                            )
                            if alternativa:
                                titolo_pagina = alternativa
                            else:
                                # Ultima spiaggia: un secondo GET con lo User-Agent di un bot
                                # di anteprima recupera il titolo vero, senza servizi esterni
                                # né dipendere dall'esecuzione di JavaScript.
                                crawler_title = (
                                    await self._fetch_title_with_crawler_ua(final_url)
                                )
                                if crawler_title:
                                    titolo_pagina = crawler_title

                return PageSignals(
                    final_url=final_url,
                    url_path=PageSignals._normalize_url_path(final_url),
                    status=resp.status,
                    content_type=content_type,
                    etag=resp.headers.get("ETag"),
                    lastmod=resp.headers.get("Last-Modified"),
                    canonical=canonical_url,
                    og_url=og_url,
                    title=titolo_pagina,
                    # Hash dei primi N byte: stessi byte = stessa pagina con buona probabilità
                    chunk_hash=(
                        hashlib.sha256(primo_chunk).hexdigest() if primo_chunk else None
                    ),
                    amp=amp,
                )

        except (
            aiohttp.ClientConnectorError,  # connessione rifiutata/host irraggiungibile
            aiohttp.ServerDisconnectedError,  # il server ha chiuso la connessione a metà
            aiohttp.ClientOSError,  # errore socket a basso livello (es. reset)
            asyncio.TimeoutError,  # timeout di connessione o lettura
        ) as error:
            if _retry_left > 0:
                logger.debug(
                    "Errore di rete transitorio (%s) durante il fetch dei segnali — riprovo tra 0.5s",
                    type(error).__name__,
                )
                await asyncio.sleep(0.5)
                return await self.fetch(
                    url, opts, _depth=_depth, _retry_left=_retry_left - 1
                )
            return None
        except Exception as exc:
            if isinstance(exc, aiohttp.ClientError):
                logger.debug("Errore nel fetch dei segnali: %s", type(exc).__name__)  # solo il tipo: il messaggio può contenere l'URL
            else:
                logger.warning("Errore imprevisto nel fetch dei segnali: %s", exc)  # bug di programmazione, nessun URL nel messaggio
            return None  # il chiamante usa il fallback
