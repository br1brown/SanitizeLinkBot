from __future__ import annotations

# sanitizer.py — orchestra la pulizia di un link. Il lavoro vero sta nei moduli vicini:
#   url_cleaner.py    regole sugli URL              page_fetcher.py   richieste HTTP
#   link_rescue.py    login, captcha, consensi      page_signals.py   confronto tra pagine
#   result_cache.py   cache                         http_session.py   sessione condivisa
#
# Flusso: sanitize_batch → sanitize_url (cache) → _sanitize_url_impl
#           1. _raggiungi        dove porta davvero il link
#           2. _pulisci          la versione più corta che mostra la stessa pagina
#           3. frontend alternativo, se richiesto

import asyncio
import re
from collections import OrderedDict
from collections.abc import Iterable
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

import aiohttp

from .app_config import AppConfig
from .chat_prefs import SanitizerOpts
from .clearurls_loader import ClearUrlsLoader
from .debounce_loader import DebounceLoader
from .http_session import HttpSession
from .link_rescue import (
    aggira_muro,
    destinazione_consenso,
    dominio_base,
    e_un_consenso,
    e_un_muro,
    oltre_il_login_incollato,
)
from .page_fetcher import PageFetcher
from .page_signals import PageSignals
from .query_tools import nomi_parametri, url_firmato
from .result_cache import CacheLru
from .scanmalware_client import ScanMalwareClient
from .url_cleaner import UrlCleaner
from .url_translator import UrlTranslator
from .utils import logger, urls_are_semantically_equivalent

# Oltre questa lunghezza nessun server accetta l'URL: inutile (e costoso) analizzarlo
_MAX_LUNGHEZZA_URL = 8192

# Validità di "togliere questi parametri qui cambia la pagina", prima di riprovare
_TTL_TENTATIVI_FALLITI_SEC = 6 * 3600


@dataclass
class _Arrivo:
    """Dove ha portato un link. segnali è None se non abbiamo visto la pagina vera."""

    url: str
    segnali: PageSignals | None
    titolo: str | None = None
    provvisorio: bool = False  # rete caduta o sito in affanno: il risultato non va in cache


def _momentaneo(segnali: PageSignals) -> bool:
    """True per una risposta che non dice nulla del link: troppe richieste o server in errore."""
    return segnali.status == 429 or segnali.status >= 500


def _dominio(url: str) -> str:
    return re.sub(r"^www\.", "", urlsplit(url).netloc, flags=re.IGNORECASE).lower()


def _url_valido(url: str) -> bool:
    """False per host o porte malformati, che urllib segnala solo quando li si legge."""
    try:
        parti = urlsplit(url)
        parti.port
        return bool(parti.hostname)
    except ValueError:
        return False


class Sanitizer:
    """Orchestratore della pulizia URL: destinazione vera, regole, validazione, cache."""

    def __init__(
        self,
        *,
        exact_keys: set[str],
        prefix_keys: tuple[str, ...],
        ends_with: tuple[str, ...],
        frag_keys: tuple[str, ...],
        domain_whitelist: list[str] | None = None,
        conf: AppConfig,
        clearurls: ClearUrlsLoader | None = None,  # se None solo keys.json
        debounce: DebounceLoader | None = None,
        ambiguous_keys: Iterable[str] = (),
        ambiguous_ends_with: Iterable[str] = (),
        content_keys: Iterable[str] = (),
    ) -> None:
        self.conf = conf
        self.DOMAIN_WHITELIST = set(domain_whitelist or [])
        self.TRADUCI_URL = UrlTranslator()
        self.scanmalware: ScanMalwareClient | None = None

        self.cleaner = UrlCleaner(
            exact_keys=exact_keys,
            prefix_keys=prefix_keys,
            ends_with=ends_with,
            frag_keys=frag_keys,
            ambiguous_keys=ambiguous_keys,
            ambiguous_ends_with=ambiguous_ends_with,
            content_keys=content_keys,
            max_unwrap_hops=conf.max_unwrap_hops,
            clearurls=clearurls,
            debounce=debounce,
        )
        self._http = HttpSession(conf)
        self.fetcher = PageFetcher(conf, self._get_session, self.cleaner.unwrap)

        self._cache = CacheLru(conf.cache_max_size, conf.cache_ttl_sec)
        # "Dominio + parametri tolti" che hanno già cambiato la pagina: evita di ripetere la
        # stessa richiesta inutile per ogni link. Si costruisce osservando gli esiti reali.
        self._tentativi_falliti = CacheLru(500, _TTL_TENTATIVI_FALLITI_SEC)
        # Elaborazioni in corso: due richieste contemporanee dello stesso link (gruppi
        # diversi, query inline ripetute) condividono lo stesso lavoro
        self._in_corso: dict[str, asyncio.Task] = {}
        # Chiavi di cache con un risultato di ripiego (rete caduta, 429, 5xx): non ci entrano
        self._esiti_provvisori: set[str] = set()

        # Semaforo: senza limite un batch di 50 URL lancerebbe 50 richieste simultanee
        self._semaforo = asyncio.Semaphore(conf.max_concurrency)
        # Un messaggio pieno di link lenti ne occupa al massimo metà: il resto è per le altre chat
        self._max_per_messaggio = max(1, conf.max_concurrency // 2)

    # --- SESSIONE ---

    async def _get_session(self) -> aiohttp.ClientSession:
        session = await self._http.get()
        if self.scanmalware is None or self.scanmalware.session is not session:
            # L'API di ScanMalware è anonima: il client c'è sempre, la chiave è facoltativa
            self.scanmalware = ScanMalwareClient(
                session, api_key=self.conf.scanmalware_api_key
            )
        return session

    async def close(self) -> None:
        """Chiude la sessione HTTP: va chiamata allo shutdown del bot."""
        await self._http.close()

    # --- INGRESSO: controlli, cache, lavoro condiviso ---

    async def sanitize_url(
        self, raw_url: str, *, opts: SanitizerOpts
    ) -> tuple[str, str | None]:
        """Pulisce un link. Restituisce (url, titolo); un input non pulibile torna invariato."""
        if not raw_url:
            return raw_url, None

        url = raw_url.strip()
        if len(url) > _MAX_LUNGHEZZA_URL or re.match(r"^(mailto:|tel:)", url, re.IGNORECASE):
            return url, None

        schema = re.match(r"^([a-zA-Z][a-zA-Z0-9+\-.]*)://", url)
        if schema and schema.group(1).lower() not in ("http", "https"):
            return url, None  # tg://, ftp://...: nessuna pagina da confrontare
        completo = url if schema else f"https://{url}"
        if not _url_valido(completo):
            return url, None

        # La chiave include le opzioni perché show_title=True produce un risultato diverso
        chiave = self._chiave(completo, opts)
        in_cache = self._cache.get(chiave)
        if in_cache is not None:
            return in_cache

        lavoro = self._in_corso.get(chiave)
        if lavoro is None:
            lavoro = asyncio.create_task(self._elabora(completo, chiave, opts))
            self._in_corso[chiave] = lavoro
            lavoro.add_done_callback(lambda _: self._in_corso.pop(chiave, None))
        # shield: se chi ha chiesto per primo viene annullato, gli altri aspettano ancora
        return await asyncio.shield(lavoro)

    @staticmethod
    def _chiave(url: str, opts: SanitizerOpts) -> str:
        return f"{url}|{opts.show_title}|{opts.use_privacy_frontend}"

    async def _elabora(
        self, url: str, chiave: str, opts: SanitizerOpts
    ) -> tuple[str, str | None]:
        """Esegue la pipeline e mette in cache il risultato, se è definitivo."""
        risultato = await self._sanitize_url_impl(url, opts=opts)
        if chiave in self._esiti_provvisori:
            self._esiti_provvisori.discard(chiave)  # la prossima volta riproveremo
        else:
            self._cache.set(chiave, risultato)
        return risultato

    async def _sanitize_url_impl(
        self, url: str, *, opts: SanitizerOpts
    ) -> tuple[str, str | None]:
        """Destinazione → pulizia → frontend alternativo.

        Il frontend alternativo viene per ULTIMO: applicato prima, la validazione
        confronterebbe inv.nadeko.net con youtube.com e non troverebbe mai corrispondenza.
        Se la pulizia fallisce si tiene la destinazione così com'è: meglio un link
        funzionante con tracker che un link rotto.
        """
        # Ogni fase ha un tetto complessivo: tentativi, hop e verifiche sommano più richieste, e un
        # server che risponde a gocce le porterebbe tutte al timeout
        try:
            arrivo = await asyncio.wait_for(self._raggiungi(url, opts), self.conf.timeout_sec)
        except asyncio.TimeoutError:
            arrivo = _Arrivo(oltre_il_login_incollato(self.cleaner.unwrap(url)), None, provvisorio=True)
        try:
            pulito, titolo = await asyncio.wait_for(
                self._pulisci(arrivo, opts), self.conf.timeout_sec
            )
        except asyncio.TimeoutError:
            pulito, titolo = self._solo_tracker_certi(arrivo.url), arrivo.titolo
            arrivo.provvisorio = True
        except Exception:
            logger.exception("Errore durante la pulizia: restituisco l'URL post-redirect")
            pulito, titolo = arrivo.url, arrivo.titolo
        if arrivo.provvisorio:
            self._esiti_provvisori.add(self._chiave(url, opts))
        if opts.use_privacy_frontend:
            pulito = self.TRADUCI_URL.translate(pulito)
        return pulito, titolo

    # --- 1. DOVE PORTA IL LINK ---

    async def do_redirect(self, url: str, opts: SanitizerOpts) -> PageSignals | None:
        """Unwrap link wrapper + fetch segnali. Non pulisce i parametri (quello è _pulisci)."""
        try:
            return await self.fetcher.fetch(self.cleaner.unwrap(url), opts)
        except Exception:
            logger.exception("Errore durante l'estrazione dei segnali della pagina")
            return None

    async def _raggiungi(self, url: str, opts: SanitizerOpts) -> _Arrivo:
        """Segue il link fino alla pagina vera, oltre consensi, login, captcha e AMP."""
        url = oltre_il_login_incollato(self.cleaner.unwrap(url))
        segnali = await self.do_redirect(url, opts)
        if segnali:
            arrivo = _Arrivo(segnali.final_url, segnali, segnali.title)
        else:
            arrivo = _Arrivo(self.cleaner.unwrap(url), None)
        provvisorio = not segnali or _momentaneo(segnali)

        arrivo = await self._oltre_i_consensi(arrivo, opts)
        arrivo = self._oltre_il_muro(arrivo, url)
        arrivo = await self._versione_non_amp(arrivo, opts)
        arrivo.url = self._con_frammento_originale(arrivo.url, url)
        arrivo.provvisorio = arrivo.provvisorio or provvisorio
        return arrivo

    async def _oltre_i_consensi(self, arrivo: _Arrivo, opts: SanitizerOpts) -> _Arrivo:
        """Supera gli interstitial di consenso (es. consent.google.com), anche in catena."""
        ultima = None
        for _ in range(self.conf.max_consent_hops):
            destinazione = destinazione_consenso(arrivo.url)
            if not destinazione or destinazione == ultima:
                break
            ultima = destinazione
            logger.debug("Pagina di consenso su %s: la supero", _dominio(arrivo.url))
            segnali = await self.do_redirect(destinazione, opts)
            if not segnali:
                return _Arrivo(destinazione, None)
            arrivo = _Arrivo(segnali.final_url, segnali, segnali.title)
        # Il sito rimanda sempre al consenso: vale il link che voleva aprire, non quella pagina
        if ultima and e_un_consenso(arrivo.url):
            return _Arrivo(ultima, None)
        return arrivo

    def _oltre_il_muro(self, arrivo: _Arrivo, url_iniziale: str) -> _Arrivo:
        """Login o captcha: il sito ha respinto il bot, ma il link vero è recuperabile.
        I segnali raccolti descrivono il muro, non la pagina: si scartano.
        """
        try:
            destinazione = aggira_muro(arrivo.url, self.cleaner.unwrap(url_iniziale))
        except ValueError:
            return arrivo  # URL malformato in un parametro
        if not destinazione:
            return arrivo
        logger.debug("Muro di login/captcha su %s", _dominio(arrivo.url))
        return _Arrivo(self.cleaner.unwrap(destinazione), None)

    async def _versione_non_amp(self, arrivo: _Arrivo, opts: SanitizerOpts) -> _Arrivo:
        """Pagina AMP: la versione normale è quella che dichiara come canonical.
        Vale solo dentro lo stesso sito, così una pagina non può farsi sostituire dal link
        a un sito estraneo (le cache AMP di Google sono già smontate da Debounce).
        """
        amp = arrivo.segnali
        if (
            not (amp and amp.amp and amp.canonical)
            or dominio_base(amp.canonical) != dominio_base(arrivo.url)
            or urls_are_semantically_equivalent(amp.canonical, arrivo.url)
        ):
            return arrivo
        segnali = await self.do_redirect(amp.canonical, opts)
        if segnali and segnali.e_verificabile():
            return _Arrivo(segnali.final_url, segnali, segnali.title or arrivo.titolo)
        return arrivo

    @staticmethod
    def _con_frammento_originale(url: str, url_iniziale: str) -> str:
        """Ripristina il "#..." di partenza se il documento è rimasto lo stesso.
        I fragment non vengono mai inviati al server, quindi il redirect li perde.
        """
        prima, dopo = urlsplit(url_iniziale), urlsplit(url)
        # Il passaggio a https, "www." o la barra finale non cambiano documento
        stesso_documento = _dominio(url_iniziale) == _dominio(url) and (
            prima.path.rstrip("/") == dopo.path.rstrip("/")
        )
        if prima.fragment and not dopo.fragment and stesso_documento:
            return urlunsplit(dopo._replace(fragment=prima.fragment))
        return url

    # --- 2. PULIZIA ---

    def _solo_tracker_certi(self, url: str) -> str:
        """Toglie ciò che non richiede prove. Dominio in whitelist, o firma che copre l'intera
        query: non si tocca nulla."""
        if _dominio(url) in self.DOMAIN_WHITELIST or url_firmato(url):
            return url
        # ClearURLs prima (parametri per-dominio), poi generici: l'ordine conta perché
        # ClearURLs può modificare l'URL in modo che il secondo step trovi parametri diversi
        return self.cleaner.strip_tracking_params(self.cleaner.clean_with_clearurls(url))

    async def _pulisci(
        self, arrivo: _Arrivo, opts: SanitizerOpts
    ) -> tuple[str, str | None]:
        """La versione più corta dell'URL che mostra ancora la stessa pagina."""
        if _dominio(arrivo.url) in self.DOMAIN_WHITELIST or url_firmato(arrivo.url):
            return arrivo.url, arrivo.titolo

        pulito = self._solo_tracker_certi(arrivo.url)

        # Senza una pagina con cui confrontare (validazione disattivata, sito
        # irraggiungibile, 403/429/999 anti-bot) ci si ferma ai tracker certi: toglierli
        # non richiede prove, mentre ogni confronto qui sarebbe cieco e quindi inutile
        if (
            not self.conf.valida_link_post_pulizia
            or not arrivo.segnali
            or not arrivo.segnali.e_verificabile()
        ):
            return pulito, arrivo.titolo

        for candidato, basta_il_path in self._candidati(pulito):
            if candidato == arrivo.url:
                return candidato, arrivo.titolo  # niente da verificare
            confermato, titolo = await self._stessa_pagina(
                candidato, pulito, arrivo.segnali, basta_il_path, opts
            )
            if confermato:
                return candidato, titolo or arrivo.titolo
            if confermato is None and candidato == pulito:
                # Nessuna prova contraria: i tracker certi si tolgono comunque
                arrivo.provvisorio = True
                return pulito, arrivo.titolo

        # Segnali diversi: i parametri rimossi cambiavano il contenuto
        logger.info("Validazione fallita per l'URL pulito, restituisco l'URL post-redirect")
        return arrivo.url, arrivo.titolo

    def _candidati(self, pulito: str) -> list[tuple[str, bool]]:
        """Versioni da provare, dalla più alla meno spinta, con "basta il path uguale?".

          1. via tutto ciò che non è contenuto, anche tracker mai visti prima (è la classe
             di bug di "stkn" su Instagram, spuntato prima di finire in lista). Non nelle ricerche;
          2. via i soli parametri ambigui ("cid", "*_id"...);
          3. via i soli tracker certi.
        Le prime due richiedono segnali FORTI (vedi PageSignals.equivalent_to): hanno tolto
        parametri di cui non conosciamo il ruolo.
        """
        # Un login è uguale anche senza la pagina a cui riporta: il confronto non proverebbe nulla
        if e_un_muro(pulito):
            return [(pulito, True)]
        spinti = [self.cleaner.strip_ambiguous(pulito)]
        if self.conf.aggressive_query_strip and not self.cleaner.e_una_ricerca(pulito):
            spinti.insert(0, self.cleaner.strip_all_query(pulito))
        unici = [url for url in dict.fromkeys(spinti) if url != pulito]
        return [(url, False) for url in unici] + [(pulito, True)]

    async def _stessa_pagina(
        self,
        candidato: str,
        pulito: str,
        originale: PageSignals,
        basta_il_path: bool,
        opts: SanitizerOpts,
    ) -> tuple[bool | None, str | None]:
        """(True, titolo) se il candidato mostra la stessa pagina dell'originale, (None, None) se
        il sito non ha risposto o era in affanno: non prova né l'una né l'altra cosa."""
        tolti = frozenset(nomi_parametri(pulito)) - frozenset(nomi_parametri(candidato))
        tentativo = (_dominio(candidato), tolti)
        if not basta_il_path and self._tentativi_falliti.get(tentativo):
            return False, None

        # La pagina stessa dichiara questo URL come il proprio: nessuna richiesta
        if urls_are_semantically_equivalent(
            originale.canonical, candidato.partition("#")[0]
        ):
            return True, None

        try:
            segnali = await self.fetcher.fetch(candidato, opts)
        except Exception:
            segnali = None
        if not segnali or _momentaneo(segnali):
            return None, None
        if segnali.is_url_ok() and segnali.equivalent_to(originale, basta_il_path):
            return True, segnali.title  # titolo dall'URL pulito, più accurato
        # Si memorizza il fallimento solo davanti a una pagina valida e diversa:
        # un errore di rete non prova che la pulizia rompa il sito
        if not basta_il_path and segnali.e_verificabile():
            self._tentativi_falliti.set(tentativo, True)
        return False, None

    # --- PIÙ LINK INSIEME ---

    async def sanitize_batch(
        self, opts: SanitizerOpts, links: list[str]
    ) -> list[tuple[str, str | None]]:
        """Sanifica più URL in parallelo con deduplicazione e rispetto del limite di concorrenza.

        url_index_map traccia le posizioni di ogni URL nella lista originale:
        se lo stesso URL appare in posizione 0 e 2, viene elaborato una sola volta
        e il risultato copiato in entrambe le posizioni dell'output.
        """
        normalized_inputs = [(url or "").strip() for url in links]

        # Esempio: ["a.com", "b.com", "a.com"] → {"a.com": [0, 2], "b.com": [1]}
        url_index_map: OrderedDict[str, list[int]] = OrderedDict()
        for index, url in enumerate(normalized_inputs):
            if url:
                url_index_map.setdefault(url, []).append(index)

        if not url_index_map:
            return [("", None) for _ in normalized_inputs]

        quota = asyncio.Semaphore(self._max_per_messaggio)

        async def process_one_url(input_url: str) -> tuple[str, str | None]:
            # I semafori bloccano qui le task in eccesso finché un'altra non termina
            async with quota, self._semaforo:
                try:
                    return await self.sanitize_url(input_url, opts=opts)
                except Exception:
                    return (input_url, None)

        # create_task lancia tutte le task "insieme" sull'event loop;
        # il semaforo dentro process_one_url limita quante fanno richieste HTTP contemporaneamente
        tasks_by_url = {
            dedup_url: asyncio.create_task(process_one_url(dedup_url))
            for dedup_url in url_index_map
        }

        # return_exceptions=True: se una task lancia eccezione, le altre continuano
        task_results = await asyncio.gather(
            *tasks_by_url.values(), return_exceptions=True
        )

        cleaned_by_url: dict[str, tuple[str, str | None]] = {
            url: ((url, None) if isinstance(result, Exception) else result)
            for url, result in zip(tasks_by_url.keys(), task_results)
        }

        # Ricostruisce l'output nell'ordine originale, duplicando i risultati degli URL ripetuti
        output_list: list[tuple[str, str | None]] = [
            ("", None) for _ in normalized_inputs
        ]
        for input_url, original_indexes in url_index_map.items():
            for idx in original_indexes:
                output_list[idx] = cleaned_by_url[input_url]

        return output_list
