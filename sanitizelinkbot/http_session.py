from __future__ import annotations

# http_session.py — sessione HTTP condivisa da tutto il bot: TLS, DNS, limiti e timeout.

import ipaddress
import os
import socket
import ssl
from contextvars import ContextVar

import aiohttp
import certifi
from yarl import URL

from .app_config import AppConfig
from .utils import logger


_cookie_visita: ContextVar[aiohttp.CookieJar] = ContextVar("cookie_visita")


def nuova_visita() -> None:
    """Riparte senza cookie, come chi apre il link per la prima volta."""
    _cookie_visita.set(aiohttp.CookieJar())


class _CookiePerVisita(aiohttp.CookieJar):
    """I cookie valgono solo dentro una visita (i suoi redirect). Condivisi, la pagina ricorderebbe
    una scelta tolta dal link, e quella di un utente arriverebbe a un altro.
    Deriva dalla classe completa: aiohttp 3.14 ha aggiunto membri obbligatori a quella astratta."""

    def _jar(self) -> aiohttp.CookieJar:
        if _cookie_visita.get(None) is None:
            nuova_visita()
        return _cookie_visita.get()

    def __iter__(self):
        return iter(self._jar())

    def __len__(self) -> int:
        return len(self._jar())

    def clear(self, predicate=None) -> None:
        self._jar().clear(predicate)

    def clear_domain(self, domain: str) -> None:
        self._jar().clear_domain(domain)

    def update_cookies(self, cookies, response_url=URL()) -> None:
        self._jar().update_cookies(cookies, response_url)

    def update_cookies_from_headers(self, headers, response_url) -> None:
        self._jar().update_cookies_from_headers(headers, response_url)  # da qui entrano i Set-Cookie

    def filter_cookies(self, request_url):
        return self._jar().filter_cookies(request_url)


def e_pubblico(indirizzo: str) -> bool:
    """False per loopback, reti private, link-local e metadata cloud, anche dentro un IPv6."""
    ip = ipaddress.ip_address(indirizzo.partition("%")[0])
    if ip.version == 6:
        # IPv4 trasportato: ::ffff:a.b.c.d, 6to4 (2002::/16), NAT64 (64:ff9b::/96)
        interno = ip.ipv4_mapped or ip.sixtofour
        if interno is None and ip in ipaddress.ip_network("64:ff9b::/96"):
            interno = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        ip = interno or ip
    return ip.is_global and not ip.is_multicast


def _socket_solo_pubblico(addr_info: tuple) -> socket.socket:
    """Il link arriva da chiunque: senza questo controllo il bot aprirebbe il router o i servizi
    del server e ne mostrerebbe il titolo. Qui passa l'IP di ogni connessione, già risolto:
    vale per redirect, nomi che puntano a IP privati e DNS che cambia risposta."""
    famiglia, tipo, protocollo, _, destinazione = addr_info
    if not e_pubblico(destinazione[0]):
        raise OSError("indirizzo non pubblico")
    return socket.socket(famiglia, tipo, protocollo)


def _build_dns_resolver() -> "aiohttp.abc.AbstractResolver | None":
    """Resolver DNS per il TCPConnector: aiodns se disponibile, altrimenti None (default aiohttp)."""
    try:
        return aiohttp.AsyncResolver()  # resolver asincrono via c-ares, nessun thread pool
    except (RuntimeError, OSError):
        logger.debug(
            "aiodns non disponibile: uso il resolver DNS di default di aiohttp"
        )
        return None


class HttpSession:
    """Crea la sessione al primo uso e la riusa finché resta aperta."""

    def __init__(self, conf: AppConfig) -> None:
        self._conf = conf
        # Creati lazy: in __init__ il loop asyncio potrebbe non essere ancora attivo
        self._session: aiohttp.ClientSession | None = None
        self._ssl_ctx: ssl.SSLContext | None = None

    async def get(self) -> aiohttp.ClientSession:
        """Sessione HTTP condivisa con SSLContext esplicito (certifi).
        certifi invece del bundle OS: il bundle di sistema è assente su Docker Alpine
        e varia da macchina a macchina — certifi è identico ovunque.
        """
        if self._session is None or self._session.closed:
            if self._ssl_ctx is None:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = True
                ctx.verify_mode = ssl.CERT_REQUIRED
                ctx.load_verify_locations(cafile=certifi.where())
                # Bundle CA aggiuntivo per ambienti aziendali con proxy HTTPS intercettante
                extra = os.getenv("EXTRA_CA_BUNDLE")
                if extra and os.path.exists(extra):
                    ctx.load_verify_locations(cafile=extra)
                self._ssl_ctx = ctx

            connector = aiohttp.TCPConnector(
                limit_per_host=(
                    self._conf.connections_per_host
                    if self._conf.connections_per_host > 0
                    else None
                ),
                ssl=self._ssl_ctx,
                ttl_dns_cache=self._conf.ttl_dns_cache,
                resolver=_build_dns_resolver(),
                socket_factory=(
                    None if self._conf.consenti_rete_privata else _socket_solo_pubblico
                ),
            )
            self._session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(
                    total=self._conf.timeout_sec,
                    connect=self._conf.timeout_sec
                    / 3,  # se non risponde in 1/3 del timeout, è giù
                ),
                connector=connector,
                cookie_jar=_CookiePerVisita(),
            )

        return self._session

    async def close(self) -> None:
        """Chiude la sessione HTTP: va chiamata allo shutdown del bot."""
        if self._session and not self._session.closed:
            await self._session.close()
            self._session = None
