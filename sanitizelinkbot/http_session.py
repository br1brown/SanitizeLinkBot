from __future__ import annotations

# http_session.py — sessione HTTP condivisa da tutto il bot: TLS, DNS, limiti e timeout.

import os
import ssl

import aiohttp
import certifi

from .app_config import AppConfig
from .utils import logger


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
            )
            self._session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(
                    total=self._conf.timeout_sec,
                    connect=self._conf.timeout_sec
                    / 3,  # se non risponde in 1/3 del timeout, è giù
                ),
                connector=connector,
            )

        return self._session

    async def close(self) -> None:
        """Chiude la sessione HTTP: va chiamata allo shutdown del bot."""
        if self._session and not self._session.closed:
            await self._session.close()
            self._session = None
