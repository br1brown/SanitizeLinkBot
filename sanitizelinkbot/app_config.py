from __future__ import annotations

# app_config.py — configurazione dell'applicazione caricata da variabili d'ambiente.

import os
import logging
from dataclasses import dataclass

from .utils import logger


def _get_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    # Set-lookup O(1); gestisce varianti comuni: "true", "1", "yes", "on"
    return str(raw).strip().lower() in {"1", "true", "t", "yes", "y", "on"}


def _get_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise RuntimeError(f"Invalid int for {name}: {raw!r}") from exc


def _normalize_log_level(level_value: str | None) -> str | None:
    if not level_value:
        return None
    if level_value.isdigit():
        # Supporta livelli numerici (es. LOG_LEVEL=10 → "DEBUG")
        name = logging.getLevelName(int(level_value))
        return name if isinstance(name, str) and name.isupper() else "INFO"
    candidate = level_value.strip().upper()
    # Whitelist: fallback a INFO per valori sconosciuti invece di far crashare
    return (
        candidate
        if candidate in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
        else "INFO"
    )


@dataclass
class AppConfig:
    max_concurrency: int  # URL elaborati in parallelo in sanitize_batch
    cache_max_size: int  # dimensione della cache LRU degli URL già elaborati
    connections_per_host: int  # connessioni HTTP simultanee verso lo stesso host
    max_redirects: int  # massimo redirect HTTP seguiti (passato ad aiohttp)
    timeout_sec: int  # timeout totale per ogni richiesta HTTP
    ttl_dns_cache: int  # TTL della cache DNS in secondi
    valida_link_post_pulizia: (
        bool  # se True, verifica che l'URL pulito punti alla stessa pagina
    )
    max_unwrap_hops: int  # hop massimi nello smontaggio dei link wrapper (ClearURLs + Debounce)
    max_consent_hops: int  # hop massimi nel seguire interstitial di consenso incatenati
    scanmalware_api_key: str | None  # Chiave API ScanMalware.com (opzionale: alza solo il rate limit)
    log_level: str | None
    aggressive_query_strip: bool = (
        True  # se True, tenta di rimuovere l'intera query string (non solo i tracker noti)
        # prima della pulizia standard, verificando via PageSignals che la pagina sia la stessa:
        # copre i tracker nuovi/sconosciuti (non ancora in keys.json/ClearURLs) senza bisogno
        # di aggiungerli uno per uno appena vengono scoperti.
    )
    cache_ttl_sec: int = 24 * 3600  # validità di un risultato in cache
    consenti_rete_privata: bool = False  # se True apre anche localhost e reti private

    @classmethod
    def load(cls) -> "AppConfig":
        """Carica la configurazione da variabili d'ambiente con i default documentati nel README."""
        logger.debug("Caricamento della configurazione dalle variabili d'ambiente")
        conf = cls(
            max_concurrency=_get_int("BATCH_MAX_CONCURRENCY", 6),
            cache_max_size=_get_int("CACHE_MAX_SIZE", 1000),
            connections_per_host=_get_int("HTTP_CONNECTIONS_PER_HOST", 10),
            max_redirects=_get_int("HTTP_MAX_REDIRECTS", 30),
            timeout_sec=_get_int("HTTP_TIMEOUT_SEC", 30),
            ttl_dns_cache=_get_int("HTTP_TTL_DNS_CACHE", 60),
            valida_link_post_pulizia=_get_bool("HTTP_VALIDA_LINK_POST_PULIZIA", True),
            max_unwrap_hops=_get_int("MAX_UNWRAP_HOPS", 3),
            max_consent_hops=_get_int("MAX_CONSENT_HOPS", 3),
            scanmalware_api_key=os.getenv("SCANMALWARE_API_KEY") or None,
            log_level=_normalize_log_level(os.getenv("LOG_LEVEL", "INFO")),
            aggressive_query_strip=_get_bool("HTTP_AGGRESSIVE_QUERY_STRIP", True),
            cache_ttl_sec=_get_int("CACHE_TTL_SEC", 24 * 3600),
            consenti_rete_privata=_get_bool("HTTP_CONSENTI_RETE_PRIVATA", False),
        )
        logger.info("Configurazione dell'applicazione caricata da ENV")
        logger.debug("Dettagli configurazione %s", conf)
        return conf

    def __repr__(self) -> str:
        return (
            f"AppConfig(max_concurrency={self.max_concurrency}, cache_max_size={self.cache_max_size}, "
            f"connections_per_host={self.connections_per_host}, max_redirects={self.max_redirects}, "
            f"timeout_sec={self.timeout_sec}, ttl_dns_cache={self.ttl_dns_cache}, "
            f"valida_link_post_pulizia={self.valida_link_post_pulizia}, max_unwrap_hops={self.max_unwrap_hops}, "
            f"max_consent_hops={self.max_consent_hops}, scanmalware_api_key={'***' if self.scanmalware_api_key else None}, "
            f"log_level={self.log_level}, aggressive_query_strip={self.aggressive_query_strip}, "
            f"cache_ttl_sec={self.cache_ttl_sec}, consenti_rete_privata={self.consenti_rete_privata})"
        )
