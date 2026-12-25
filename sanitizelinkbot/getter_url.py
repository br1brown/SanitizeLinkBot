from __future__ import annotations

# getter_url.py — estrae URL da messaggi Telegram o da testo libero.
# Strategia: prima le entità Telegram (più affidabili), poi regex come fallback.

from .utils import logger
import re
from collections.abc import Iterable

import tldextract
from telegram import InlineKeyboardMarkup, MessageEntity

# Lista dei suffissi inclusa nel pacchetto: suffix_list_urls=() evita il download all'avvio
_ESTRAI_TLD = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

# TLD veri che in una frase sono quasi sempre estensioni di file ("leggi il readme.md")
_TLD_ESTENSIONI = frozenset({"md", "py", "sh", "rs", "zip", "mov", "pl", "ps", "cc", "so"})

_PUNTEGGIATURA_FINALE = ".,;:!?…'\"«»“”‘’"
_PARENTESI = {")": "(", "]": "[", "}": "{"}


class GetterUrl:
    """Metodi statici per trovare URL nel testo e nelle entità Telegram."""

    # Regex per estrarre URL da testo libero (fallback quando mancano entità Telegram).
    # Lookbehind negativo (?<![\w@]): evita di matchare email (user@host) e menzioni (@user).
    # Supporta: https://..., www., e domini nudi (example.com/path).
    _URL_REGEX = re.compile(
        r"""
        (?<![\w@])
        (?:
            https?://
          | www\.
          | (?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63})
        )
        [^\s<>"'""()]+
        (?:\([^\s<>"'""()]*\)[^\s<>"'""()]* )*
        """,
        re.IGNORECASE | re.VERBOSE,
    )

    @classmethod
    def extract_urls(cls, text: str | None) -> list[str]:
        """Estrae URL da una stringa con la regex. Usato come fallback se mancano entità Telegram."""
        if not text:
            return []
        candidati = (
            cls._rifila(url_match.group(0)) for url_match in cls._URL_REGEX.finditer(text)
        )
        url_list = [url for url in candidati if cls._plausibile(url)]
        logger.debug("Estratti %d URL dal testo", len(url_list))
        return url_list

    @staticmethod
    def _rifila(url: str) -> str:
        """Toglie la punteggiatura della frase rimasta attaccata: "(vedi https://a.it/x)." """
        while url:
            ultimo = url[-1]
            aperta = _PARENTESI.get(ultimo)
            spaiata = aperta is not None and url.count(ultimo) > url.count(aperta)
            if ultimo not in _PUNTEGGIATURA_FINALE and not spaiata:
                break
            url = url[:-1]
        return url

    @staticmethod
    def _plausibile(url: str) -> bool:
        """Scarta i falsi domini senza schema: "fatto.Poi", "readme.md", "v1.2.x"."""
        if url.lower().startswith(("http://", "https://")):
            return "://" in url and len(url.split("://", 1)[1]) > 0
        host = re.split(r"[/?#:]", url, maxsplit=1)[0]
        parti = _ESTRAI_TLD(host)
        if not (parti.domain and parti.suffix):
            return False
        return host != url or parti.suffix.lower() not in _TLD_ESTENSIONI

    @staticmethod
    def urls_from_buttons(message) -> list[str]:
        """URL dei pulsanti sotto il messaggio (tipici dei post inoltrati dai canali)."""
        tastiera = getattr(message, "reply_markup", None)
        if not isinstance(tastiera, InlineKeyboardMarkup):
            return []
        return [
            pulsante.url
            for riga in tastiera.inline_keyboard
            for pulsante in riga
            if pulsante.url and pulsante.url.lower().startswith(("http://", "https://"))
        ]

    @staticmethod
    def urls_from_entities(
        text: str | None, entities: Iterable[MessageEntity] | None
    ) -> list[str]:
        """Estrae URL dalle entità Telegram di tipo URL o TEXT_LINK.
        Le entità sono più affidabili della regex: Telegram le calcola server-side
        e gestiscono correttamente URL con caratteri non-ASCII e link nascosti sotto testo.
        """
        result: list[str] = []
        if not text or not entities:
            return result
        # offset/length dell'entità sono in unità UTF-16 (standard Telegram), non in code point
        # Python: un carattere fuori dal BMP (es. molte emoji) occupa 2 unità UTF-16 ma 1 solo
        # indice Python, quindi uno slice diretto su "text" si sfasa di una posizione per ogni
        # emoji che precede l'entità. Passiamo perciò da una codifica UTF-16-LE intermedia.
        encoded_text = text.encode("utf-16-le")
        for entity in entities:
            if entity.type == MessageEntity.URL:
                entity_bytes = encoded_text[
                    entity.offset * 2 : (entity.offset + entity.length) * 2
                ]
                result.append(entity_bytes.decode("utf-16-le"))
            elif entity.type == MessageEntity.TEXT_LINK and entity.url:
                result.append(
                    entity.url
                )  # link nascosto sotto testo: l'URL è nell'entità stessa
        if result:
            logger.debug("Trovati %d URL nelle entità Telegram", len(result))
        return result

    @classmethod
    def urls_from_message(cls, message) -> list[str]:
        """Estrae URL da un messaggio Telegram: entità (testo + caption) e pulsanti, poi regex come fallback.
        Gestisce sia messaggi di testo che messaggi con caption (foto, video, documenti).
        """
        collected: list[str] = []
        collected.extend(cls.urls_from_entities(message.text, message.entities))
        collected.extend(
            cls.urls_from_entities(message.caption, message.caption_entities)
        )
        collected.extend(cls.urls_from_buttons(message))

        if collected:
            # dict.fromkeys: deduplicazione O(n) che preserva l'ordine (più efficiente di un set)
            return list(dict.fromkeys(collected))

        # Fallback regex: usato solo se il messaggio non ha entità (es. testo copiato senza formattazione)
        regex_found: list[str] = []
        if getattr(
            message, "text", None
        ):  # getattr difensivo: non tutti i tipi di messaggio hanno .text
            regex_found.extend(cls.extract_urls(message.text))
        if getattr(
            message, "caption", None
        ):  # .caption: testo allegato a foto/video/documenti
            regex_found.extend(cls.extract_urls(message.caption))
        return list(dict.fromkeys(regex_found))
