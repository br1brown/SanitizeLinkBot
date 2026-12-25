from __future__ import annotations

# page_signals.py — i "segnali" di una pagina e il confronto tra due pagine.
# Nessuna richiesta di rete qui: le fa page_fetcher.py.

import html
import re
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlparse, urlsplit, urlunparse

from .utils import urls_are_semantically_equivalent

# Caratteri zero-width (U+200B..200D, FEFF) usati da alcuni siti per fingerprinting:
# pre-compilata per non ricreare l'automa in _normalize_title.
_RE_ZERO_WIDTH = re.compile(r"[\u200B-\u200D\uFEFF]")

# Oltre questa lunghezza il titolo viene troncato: un messaggio Telegram ha 4096 caratteri
_MAX_TITOLO = 300

# Titoli identici per qualunque URL dello stesso sito: verifiche anti-bot ed errori.
# Non dimostrano che due pagine siano la stessa.
_RE_TITOLO_GENERICO = re.compile(
    r"^(?:just a moment|attention required|access denied|robot check|are you a robot"
    r"|security check|checking your browser|client challenge|please wait|loading|redirecting|forbidden"
    r"|error|log ?in|sign ?in|accedi|captcha|untitled|un momento)\b",
    re.IGNORECASE,
)

# Separatori tipici tra nome del sito e tagline in un <title> generico:
# "Brand - tagline", "Brand | tagline", "Brand: tagline", "Brand • tagline", "Brand (extra)"
_RE_TITLE_SEPARATOR = re.compile(r"\s*[-–|:•(]\s*")


def title_matches_hostname(title: str | None, domain_no_www: str) -> bool:
    """True se il titolo (per intero, o solo il segmento prima di un separatore) è il nome
    host stesso: segnale di placeholder generico, non di contenuto reale. Un titolo assente
    non basta da solo — troppe pagine normali non hanno <title> per altri motivi.
    """
    if not title:
        return False
    titolo_norm = title.strip().lower()
    if not titolo_norm:
        return False
    host_con_spazi = domain_no_www.replace("-", " ")

    def _contenuto_nell_host(frammento: str) -> bool:
        if not frammento:
            return False
        # \b non basta da solo (parole con Unicode/accenti), ma qui host e placeholder
        # sono sempre ASCII: i confini di parola bastano a evitare falsi positivi tipo
        # "x" dentro "example.com"
        pattern = r"(?<![a-z0-9])" + re.escape(frammento) + r"(?![a-z0-9])"
        return bool(re.search(pattern, host_con_spazi, re.IGNORECASE))

    if _contenuto_nell_host(titolo_norm):
        return True

    segmenti = _RE_TITLE_SEPARATOR.split(titolo_norm, maxsplit=1)
    if len(segmenti) < 2:
        return False
    primo_segmento, resto = segmenti[0].strip(), segmenti[1].strip()
    if primo_segmento:
        return _contenuto_nell_host(primo_segmento)

    # Titolo tipo "- YouTube": nessun contenuto prima del separatore, solo il nome
    # del sito dopo. Ancora più chiaramente un placeholder di "Brand - tagline".
    return _contenuto_nell_host(resto)


# PageSignals raccoglie i "segnali" di una pagina per capire se due URL puntano
# allo stesso contenuto. Usato nella validazione post-pulizia: se dopo aver rimosso
# i parametri i segnali corrispondono, la pulizia era sicura; se no, i parametri
# cambiavano il contenuto e il bot restituisce l'URL originale non pulito.
@dataclass
class PageSignals:
    final_url: str  # URL finale dopo tutti i redirect
    url_path: str  # final_url normalizzato (no query, no fragment, lowercase)
    status: int  # codice HTTP risposta
    content_type: str  # MIME type (es. "text/html")
    etag: Optional[
        str
    ]  # header ETag: cambia se il file cambia — segnale più affidabile
    lastmod: Optional[str]  # header Last-Modified
    canonical: Optional[
        str
    ]  # <link rel="canonical"> — la pagina dichiara il suo URL "vero"
    og_url: Optional[str]  # <meta property="og:url"> — proxy di canonical su molti CMS
    title: Optional[str]  # titolo pagina (<title>, og:title, twitter:title)
    chunk_hash: Optional[str]  # SHA-256 dei primi N byte HTML — "stesso contenuto"
    amp: bool = False  # la pagina è una versione AMP: canonical indica quella normale

    @staticmethod
    def _ok(status) -> bool:
        # 401/403 inclusi perché confermano che la risorsa esiste (solo accesso negato)
        return 200 <= status < 300 or 300 <= status < 400 or status in (401, 403)

    def is_url_ok(self) -> bool:
        return self._ok(self.status) and self.final_url.startswith(
            ("http://", "https://")
        )

    def e_verificabile(self) -> bool:
        """True se la risposta è una pagina vera, confrontabile con un'altra.
        Un 403 o un 429 si ottiene identico per qualunque URL del sito: non prova nulla.
        """
        return 200 <= self.status < 300 and self.is_url_ok()

    def _titolo_significativo(self) -> bool:
        """False se il titolo è uguale su tutto il sito (nome del sito, verifica anti-bot...)."""
        if not self.title or _RE_TITOLO_GENERICO.match(self.title):
            return False
        host = urlsplit(self.final_url).netloc.lower().removeprefix("www.")
        return not title_matches_hostname(self.title, host)

    @staticmethod
    def _norm_etag(etag_raw: str | None) -> str | None:
        """Rimuove prefisso W/ (weak ETag) e virgolette per confronti affidabili."""
        if not etag_raw:
            return None
        etag_raw = etag_raw.strip()
        if etag_raw.startswith("W/"):
            etag_raw = etag_raw[2:].strip()
        if len(etag_raw) >= 2 and (
            (etag_raw[0] == etag_raw[-1] == '"') or (etag_raw[0] == etag_raw[-1] == "'")
        ):
            etag_raw = etag_raw[1:-1]
        return etag_raw or None

    @staticmethod
    def _same_html_type(ct_a: str | None, ct_b: str | None) -> bool:
        """text/html e application/xhtml+xml sono equivalenti per i nostri scopi."""
        if not ct_a or not ct_b:
            return True  # beneficio del dubbio se uno dei due manca
        ct_a = ct_a.lower().split(";")[0].strip()
        ct_b = ct_b.lower().split(";")[0].strip()
        htmlish = ("text/html", "application/xhtml+xml")
        return (ct_a in htmlish and ct_b in htmlish) or (ct_a == ct_b)

    @staticmethod
    def _normalize_url_path(url: str | None) -> str | None:
        """URL normalizzato per confronti stabili: lowercase, porta default omessa, no trailing slash, no query/fragment."""
        if not url:
            return None
        try:
            parsato = urlparse(url)
            port = parsato.port or ""
        except ValueError:
            return url  # porta o host malformati: confronto letterale
        scheme = (parsato.scheme or "http").lower()
        host = (parsato.hostname or "").lower()
        # La porta di default non aggiunge informazione e varia tra risposte dello stesso server
        if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
            port = ""
        netloc = host if not port else f"{host}:{port}"
        path = parsato.path or "/"
        if path != "/" and path.endswith("/"):
            path = path[:-1]
        # query="" e fragment="" escludono parametri dal confronto — ci interessano solo scheme+host+path
        return urlunparse((scheme, netloc, path, "", "", ""))

    @staticmethod
    def _no_content(
        url: str, status: int, content_type: str, etag, lastmod
    ) -> "PageSignals":
        """PageSignals senza corpo HTML: per risposte non-2xx o file troppo grandi da scaricare."""
        return PageSignals(
            final_url=url,
            url_path=PageSignals._normalize_url_path(url),
            status=status,
            content_type=content_type,
            etag=etag,
            lastmod=lastmod,
            canonical=None,
            og_url=None,
            title=None,
            chunk_hash=None,
        )

    def equivalent_to(
        self, other: Optional["PageSignals"], check_url: bool = False
    ) -> bool:
        """True se i due PageSignals indicano la stessa pagina.

        Gerarchia dal più al meno affidabile:
          - ETag identico — il server stesso certifica "stesso contenuto"
          - Last-Modified uguale + stesso path — file non cambiato sulla stessa risorsa
          - canonical/og:url identico — la pagina dichiara il suo URL canonico
          - Hash HTML identico + stesso Content-Type — stesso contenuto byte per byte
          - Titolo identico + stesso path — segnale debole (molte pagine diversa hanno lo stesso titolo)
          - Path identico (solo se check_url=True) — ultimo fallback nella validazione post-pulizia
        """
        if not self or not other:
            return False

        etag_self = PageSignals._norm_etag(self.etag)
        etag_otr = PageSignals._norm_etag(other.etag)
        if etag_self and etag_otr and etag_self == etag_otr:
            return True

        # Last-Modified da solo non basta: due pagine diverse sullo stesso server
        # potrebbero avere lo stesso timestamp; richiediamo anche il path uguale
        if (
            self.lastmod
            and other.lastmod
            and self.lastmod == other.lastmod
            and PageSignals._normalize_url_path(self.url_path)
            == PageSignals._normalize_url_path(other.url_path)
        ):
            return True

        # Se non c'è canonical, usiamo og:url come proxy — molti CMS lo impostano uguale
        # La query conta: "/scheda?id=77" e "/scheda" sono due pagine diverse
        canonical_a = self.canonical or self.og_url
        canonical_b = other.canonical or other.og_url
        if (
            canonical_a
            and canonical_b
            and urls_are_semantically_equivalent(canonical_a, canonical_b)
        ):
            return True

        if (
            self.chunk_hash
            and other.chunk_hash
            and self.chunk_hash == other.chunk_hash
            and self._same_html_type(self.content_type, other.content_type)
        ):
            return True

        if (
            self.title
            and other.title
            and self.title == other.title
            and self._titolo_significativo()
            and PageSignals._normalize_url_path(self.url_path)
            == PageSignals._normalize_url_path(other.url_path)
        ):
            return True

        if check_url:
            return PageSignals._normalize_url_path(
                self.url_path
            ) == PageSignals._normalize_url_path(other.url_path)

        return False

    @staticmethod
    def _normalize_title(raw: str | None) -> str | None:
        """Pulisce il titolo per confronti affidabili: unescape HTML, rimozione zero-width chars, collasso spazi."""
        if not raw:
            return None
        txt = html.unescape(raw.strip())
        # Caratteri zero-width (U+200B..200D, FEFF) usati da alcuni siti per fingerprinting:
        # due titoli identici a occhio nudo potrebbero differire nel confronto stringa
        txt = _RE_ZERO_WIDTH.sub("", txt)
        txt = txt.replace("\u00a0", " ")  # non-breaking space → spazio normale
        txt = re.sub(r"\s+", " ", txt).strip()
        if len(txt) > _MAX_TITOLO:
            txt = txt[:_MAX_TITOLO].rstrip() + "…"
        return txt or None
