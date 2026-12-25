from __future__ import annotations

# head_parser.py — legge dalla <head> di una pagina ciò che serve al sanitizer.
#
# Niente parser HTML completo: si isolano i singoli tag e se ne leggono gli attributi.
# A differenza di una regex unica per tag, l'ordine degli attributi, il tipo di virgolette
# (o la loro assenza) e un apostrofo dentro il valore non contano.

import html
import re
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urljoin, urlsplit

# La pagina è input non fidato, e il bot gira su un solo thread: un'analisi quadratica su 1 MB
# costruito ad arte bloccherebbe tutte le chat. Per questo il testo si scorre UNA volta sola
# (_scorri) e ogni regex lavora su un tratto di lunghezza limitata.
_MAX_TAG = 8192  # oltre, un singolo <meta>/<link> non è credibile
_MAX_TAG_ROTTI = 50  # dopo tanti tag mai chiusi la pagina è spazzatura
_MAX_URL = 8192

_RE_INIZIO = re.compile(r"<(!--|/noscript|(?:noscript|title|meta|link|html)(?=[\s>/]))", re.IGNORECASE)
_RE_CORPO_TAG = re.compile(r"""(?:[^>"']|"[^"]*"|'[^']*')*>""")
_RE_FINE_TITLE = re.compile(r"</title\s*>", re.IGNORECASE)
_RE_ATTRIBUTO = re.compile(
    r"""(?<![\w:.-])([a-zA-Z][\w:.-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))"""
)
_RE_AMP = re.compile(r"(?:^|\s)(?:amp|⚡)(?=[\s=>/])", re.IGNORECASE)
# Niente "(.+?)\s*$": su un content pieno di spazi sarebbe quadratica. Gli spazi li toglie strip()
_RE_REFRESH = re.compile(r"^\s*(\d{1,9})(?:\.\d*)?\s*[;,]\s*(?:url\s*=\s*)?(?!url\s*=)(\S.*)$", re.IGNORECASE | re.DOTALL)

# Redirect JavaScript scritti come stringa letterale: location = "...", location.href = "...",
# location.replace("...") e location.assign("..."), anche con window./document./top. davanti e
# con le barre protette ("https:\/\/"). Esclusi gli URL composti a runtime
# ("https://..." + location.search): la sola parte scritta perderebbe il resto.
_RE_JS_REDIRECT = re.compile(
    r"""(?<![\w.$])(?:(?:window|document|top|self|parent)\.)*location"""
    r"""(?:(?:\.href)?\s*=\s*|\.(?:replace|assign)\(\s*)"""
    r"""(["'])(https?:(?:\\?/){2}[^"'\s]+)\1(?!\s*\+)""",
    re.IGNORECASE,
)

# Oltre questa attesa un meta refresh non è un redirect ma un aggiornamento periodico
# (tipico delle home dei giornali: content="1800;url=/")
_MAX_ATTESA_REFRESH_SEC = 10


@dataclass
class HeadInfo:
    canonical: Optional[str] = None
    og_url: Optional[str] = None
    titoli: list[str] = field(default_factory=list)  # <title>, og:title, twitter:title
    amp: bool = False
    redirect: Optional[str] = None  # destinazione di un meta refresh o redirect JS


def _attributi(testo: str) -> dict[str, str]:
    return {
        nome.lower(): html.unescape(doppie or singole or nude)
        for nome, doppie, singole, nude in _RE_ATTRIBUTO.findall(testo)
    }


@dataclass
class _Scansione:
    tag: list[tuple[str, dict[str, str]]] = field(default_factory=list)
    tag_noscript: list[tuple[str, dict[str, str]]] = field(default_factory=list)
    titolo: Optional[str] = None
    amp: bool = False


def _scorri(testo: str) -> _Scansione:
    """Raccoglie in un solo passaggio i tag che interessano, saltando i commenti."""
    esito = _Scansione()
    pos = rotti = 0
    in_noscript = False
    cerca_titolo = True
    while rotti < _MAX_TAG_ROTTI:
        inizio = _RE_INIZIO.search(testo, pos)
        if not inizio:
            break
        nome, pos = inizio.group(1).lower(), inizio.end()
        if nome == "!--":
            fine = testo.find("-->", pos)
            if fine < 0:
                break  # commento mai chiuso: il resto non è markup
            pos = fine + 3
            continue
        if nome in ("noscript", "/noscript"):
            in_noscript = nome == "noscript"
            continue
        if nome == "title" and not cerca_titolo:
            continue
        corpo = _RE_CORPO_TAG.match(testo, pos, pos + _MAX_TAG)
        if not corpo:
            rotti += 1
            continue
        pos = corpo.end()
        if nome == "title":
            fine_titolo = _RE_FINE_TITLE.search(testo, pos)
            cerca_titolo = False  # conta il primo, e senza chiusura non ce ne sono altri
            if fine_titolo:
                esito.titolo = testo[pos : fine_titolo.start()]
                pos = fine_titolo.end()
        elif nome == "html":
            esito.amp = esito.amp or bool(_RE_AMP.search(corpo.group()))
        else:
            elenco = esito.tag_noscript if in_noscript else esito.tag
            elenco.append((nome, _attributi(corpo.group())))
    return esito


def _risolvi(base: str, riferimento: str) -> Optional[str]:
    """URL assoluto, o None se il valore scritto nella pagina non è un URL web utilizzabile."""
    try:
        url = urljoin(base, riferimento.strip())
        parti = urlsplit(url)
        parti.port  # solleva ValueError se la porta è malformata
    except ValueError:
        return None
    valido = parti.scheme in ("http", "https") and parti.hostname and len(url) <= _MAX_URL
    return url if valido else None


def _senza_frammento(url: str) -> str:
    return url.partition("#")[0]


def _meta_refresh(tag: list[tuple[str, dict[str, str]]], url: str) -> Optional[str]:
    for nome, attr in tag:
        if nome != "meta" or attr.get("http-equiv", "").lower() != "refresh":
            continue
        trovato = _RE_REFRESH.match(attr.get("content", ""))
        if not trovato or int(trovato.group(1)) > _MAX_ATTESA_REFRESH_SEC:
            continue
        destinazione = _risolvi(url, trovato.group(2).strip().strip("\"'"))
        if destinazione and _senza_frammento(destinazione) != _senza_frammento(url):
            return destinazione
    return None


def _redirect_js(testo: str, url: str) -> Optional[str]:
    trovato = _RE_JS_REDIRECT.search(testo)
    if not trovato:
        return None
    destinazione = (
        trovato.group(2)
        .replace("\\/", "/")
        .replace("\\u0026", "&")
        .replace("\\x26", "&")
        .replace("\\u003d", "=")
        .replace("\\x3d", "=")
    )
    destinazione = _risolvi(url, destinazione)
    if destinazione and _senza_frammento(destinazione) != _senza_frammento(url):
        return destinazione
    return None


def _stessa_pagina(url_a: str, url_b: str) -> bool:
    a, b = urlsplit(url_a), urlsplit(url_b)
    return (a.hostname, a.path.rstrip("/")) == (b.hostname, b.path.rstrip("/"))


def leggi_head(testo: str, url: str) -> HeadInfo:
    """Estrae canonical, titoli, AMP e redirect lato pagina. url serve a risolvere i relativi."""
    scansione = _scorri(testo)
    tag = scansione.tag
    info = HeadInfo(amp=scansione.amp)

    og_title = twitter_title = None
    for nome, attr in tag:
        if nome == "link":
            if "canonical" in attr.get("rel", "").lower().split() and attr.get("href"):
                info.canonical = info.canonical or _risolvi(url, attr["href"])
            continue
        # property e name sono usati in modo intercambiabile da molti siti
        chiave = (attr.get("property") or attr.get("name") or "").lower()
        contenuto = attr.get("content", "").strip()
        if not contenuto:
            continue
        if chiave == "og:url":
            info.og_url = info.og_url or _risolvi(url, contenuto)
        elif chiave == "og:title":
            og_title = og_title or contenuto
        elif chiave == "twitter:title":
            twitter_title = twitter_title or contenuto
    info.titoli = [
        t for t in (scansione.titolo, og_title, twitter_title) if t
    ]

    info.redirect = _meta_refresh(tag, url)
    if not info.redirect:
        # Dentro <noscript> il refresh è di solito un ripiego verso una versione ridotta
        # dello stesso sito; è un vero redirect (es. t.co) solo se porta altrove.
        candidato = _meta_refresh(scansione.tag_noscript, url)
        if candidato and urlsplit(candidato).hostname != urlsplit(url).hostname:
            info.redirect = candidato
    # Una pagina che si dichiara canonica di sé stessa è contenuto, non un passaggio: lì un
    # "location = ..." appartiene a qualche funzione (login, cambio lingua), non a un redirect
    e_contenuto = bool(info.canonical and _stessa_pagina(info.canonical, url))
    if not info.redirect and not e_contenuto:
        info.redirect = _redirect_js(testo, url)
    return info
