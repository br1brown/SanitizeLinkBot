from __future__ import annotations

# query_tools.py — manipolazione della query string "sul grezzo", senza ricodificarla.
#
# parse_qsl + urlencode riscrive anche i parametri che non tocchiamo ("?foo" → "?foo=",
# "%20" → "+", "~" → "%7E"...) e alcuni server non lo accettano. Qui si tolgono solo le
# coppie indesiderate: ogni byte che resta è identico a quello del mittente.

from collections.abc import Callable
from urllib.parse import unquote_plus

# Parametri che da soli indicano un URL firmato: togliere o spostare anche un solo altro
# parametro può invalidare la firma (link S3, GCS, CloudFront, Akamai...).
_FIRME_SINGOLE = frozenset(
    {
        "x-amz-signature",
        "x-goog-signature",
        "key-pair-id",
        "signature",
        "hmac",
        "hdnts",
        "hdnea",
    }
)
# Combinazioni che indicano una firma solo quando compaiono tutte insieme: i singoli
# nomi sono troppo generici ("is" è un tracker di YouTube, "sig" di Google).
_FIRME_COMBINATE = (
    frozenset({"sig", "se"}),  # Azure Blob Storage (SAS)
    frozenset({"ex", "is", "hm"}),  # CDN di Discord
    frozenset({"oh", "oe"}),  # CDN di Facebook/Instagram
    frozenset({"token", "expires"}),
)


def nome_parametro(coppia: str) -> str:
    """Nome decodificato di una coppia grezza "chiave=valore".
    "amp;" in testa è un residuo di "&amp;" copiato da un sorgente HTML: non fa parte del nome.
    """
    return unquote_plus(coppia.partition("=")[0]).removeprefix("amp;")


def nomi_parametri(url: str) -> list[str]:
    """Nomi (decodificati, nell'ordine originale) di tutti i parametri della query."""
    query = url.partition("#")[0].partition("?")[2]
    return [nome_parametro(coppia) for coppia in query.split("&") if coppia]


def filtra_coppie(testo: str, da_rimuovere: Callable[[str], bool]) -> str:
    """Toglie da "a=1&b=2" le coppie il cui nome soddisfa da_rimuovere."""
    coppie = testo.split("&")
    tenute = [c for c in coppie if not (c and da_rimuovere(nome_parametro(c)))]
    if len(tenute) == len(coppie):
        return testo
    return "&".join(c for c in tenute if c)


def filtra_query(url: str, da_rimuovere: Callable[[str], bool]) -> str:
    """Toglie dalla query dell'URL i parametri il cui nome soddisfa da_rimuovere."""
    senza_frammento, cancelletto, frammento = url.partition("#")
    base, _, query = senza_frammento.partition("?")
    nuova = filtra_coppie(query, da_rimuovere)
    if nuova == query:
        return url
    return base + (f"?{nuova}" if nuova else "") + cancelletto + frammento


def url_firmato(url: str) -> bool:
    """True se la query contiene una firma crittografica: l'URL va lasciato com'è."""
    nomi = {nome.lower() for nome in nomi_parametri(url)}
    return bool(nomi & _FIRME_SINGOLE) or any(f <= nomi for f in _FIRME_COMBINATE)
