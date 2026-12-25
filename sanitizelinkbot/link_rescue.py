from __future__ import annotations

# link_rescue.py — recupera l'URL vero quando è nascosto dentro un altro URL.
# Tre casi, tutti risolti senza richieste HTTP:
#   - wrapper con una codifica propria (Bing, Yahoo, Proofpoint, Substack), che le regex
#     di ClearURLs/Debounce non sanno esprimere. I wrapper "semplici" (?url=https...)
#     stanno invece in custom_providers.json, alla voce "redirections";
#   - muri di login e captcha: il sito manda il bot su una pagina di accesso e conserva
#     la destinazione in un parametro (next=, continue=...);
#   - pagine di consenso ai cookie di Google e YouTube.

import base64
import json
import re
from typing import Optional
from urllib.parse import parse_qs, unquote, urljoin, urlsplit

_SCHEMI_WEB = ("http://", "https://")


def _solo_web(candidato: str | None) -> Optional[str]:
    return candidato if candidato and candidato.startswith(_SCHEMI_WEB) else None


def _base64url(testo: str) -> str:
    return base64.urlsafe_b64decode(testo + "=" * (-len(testo) % 4)).decode("utf-8")


def _primo(query: str, nome: str) -> str:
    return parse_qs(query).get(nome, [""])[0]


# ---------------------------------------------------------------------------
# Wrapper con codifica propria
# ---------------------------------------------------------------------------


def _bing(parti) -> Optional[str]:
    """bing.com/ck/a?...&u=a1<base64url>"""
    if not parti.path.startswith("/ck/"):
        return None
    valore = _primo(parti.query, "u")
    return _base64url(valore[2:]) if valore.startswith("a1") else None


def _yahoo(parti) -> Optional[str]:
    """r.search.yahoo.com/.../RU=<url codificato>/RK=..."""
    trovato = re.search(r"/RU=([^/]+)", parti.path)
    return unquote(trovato.group(1)) if trovato else None


def _proofpoint(parti) -> Optional[str]:
    """urldefense.com e urldefense.proofpoint.com, versioni 1, 2 e 3."""
    if parti.path.startswith("/v1/"):
        return _primo(parti.query, "u")
    if parti.path.startswith("/v2/"):
        # La v2 usa "-" al posto di "%" e "_" al posto di "/"
        return unquote(_primo(parti.query, "u").replace("-", "%").replace("_", "/"))
    trovato = re.match(r"/v3/__(.+?)__;([^!]*)!", parti._replace(scheme="", netloc="", fragment="").geturl())
    if not trovato:
        return None
    # La v3 mette "*" al posto dei caratteri speciali e li elenca, in base64, dopo "__;".
    # "**X" è una sequenza compressa: non la interpretiamo, ci penserà il redirect HTTP.
    url, sostituiti = trovato.groups()
    if "**" in url:
        return None
    caratteri = iter(_base64url(sostituiti)) if sostituiti else iter(())
    url = re.sub(r"\*", lambda _: next(caratteri, "*"), url)
    return re.sub(r"^(https?):/(?!/)", r"\1://", url)


def _substack(parti) -> Optional[str]:
    """substack.com/redirect/2/<base64url di un JSON {"e": url}>[.firma]"""
    trovato = re.match(r"/redirect/2/([\w-]+)", parti.path)
    return json.loads(_base64url(trovato.group(1))).get("e") if trovato else None


_WRAPPER = (
    (re.compile(r"(?:^|\.)bing\.com$"), _bing),
    (re.compile(r"^r\.search\.yahoo\.com$"), _yahoo),
    (re.compile(r"^urldefense(?:\.proofpoint)?\.com$"), _proofpoint),
    (re.compile(r"(?:^|\.)substack\.com$"), _substack),
)


def smonta_wrapper_codificato(url: str) -> str:
    """URL di destinazione se url è uno dei wrapper noti, altrimenti url invariato."""
    try:
        parti = urlsplit(url)
        host = parti.hostname or ""
        for schema_host, estrai in _WRAPPER:
            if schema_host.search(host):
                return _solo_web(estrai(parti)) or url
    except Exception:
        pass  # codifica inattesa: meglio il wrapper intatto di un URL inventato
    return url


# ---------------------------------------------------------------------------
# Muri di login e captcha
# ---------------------------------------------------------------------------

_RE_PERCORSO_MURO = re.compile(
    r"(?:^|/)(?:log[-_]?in|sign[-_]?in|servicelogin|authwall|sorry|checkpoint"
    r"|captcha|das_captcha|global-identity(?:-2)?|consent|cookiewall|collectconsent)"
    r"(?:[/.]|$)",
    re.IGNORECASE,
)
_PARAMETRI_RITORNO = (
    "next",
    "continue",
    "session_redirect",
    "sessionredirect",
    "redirect_after_login",
    "redirect_url",
    "redirecturl",
    "redirect_uri",
    "redirect_to",
    "redirect",
    "return_to",
    "returnto",
    "return_url",
    "returnurl",
    "return",
    "dest",
    "destination",
    "goto",
    "url",
)
# Con uno di questi la pagina di login fa qualcosa di suo: saltarla romperebbe il link
_PARAMETRI_ACCESSO = frozenset(
    {"client_id", "response_type", "samlrequest", "state", "token", "code", "ticket", "otp", "invite", "key"}
)
_SECONDI_LIVELLI = frozenset({"co", "com", "org", "net", "gov", "edu", "ac"})


def dominio_base(url: str) -> str:
    """Dominio registrabile approssimato: "m.esempio.co.uk" → "esempio.co.uk"."""
    etichette = (urlsplit(url).hostname or "").split(".")
    quante = (
        3
        if len(etichette) > 2
        and len(etichette[-1]) == 2
        and etichette[-2] in _SECONDI_LIVELLI
        else 2
    )
    return ".".join(etichette[-quante:])


def e_un_muro(url: str) -> bool:
    """True se l'URL ha la forma di una pagina di accesso, consenso o captcha."""
    return bool(_RE_PERCORSO_MURO.search(urlsplit(url).path))


def _ritorno(muro: str, siti_ammessi: set[str] | None) -> Optional[str]:
    """La pagina a cui il muro riporterebbe, se sta in uno dei siti ammessi (None = tutti)."""
    parametri = {k.lower(): v[0] for k, v in parse_qs(urlsplit(muro).query).items()}
    for nome in _PARAMETRI_RITORNO:
        valore = parametri.get(nome)
        # I browser leggono "\\" come "/": un valore che la contiene è ambiguo, si scarta
        if not valore or "\\" in valore or not valore.startswith(("/", *_SCHEMI_WEB)):
            continue
        candidato = urljoin(muro, valore)
        if e_un_muro(candidato):
            continue
        if siti_ammessi is not None and dominio_base(candidato) not in siti_ammessi:
            continue
        # Tornare alla sola home significa aver perso il contenuto: si tenta altro
        if urlsplit(candidato).path not in ("", "/") or urlsplit(candidato).query:
            return candidato
    return None


def oltre_il_login_incollato(url: str) -> str:
    """Chi copia il link dalla pagina di login del sito voleva la pagina dietro: la restituisce se è
    dello stesso sito. Un accesso con parametri propri (OAuth, inviti, codici) resta com'è."""
    try:
        if not e_un_muro(url):
            return url
        nomi = {k.lower() for k in parse_qs(urlsplit(url).query, keep_blank_values=True)}
        if nomi & _PARAMETRI_ACCESSO or "oauth" in urlsplit(url).path.lower():
            return url
        return _ritorno(url, {dominio_base(url)}) or url
    except ValueError:
        return url


def aggira_muro(url_finale: str, url_partenza: str) -> Optional[str]:
    """Destinazione vera se il redirect è finito su un muro, None se non è un muro.

    Vale solo se ci siamo arrivati per redirect (un login incollato passa da oltre_il_login_incollato).
    La destinazione deve appartenere allo stesso sito del muro o a quello di partenza (fa eccezione google.com/sorry, che protegge anche YouTube e altri), così un
    parametro costruito ad arte non può sostituire il link con uno di un sito estraneo.
    """
    if not e_un_muro(url_finale) or e_un_muro(url_partenza):
        return None

    da_google = dominio_base(url_finale) == "google.com" and "/sorry" in url_finale
    siti = None if da_google else {dominio_base(url_finale), dominio_base(url_partenza)}
    destinazione = _ritorno(url_finale, siti)
    if destinazione:
        return destinazione

    # Nessun parametro utile: il link di partenza vale più della pagina di login del suo
    # stesso sito. Uno shortener che porta altrove, invece, puntava davvero a quel login.
    if dominio_base(url_partenza) == dominio_base(url_finale):
        return url_partenza
    return None


# ---------------------------------------------------------------------------
# Pagine di consenso ai cookie
# ---------------------------------------------------------------------------

# Domini che servono una pagina di consenso/interstitial GDPR anziché la destinazione reale, anche
# nazionali (consent.google.it, consent.google.co.uk).
# L'URL reale si trova nel parametro "continue=" della query string.
# Esempio: consent.google.com/m?continue=https://maps.google.com/maps?q=...
_RE_CONSENSO = re.compile(r"consent\.(?:google|youtube)\.(?:com|[a-z]{2}|com?\.[a-z]{2})")


def e_un_consenso(url: str) -> bool:
    return bool(_RE_CONSENSO.fullmatch(urlsplit(url).netloc.lower()))


def destinazione_consenso(url: str) -> str | None:
    """Restituisce l'URL reale dal parametro continue= di una pagina di consenso nota, o None."""
    try:
        parts = urlsplit(url)
        if not e_un_consenso(url):
            return None
        for raw_param in parts.query.split("&"):
            param_key, _, param_val = raw_param.partition("=")
            if param_key != "continue" or not param_val:
                continue
            candidate = unquote(param_val)  # preserva ogni "+" letterale nell'URL estratto
            if candidate.startswith(("http://", "https://")):
                return candidate
    except Exception:
        pass
    return None
