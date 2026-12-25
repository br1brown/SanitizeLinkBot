from __future__ import annotations

# url_cleaner.py — trasforma gli URL in base alle regole, senza richieste di rete.
#
# Quanto è sicuro ciascun passo:
#   unwrap, clean_with_clearurls, strip_tracking_params   regole certe, usabili sempre
#   strip_ambiguous, strip_all_query                      tentativi: il risultato va validato

import re
from collections.abc import Callable, Iterable

from .clearurls_loader import ClearUrlsLoader
from .debounce_loader import DebounceLoader
from .link_rescue import smonta_wrapper_codificato
from .query_tools import filtra_coppie, filtra_query, nome_parametro, nomi_parametri

_PARAMETRI_RICERCA = frozenset(
    {"q", "query", "search", "search_query", "keyword", "keywords", "k", "s"}
)


class UrlCleaner:
    """Applica keys.json, ClearURLs, Debounce e custom_providers.json a un URL."""

    def __init__(
        self,
        *,
        exact_keys: Iterable[str],
        prefix_keys: Iterable[str],
        ends_with: Iterable[str],
        frag_keys: Iterable[str],
        ambiguous_keys: Iterable[str] = (),
        ambiguous_ends_with: Iterable[str] = (),
        content_keys: Iterable[str] = (),
        max_unwrap_hops: int = 3,
        clearurls: ClearUrlsLoader | None = None,
        debounce: DebounceLoader | None = None,
    ) -> None:
        # Nessun lock necessario sui loader: usano uno swap atomico internamente
        self.clearurls = clearurls
        self.debounce = debounce
        self._max_hop = max_unwrap_hops

        # Lowercase immediato: i nomi dei parametri URL sono case-insensitive (RFC 3986)
        self.EXACT_KEYS = set(map(str.lower, exact_keys or set()))

        # Consolidamento regex per PREFIX e SUFFIX: un solo match vs N startswith()
        prefixes = [re.escape(k.lower()) for k in (prefix_keys or ())]
        self._PREFIX_RE = re.compile(f"^(?:{'|'.join(prefixes)})") if prefixes else None

        suffixes = [re.escape(k.lower()) for k in (ends_with or ())]
        self._SUFFIX_RE = re.compile(f"(?:{'|'.join(suffixes)})$") if suffixes else None

        # Chiavi che a volte tracciano e a volte sono contenuto ("cid", "u", "*_id"): si
        # tolgono solo se la pagina senza di esse risulta provatamente la stessa
        self._ambigue = {k.lower() for k in ambiguous_keys}
        self._suffissi_ambigui = tuple(s.lower() for s in ambiguous_ends_with)
        # Chiavi che identificano il contenuto ("v", "id", "page"): non si toccano mai per
        # tentativi. Un tracker noto o una regola di dominio con lo stesso nome vince comunque.
        self._contenuto = {k.lower() for k in content_keys}

        self.FRAG_KEYS = tuple(rule_key.lower() for rule_key in (frag_keys or ()))

    def is_key_to_remove(self, key: str) -> bool:
        """True se il parametro è un tracker certo: match esatto, prefisso o suffisso."""
        lowered_key = (key or "").lower()
        if lowered_key in self.EXACT_KEYS:
            return True
        if self._PREFIX_RE and self._PREFIX_RE.match(lowered_key):
            return True
        if self._SUFFIX_RE and self._SUFFIX_RE.search(lowered_key):
            return True
        return False

    def _e_contenuto(self, key: str, providers: list) -> bool:
        """True se il parametro identifica il contenuto, ovunque o su questo dominio."""
        return key.lower() in self._contenuto or ClearUrlsLoader.is_param_kept(
            key, providers
        )

    def _e_ambigua(self, key: str) -> bool:
        lowered_key = key.lower()
        return lowered_key in self._ambigue or lowered_key.endswith(self._suffissi_ambigui)

    def _providers(self, url: str) -> list:
        if self.clearurls is None or not self.clearurls.is_loaded:
            return []
        return self.clearurls.find_providers(url)

    def unwrap(self, url: str) -> str:
        """Estrae l'URL vero da link wrapper (es. l.facebook.com?u=...) senza richieste HTTP.
        Combina ClearURLs, la lista Debounce di Brave e i wrapper con codifica propria, in ciclo: l'output di una fonte
        può essere a sua volta un wrapper per l'altra.
        """
        current_url = url
        for _ in range(self._max_hop):
            next_url = self._unwrap_via_clearurls(current_url)
            if next_url == current_url:
                next_url = self._unwrap_via_debounce(current_url)
            if next_url == current_url:
                next_url = smonta_wrapper_codificato(current_url)
            if next_url == current_url:
                break
            current_url = next_url
        return current_url

    def _unwrap_via_clearurls(self, url: str) -> str:
        if self.clearurls is None or not self.clearurls.is_loaded:
            return url
        providers = self.clearurls.find_providers(url)
        extracted = self.clearurls.apply_redirections(url, providers)
        return extracted if extracted else url

    def _unwrap_via_debounce(self, url: str) -> str:
        if self.debounce is None or not self.debounce.is_loaded:
            return url
        extracted = self.debounce.extract_target(url)
        return extracted if extracted else url

    def clean_with_clearurls(self, url: str) -> str:
        """Rimuove parametri tracker specifici del dominio (es. Amazon "tag=", YouTube "feature=").
        keys.json non può coprire questi perché rimuovere "tag" da qualsiasi URL sarebbe sbagliato.
        """
        if self.clearurls is None or not self.clearurls.is_loaded:
            return url
        providers = self.clearurls.find_providers(url)
        if not providers:
            return url
        return self.clearurls.apply_cleaning(url, providers)

    def strip_tracking_params(self, url: str) -> str:
        """Rimuove parametri tracker universali (utm_*, fbclid, gclid, ecc.) presenti su qualsiasi sito.
        Complementa clean_with_clearurls che copre invece i tracker specifici per dominio.
        """
        try:
            providers = self._providers(url)

            def da_rimuovere(chiave: str) -> bool:
                return self.is_key_to_remove(chiave) and not ClearUrlsLoader.is_param_kept(
                    chiave, providers
                )

            senza_frammento, _, frammento = url.partition("#")
            pulito = filtra_query(
                self._ripara_separatori(senza_frammento, da_rimuovere), da_rimuovere
            )
            nuovo_frammento = self._pulisci_frammento(frammento)
            return pulito + (f"#{nuovo_frammento}" if nuovo_frammento else "")
        except Exception:
            return url  # URL malformato: restituiamo intatto

    @staticmethod
    def _ripara_separatori(url: str, da_rimuovere: Callable[[str], bool]) -> str:
        """Toglie i tracker incollati male da chi genera il link, invisibili a un parser:
        "?id=1?utm_source=x" (doppio "?") e "/pagina&utm_source=x" (nessun "?").
        """
        base, interrogativo, query = url.partition("?")
        if not interrogativo:
            percorso, *coppie = base.split("&")
            tenute = [
                c for c in coppie if not ("=" in c and da_rimuovere(nome_parametro(c)))
            ]
            return "&".join([percorso, *tenute])

        coppie = []
        for coppia in query.split("&"):
            testa, secondo, coda = coppia.partition("?")
            # "://" prima del secondo "?": è un URL annidato, la sua query non è la nostra
            if (
                secondo
                and "=" in coda
                and "://" not in testa
                and da_rimuovere(nome_parametro(coda))
            ):
                coppia = testa
            coppie.append(coppia)
        return f"{base}?{'&'.join(coppie)}"

    def _pulisci_frammento(self, frammento: str) -> str:
        """Alcuni tracker usano il fragment invece della query (es. #utm_source=newsletter)."""
        if not frammento:
            return ""
        minuscolo = frammento.lstrip("#").lower()
        # Logica conservativa: via l'intero fragment solo se è un match esatto, se segue il
        # pattern "chiave=valore", o se la chiave di tracking finisce già con un separatore
        # (es. "utm_"). Evita di rompere link Wikipedia tipo #Referenze.
        for chiave in self.FRAG_KEYS:
            if (
                minuscolo == chiave
                or minuscolo.startswith(chiave + "=")
                or (chiave.endswith(("_", "-", ".")) and minuscolo.startswith(chiave))
            ):
                return ""
        # Rotte delle app a pagina singola: "#/prodotto?id=1&utm_source=x"
        rotta, interrogativo, query = frammento.partition("?")
        if interrogativo:
            pulita = filtra_coppie(query, self.is_key_to_remove)
            return f"{rotta}?{pulita}" if pulita else rotta
        return frammento

    def strip_ambiguous(self, url: str) -> str:
        """Toglie i parametri ambigui. Il risultato va SEMPRE validato prima di usarlo."""
        providers = self._providers(url)
        return filtra_query(
            url, lambda k: self._e_ambigua(k) and not self._e_contenuto(k, providers)
        )

    @staticmethod
    def e_una_ricerca(url: str) -> bool:
        """True se la query contiene una ricerca. Il titolo ("gatti - Cerca") resta uguale anche
        togliendo filtri, scheda e pagina: lì non prova che un parametro sconosciuto sia inutile."""
        return any(nome.lower() in _PARAMETRI_RICERCA for nome in nomi_parametri(url))

    def strip_all_query(self, url: str) -> str:
        """Toglie ogni parametro non riconosciuto come contenuto, qualunque sia il suo nome.

        Complementa strip_tracking_params (che rimuove solo chiavi note): cattura anche
        tracker mai visti prima e assenti da keys.json/ClearURLs (es. Instagram "stkn" —
        un nuovo parametro di share scoperto dopo che "igsh"/"igshid" erano già in lista).
        Il risultato va SEMPRE validato con PageSignals prima di usarlo.
        """
        providers = self._providers(url)
        return filtra_query(url, lambda k: not self._e_contenuto(k, providers))
