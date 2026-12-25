"""Test per Sanitizer: metodi non-network e comportamento della cache/batch."""

import pytest
from unittest.mock import AsyncMock, MagicMock, patch
from sanitizelinkbot.sanitizer import Sanitizer
from sanitizelinkbot.chat_prefs import SanitizerOpts


def _opts(show_title=False, show_url=True, use_privacy_frontend=False) -> SanitizerOpts:
    return SanitizerOpts(
        show_url=show_url,
        show_title=show_title,
        use_privacy_frontend=use_privacy_frontend,
    )


# ---------------------------------------------------------------------------
# is_key_to_remove
# ---------------------------------------------------------------------------


class TestIsKeyToRemove:
    def test_exact_match(self, sanitizer):
        assert sanitizer.cleaner.is_key_to_remove("fbclid")
        assert sanitizer.cleaner.is_key_to_remove("utm_source")
        assert sanitizer.cleaner.is_key_to_remove("utm_medium")

    def test_prefix_match(self, sanitizer):
        assert sanitizer.cleaner.is_key_to_remove("utm_campaign")
        assert sanitizer.cleaner.is_key_to_remove("utm_anything_here")

    def test_suffix_match(self, sanitizer):
        assert sanitizer.cleaner.is_key_to_remove("click_tracking")
        assert sanitizer.cleaner.is_key_to_remove("ad_tracking")

    def test_case_insensitive(self, sanitizer):
        assert sanitizer.cleaner.is_key_to_remove("FBCLID")
        assert sanitizer.cleaner.is_key_to_remove("UTM_Source")

    def test_legitimate_param_kept(self, sanitizer):
        assert not sanitizer.cleaner.is_key_to_remove("q")
        assert not sanitizer.cleaner.is_key_to_remove("page")
        assert not sanitizer.cleaner.is_key_to_remove("id")
        assert not sanitizer.cleaner.is_key_to_remove("v")

    def test_empty_key_not_removed(self, sanitizer):
        assert not sanitizer.cleaner.is_key_to_remove("")


# ---------------------------------------------------------------------------
# _strip_tracking_params
# ---------------------------------------------------------------------------


class TestStripTrackingParams:
    def test_removes_exact_key(self, sanitizer):
        result = sanitizer.cleaner.strip_tracking_params(
            "https://example.com/page?fbclid=ABC123&q=python"
        )
        assert "fbclid" not in result
        assert "q=python" in result

    def test_removes_prefix_key(self, sanitizer):
        result = sanitizer.cleaner.strip_tracking_params(
            "https://example.com/?utm_campaign=spring&v=42"
        )
        assert "utm_campaign" not in result
        assert "v=42" in result

    def test_removes_suffix_key(self, sanitizer):
        result = sanitizer.cleaner.strip_tracking_params(
            "https://example.com/?click_tracking=x&page=2"
        )
        assert "click_tracking" not in result
        assert "page=2" in result

    def test_keeps_all_legitimate_params(self, sanitizer):
        url = "https://example.com/search?q=hello&page=2&sort=asc"
        result = sanitizer.cleaner.strip_tracking_params(url)
        assert result == url

    def test_removes_fragment_with_frag_key(self, sanitizer):
        result = sanitizer.cleaner.strip_tracking_params(
            "https://example.com/page#utm_campaign_anchor"
        )
        assert "#" not in result

    def test_keeps_legitimate_fragment(self, sanitizer):
        url = "https://example.com/page#section-2"
        result = sanitizer.cleaner.strip_tracking_params(url)
        assert "#section-2" in result

    def test_keeps_wikipedia_style_fragments(self, conf):
        # 'ref' è una chiave di tracking, ma non deve matchare 'referenze'
        sanitizer = Sanitizer(
            exact_keys=set(), prefix_keys=(), ends_with=(),
            frag_keys=("ref", "fbclid", "utm_"), conf=conf
        )
        url = "https://it.wikipedia.org/wiki/Python#Referenze"
        result = sanitizer.cleaner.strip_tracking_params(url)
        assert "#Referenze" in result

        url = "https://it.wikipedia.org/wiki/Ossido_di_diazoto#Utilizzi"
        result = sanitizer.cleaner.strip_tracking_params(url)
        assert "#Utilizzi" in result

    def test_removes_fragment_with_exact_tracking_key(self, conf):
        sanitizer = Sanitizer(
            exact_keys=set(), prefix_keys=(), ends_with=(),
            frag_keys=("ref", "fbclid", "utm_"), conf=conf
        )
        result = sanitizer.cleaner.strip_tracking_params("https://example.com/page#fbclid")
        assert "#" not in result

    def test_removes_fragment_with_tracking_key_value(self, conf):
        # ref=... deve essere rimosso, ref è in FRAG_KEYS
        sanitizer = Sanitizer(
            exact_keys=set(), prefix_keys=(), ends_with=(),
            frag_keys=("ref", "fbclid", "utm_"), conf=conf
        )
        result = sanitizer.cleaner.strip_tracking_params("https://example.com/page#ref=12345")
        assert "#" not in result

    def test_removes_fragment_with_separator_prefix(self, conf):
        # utm_ è in FRAG_KEYS e finisce con _
        sanitizer = Sanitizer(
            exact_keys=set(), prefix_keys=(), ends_with=(),
            frag_keys=("ref", "fbclid", "utm_"), conf=conf
        )
        result = sanitizer.cleaner.strip_tracking_params("https://example.com/#utm_campaign=winter")
        assert "#" not in result

    def test_empty_query_after_removal(self, sanitizer):
        result = sanitizer.cleaner.strip_tracking_params(
            "https://example.com/?fbclid=x&utm_source=y"
        )
        assert (
            "?" not in result
            or result.endswith("?")
            or "=" not in result.split("?")[-1]
        )

    def test_malformed_url_returned_unchanged(self, sanitizer):
        # URL che non riesce a fare parsing → ritorna l'originale senza eccezioni
        bad = "not_a_url_at_all"
        result = sanitizer.cleaner.strip_tracking_params(bad)
        assert result == bad

    def test_url_without_params_unchanged(self, sanitizer):
        url = "https://example.com/page"
        assert sanitizer.cleaner.strip_tracking_params(url) == url

    def test_preserves_original_encoding_when_nothing_removed(self, sanitizer):
        """Se nessun parametro viene rimosso, l'URL deve essere restituito invariato.

        Bug storico: parse_qsl+urlencode normalizzava la percent-encoding anche per
        i parametri non toccati. Es. q=https://example.com/ diventava
        q=https%3A%2F%2Fexample.com%2F — semanticamente uguale ma string-diverso.
        Impattava URLs tipo Google Search con un URL come valore di q=.
        """
        # URL con un valore di parametro che contiene caratteri speciali non codificati
        url = "https://www.google.com/search?q=https://www.example.com/page?id=42"
        result = sanitizer.cleaner.strip_tracking_params(url)
        # Nessun tracker → URL identico all'originale, encoding preservato
        assert result == url

    def test_encoding_normalized_only_for_changed_params(self, sanitizer):
        """Quando rimuoviamo un tracker, i parametri rimanenti vengono ricodificati.
        Questo è accettabile: l'URL è comunque semanticamente corretto.
        """
        # fbclid è un tracker, q non lo è
        url = "https://www.google.com/search?q=https://example.com/&fbclid=ABC"
        result = sanitizer.cleaner.strip_tracking_params(url)
        assert "fbclid" not in result
        assert "q=" in result
        assert "example.com" in result

    def test_multiple_tracking_params_all_removed(self, sanitizer):
        result = sanitizer.cleaner.strip_tracking_params(
            "https://example.com/?utm_source=x&utm_medium=y&fbclid=z&v=42"
        )
        assert "utm_source" not in result
        assert "utm_medium" not in result
        assert "fbclid" not in result
        assert "v=42" in result


# ---------------------------------------------------------------------------
# keys.json reale: chiavi troppo generiche per stare nella lista globale (kgs, shem,
# shndl, client, sclient, oe, "is"...) sono in custom_providers.json, per dominio —
# vedi tests/test_clearurls_loader.py. Qui restano solo i controlli su cosa NON deve
# esserci in keys.json e su cosa non va mai toccato in generale (contenuto vs tracking).
# ---------------------------------------------------------------------------


class TestRealKeysJson:
    def _load_real_keys(self):
        from sanitizelinkbot.utils import load_json_file, KEYS_PATH

        return load_json_file(KEYS_PATH, required=True)

    def _sanitizer_with_real_keys(self, conf):
        keys = self._load_real_keys()
        return Sanitizer(
            exact_keys=set(keys.get("EXACT_KEYS", [])),
            prefix_keys=tuple(keys.get("PREFIX_KEYS", [])),
            ends_with=tuple(keys.get("ENDS_WITH", [])),
            frag_keys=tuple(keys.get("FRAG_KEYS", [])),
            domain_whitelist=keys.get("DOMAIN_WHITELIST", []),
            conf=conf,
        )

    def test_google_and_youtube_specific_params_not_global(self, conf):
        # kgs/shem/shndl/client/sclient/oe/is sono legati a un dominio preciso (Google o
        # YouTube): devono stare in custom_providers.json, MAI in keys.json, altrimenti
        # si applicherebbero ovunque (è il bug che ha rotto i link Discord con "is").
        sanitizer = self._sanitizer_with_real_keys(conf)
        for risky_key in ("kgs", "shem", "shndl", "client", "sclient", "oe", "is"):
            assert not sanitizer.cleaner.is_key_to_remove(risky_key), (
                f"'{risky_key}' è nella lista globale keys.json: deve stare in "
                "custom_providers.json, legato al dominio giusto"
            )

    def test_discord_cdn_signature_params_kept(self, conf):
        # "is" NON è nella lista globale (nonostante ClearURLs/Rules#192 lo segnali come
        # nuovo tracker di condivisione YouTube): su cdn.discordapp.com "ex"/"is"/"hm" sono
        # una firma HMAC con scadenza che rende valido il link. Rimuovendo anche solo "is"
        # il link Discord smette di funzionare (404) — chiave troppo generica per essere
        # sicura a livello globale, il rischio segnalato quando fu aggiunta si è confermato.
        sanitizer = self._sanitizer_with_real_keys(conf)
        url = (
            "https://cdn.discordapp.com/attachments/123456789/987654321/foto.png"
            "?ex=66f1a2b3&is=66f0517c&hm=deadbeefcafebabe0123456789abcdef"
        )
        result = sanitizer.cleaner.strip_tracking_params(url)
        assert "ex=" in result
        assert "is=" in result
        assert "hm=" in result

    def test_content_identifying_params_kept(self, conf):
        # 'stick' (relazione tra entità nel knowledge panel) e i token 'gaa_*' (accesso
        # gratuito Google News a contenuti a pagamento) non sono tracciamento: rimuoverli
        # cambierebbe cosa viene mostrato o romperebbe l'accesso. Vanno mantenuti.
        sanitizer = self._sanitizer_with_real_keys(conf)
        url = (
            "https://www.nytimes.com/article"
            "?gaa_at=la&gaa_n=AbC&gaa_ts=123&gaa_sig=xyz"
        )
        result = sanitizer.cleaner.strip_tracking_params(url)
        assert "gaa_at" in result
        assert "gaa_n" in result
        assert "gaa_ts" in result
        assert "gaa_sig" in result

        stick_url = "https://www.google.com/search?q=test&stick=Ahjkfjw123"
        stick_result = sanitizer.cleaner.strip_tracking_params(stick_url)
        assert "stick=" in stick_result

    def test_youtube_timestamp_not_removed(self):
        # Bug storico: "t" era in EXACT_KEYS e veniva rimosso da ?v=abc&t=120 senza che
        # la validazione lo rilevasse (la pagina YouTube è identica a prescindere da t).
        exact = [k.lower() for k in self._load_real_keys().get("EXACT_KEYS", [])]
        assert (
            "t" not in exact
        ), "La chiave 't' è in EXACT_KEYS: verrebbe rimosso il timestamp YouTube (?t=120)"

    def test_instagram_igsi_stkn_not_in_global_keys(self):
        # 'igsi' e 'stkn' sono parametri di share Instagram: vivono nel provider dedicato
        # di custom_providers.json, non più nella lista globale keys.json.
        exact = [k.lower() for k in self._load_real_keys().get("EXACT_KEYS", [])]
        assert "igsi" not in exact
        assert "stkn" not in exact


# ---------------------------------------------------------------------------
# destinazione_consenso (funzione modulo-level)
# ---------------------------------------------------------------------------


class TestExtractConsentContinue:
    def test_consent_google_extracts_continue(self):
        from sanitizelinkbot.link_rescue import destinazione_consenso

        # Il valore di continue= è URL-encoded nella query string; unquote() lo decodifica
        url = (
            "https://consent.google.com/m"
            "?continue=https://maps.google.com/maps%3Fq%3D44.6,10.2"
            "&gl=IT&hl=it"
        )
        result = destinazione_consenso(url)
        # unquote() decodifica %3F → ? e %3D → =
        assert result == "https://maps.google.com/maps?q=44.6,10.2"

    def test_non_consent_domain_returns_none(self):
        from sanitizelinkbot.link_rescue import destinazione_consenso

        assert destinazione_consenso("https://www.google.com/search?q=test") is None

    def test_consent_domain_no_continue_param_returns_none(self):
        from sanitizelinkbot.link_rescue import destinazione_consenso

        url = "https://consent.google.com/m?gl=IT&hl=it"
        assert destinazione_consenso(url) is None

    def test_continue_must_be_http(self):
        """continue= con valore non-http non deve essere restituito."""
        from sanitizelinkbot.link_rescue import destinazione_consenso

        url = "https://consent.google.com/m?continue=javascript:alert(1)"
        assert destinazione_consenso(url) is None

    def test_continue_preserves_literal_plus(self):
        """Un '+' letterale nell'URL di destinazione (comune nei link Google Foto/Drive/Maps) non deve diventare uno spazio."""
        from sanitizelinkbot.link_rescue import destinazione_consenso

        url = (
            "https://consent.google.com/m"
            "?continue=https://photos.google.com/share/AF1QipN+abc/def%3Fkey%3Dxyz+123"
            "&gl=IT&hl=it"
        )
        result = destinazione_consenso(url)
        assert result == "https://photos.google.com/share/AF1QipN+abc/def?key=xyz+123"

    def test_consent_youtube_domain_supported(self):
        """consent.youtube.com usa lo stesso meccanismo di consent.google.com."""
        from sanitizelinkbot.link_rescue import destinazione_consenso

        url = "https://consent.youtube.com/d?continue=https%3A%2F%2Fwww.youtube.com%2Fwatch%3Fv%3Dabc123&gl=IT"
        assert (
            destinazione_consenso(url) == "https://www.youtube.com/watch?v=abc123"
        )


# ---------------------------------------------------------------------------
# _unwrap_link_wrapper (con ClearURLs mockato)
# ---------------------------------------------------------------------------


class TestUnwrapLinkWrapper:
    def test_no_clearurls_returns_original(self, sanitizer):
        url = "https://l.facebook.com/l.php?u=https%3A%2F%2Fexample.com"
        assert sanitizer.cleaner.unwrap(url) == url

    def test_clearurls_not_loaded_returns_original(self, sanitizer):
        mock_loader = MagicMock()
        mock_loader.is_loaded = False
        sanitizer.cleaner.clearurls = mock_loader
        url = "https://l.facebook.com/l.php?u=https%3A%2F%2Fexample.com"
        assert sanitizer.cleaner.unwrap(url) == url

    def test_clearurls_returns_extracted_url(self, sanitizer):
        mock_loader = MagicMock()
        mock_loader.is_loaded = True
        mock_loader.find_providers.return_value = [MagicMock()]
        mock_loader.apply_redirections.return_value = "https://example.com"
        sanitizer.cleaner.clearurls = mock_loader
        result = sanitizer.cleaner.unwrap("https://l.facebook.com/l.php?u=...")
        assert result == "https://example.com"

    def test_clearurls_no_match_returns_original(self, sanitizer):
        mock_loader = MagicMock()
        mock_loader.is_loaded = True
        mock_loader.find_providers.return_value = []
        mock_loader.apply_redirections.return_value = None
        sanitizer.cleaner.clearurls = mock_loader
        url = "https://example.com/page"
        assert sanitizer.cleaner.unwrap(url) == url


# ---------------------------------------------------------------------------
# _clean_with_clearurls (con ClearURLs mockato)
# ---------------------------------------------------------------------------


class TestCleanWithClearurls:
    def test_no_clearurls_returns_original(self, sanitizer):
        url = "https://amazon.com/dp/B01?tag=affiliate&pd_rd_r=xyz"
        assert sanitizer.cleaner.clean_with_clearurls(url) == url

    def test_no_providers_returns_original(self, sanitizer):
        mock_loader = MagicMock()
        mock_loader.is_loaded = True
        mock_loader.find_providers.return_value = []
        sanitizer.cleaner.clearurls = mock_loader
        url = "https://unknown-domain.com/?fbclid=x"
        assert sanitizer.cleaner.clean_with_clearurls(url) == url

    def test_apply_cleaning_called_with_providers(self, sanitizer):
        providers = [MagicMock()]
        mock_loader = MagicMock()
        mock_loader.is_loaded = True
        mock_loader.find_providers.return_value = providers
        mock_loader.apply_cleaning.return_value = "https://amazon.com/dp/B01"
        sanitizer.cleaner.clearurls = mock_loader
        result = sanitizer.cleaner.clean_with_clearurls("https://amazon.com/dp/B01?tag=x")
        assert result == "https://amazon.com/dp/B01"
        mock_loader.apply_cleaning.assert_called_once()


# ---------------------------------------------------------------------------
# sanitize_url: schema, mailto/tel, cache
# ---------------------------------------------------------------------------


class TestSanitizeUrl:
    async def test_empty_url_returns_empty(self, sanitizer):
        result = await sanitizer.sanitize_url("", opts=_opts())
        assert result == ("", None)

    async def test_mailto_returned_unchanged(self, sanitizer):
        url = "mailto:user@example.com"
        result, title = await sanitizer.sanitize_url(url, opts=_opts())
        assert result == url
        assert title is None

    async def test_tel_returned_unchanged(self, sanitizer):
        url = "tel:+391234567890"
        result, title = await sanitizer.sanitize_url(url, opts=_opts())
        assert result == url

    async def test_schema_added_if_missing(self, sanitizer):
        sanitizer._sanitize_url_impl = AsyncMock(
            return_value=("https://example.com", None)
        )
        await sanitizer.sanitize_url("example.com", opts=_opts())
        called_url = sanitizer._sanitize_url_impl.call_args[0][0]
        assert called_url.startswith("https://")

    async def test_cache_hit_skips_impl(self, sanitizer):
        sanitizer._sanitize_url_impl = AsyncMock(
            return_value=("https://clean.com", "Titolo")
        )
        opts = _opts()
        r1 = await sanitizer.sanitize_url("https://dirty.com?fbclid=x", opts=opts)
        r2 = await sanitizer.sanitize_url("https://dirty.com?fbclid=x", opts=opts)
        assert r1 == r2
        sanitizer._sanitize_url_impl.assert_called_once()

    async def test_different_opts_different_cache_entries(self, sanitizer):
        sanitizer._sanitize_url_impl = AsyncMock(
            return_value=("https://clean.com", None)
        )
        opts_a = _opts(show_title=False)
        opts_b = _opts(show_title=True)
        await sanitizer.sanitize_url("https://example.com", opts=opts_a)
        await sanitizer.sanitize_url("https://example.com", opts=opts_b)
        assert sanitizer._sanitize_url_impl.call_count == 2


# ---------------------------------------------------------------------------
# sanitize_batch: ordine, dedup, lista vuota
# ---------------------------------------------------------------------------


class TestSanitizeBatch:
    async def test_empty_list_returns_empty(self, sanitizer):
        result = await sanitizer.sanitize_batch(_opts(), [])
        assert result == []

    async def test_only_empty_strings(self, sanitizer):
        result = await sanitizer.sanitize_batch(_opts(), ["", "  ", ""])
        assert all(r == ("", None) for r in result)

    async def test_order_preserved(self, sanitizer):
        async def fake_sanitize(url, *, opts):
            return (f"clean:{url}", None)

        sanitizer.sanitize_url = fake_sanitize
        urls = ["https://a.com", "https://b.com", "https://c.com"]
        result = await sanitizer.sanitize_batch(_opts(), urls)
        assert [r[0] for r in result] == [f"clean:{u}" for u in urls]

    async def test_duplicate_urls_processed_once(self, sanitizer):
        call_count = 0

        async def fake_sanitize(url, *, opts):
            nonlocal call_count
            call_count += 1
            return ("https://clean.com", None)

        sanitizer.sanitize_url = fake_sanitize
        result = await sanitizer.sanitize_batch(
            _opts(), ["https://same.com", "https://same.com", "https://same.com"]
        )
        assert call_count == 1
        assert len(result) == 3
        assert all(r == ("https://clean.com", None) for r in result)

    async def test_mixed_duplicate_and_unique(self, sanitizer):
        async def fake_sanitize(url, *, opts):
            return (f"clean:{url}", None)

        sanitizer.sanitize_url = fake_sanitize
        urls = ["https://a.com", "https://b.com", "https://a.com"]
        result = await sanitizer.sanitize_batch(_opts(), urls)
        assert result[0] == result[2]  # stessa URL → stesso risultato
        assert result[0] != result[1]  # URL diversa → risultato diverso

    async def test_whitelist_url_passes_through(self, sanitizer, conf):
        # Con valida_link_post_pulizia=False e nessuna rete, test del whitelist path
        sanitizer._sanitize_url_impl = AsyncMock(
            return_value=("https://trusted.com/page", None)
        )
        result = await sanitizer.sanitize_batch(_opts(), ["https://trusted.com/page"])
        assert result[0][0] == "https://trusted.com/page"


# ---------------------------------------------------------------------------
# _sanitize_url_impl: fallback su URL originale quando il pulito dà 4xx
# ---------------------------------------------------------------------------


class TestSanitizeUrlImplFallback:
    """Verifica che un URL pulito che restituisce 4xx non venga mai restituito.

    Bug storico: check_url=True confronta solo il path (senza query), quindi
    original e cleaned avevano lo stesso path anche se cleaned dava 404.
    Il fix aggiunge is_url_ok() prima di equivalent_to().
    """

    async def test_cleaned_url_404_returns_original(self, sanitizer):
        from sanitizelinkbot.page_signals import PageSignals
        from sanitizelinkbot.app_config import AppConfig

        # Sanitizer con validazione attiva
        conf_val = AppConfig(
            max_concurrency=2,
            cache_max_size=10,
            connections_per_host=2,
            max_redirects=5,
            timeout_sec=10,
            ttl_dns_cache=60,
            valida_link_post_pulizia=True,
            max_unwrap_hops=3,
            max_consent_hops=3,
            scanmalware_api_key=None,
            log_level="DEBUG",
        )
        san = Sanitizer(
            exact_keys={"fbclid"},
            prefix_keys=(),
            ends_with=(),
            frag_keys=(),
            conf=conf_val,
        )

        # Segnali per l'URL originale: pagina funzionante
        sig_orig = PageSignals(
            final_url="https://example.com/page?fbclid=x&q=test",
            url_path="https://example.com/page",
            status=200,
            content_type="text/html",
            etag=None,
            lastmod=None,
            canonical=None,
            og_url=None,
            title="Pagina di esempio",
            chunk_hash=None,
        )
        # Segnali per l'URL pulito: 404
        sig_clean = PageSignals(
            final_url="https://example.com/page?q=test",
            url_path="https://example.com/page",
            status=404,
            content_type="text/html",
            etag=None,
            lastmod=None,
            canonical=None,
            og_url=None,
            title=None,
            chunk_hash=None,
        )

        san.do_redirect = AsyncMock(return_value=sig_orig)
        with patch(
            "sanitizelinkbot.page_fetcher.PageFetcher.fetch",
            new=AsyncMock(return_value=sig_clean),
        ):
            result_url, _ = await san._sanitize_url_impl(
                "https://example.com/page?fbclid=x&q=test",
                opts=_opts(),
            )

        # Deve restituire l'originale, non l'URL pulito che dà 404
        assert (
            "fbclid" in result_url
        ), f"URL rotto restituito ({result_url!r}): il fallback sull'originale non ha funzionato"


# ---------------------------------------------------------------------------
# Aggressive query strip: copre tracker sconosciuti (non in keys.json/ClearURLs)
# tentando di rimuovere l'INTERA query e validando con PageSignals, invece di
# dover elencare ogni singolo nuovo parametro (es. il caso "stkn").
# ---------------------------------------------------------------------------


def _make_sanitizer(exact_keys=frozenset(), *, aggressive=True) -> Sanitizer:
    from sanitizelinkbot.app_config import AppConfig

    conf = AppConfig(
        max_concurrency=2,
        cache_max_size=10,
        connections_per_host=2,
        max_redirects=5,
        timeout_sec=10,
        ttl_dns_cache=60,
        valida_link_post_pulizia=True,
        max_unwrap_hops=3,
        max_consent_hops=3,
        scanmalware_api_key=None,
        log_level="DEBUG",
        aggressive_query_strip=aggressive,
    )
    return Sanitizer(
        exact_keys=set(exact_keys),
        prefix_keys=(),
        ends_with=(),
        frag_keys=(),
        conf=conf,
    )


class TestAggressiveQueryStrip:
    def _signals(self, url, *, status=200, canonical=None, title=None):
        from sanitizelinkbot.page_signals import PageSignals

        return PageSignals(
            final_url=url,
            url_path=url.split("?")[0],
            status=status,
            content_type="text/html",
            etag=None,
            lastmod=None,
            canonical=canonical,
            og_url=None,
            title=title,
            chunk_hash=None,
        )

    async def test_unknown_tracker_stripped_when_signals_match(self):
        """Un parametro MAI visto prima (non in EXACT_KEYS) sparisce se la pagina risulta identica.

        Simula il caso "stkn": il tracker non è enumerato da nessuna parte, ma la validazione
        via canonical conferma che è innocuo, quindi la versione senza query viene usata.
        """
        san = _make_sanitizer()  # nessuna chiave nota: "stkn_futuro" non verrebbe mai rimosso dalla pulizia standard
        dirty = "https://www.instagram.com/reel/XYZ/?stkn_futuro=abc123"
        clean_no_query = "https://www.instagram.com/reel/XYZ/"

        san.do_redirect = AsyncMock(
            return_value=self._signals(dirty, canonical=clean_no_query)
        )
        with patch(
            "sanitizelinkbot.page_fetcher.PageFetcher.fetch",
            new=AsyncMock(
                return_value=self._signals(clean_no_query, canonical=clean_no_query)
            ),
        ):
            result_url, _ = await san._sanitize_url_impl(dirty, opts=_opts())

        assert "stkn_futuro" not in result_url, (
            f"Tracker sconosciuto non rimosso ({result_url!r}): il tentativo aggressivo "
            "dovrebbe coprire anche i parametri mai enumerati in keys.json"
        )

    async def test_content_param_kept_when_aggressive_strip_breaks_page(self):
        """Se rimuovere TUTTO cambia il contenuto (es. "sezionex="), si ripiega sulla pulizia
        standard (che rimuove solo il tracker noto "fbclid") invece di restituire un link rotto.
        """
        san = _make_sanitizer({"fbclid"})
        dirty = "https://example.com/list?fbclid=x&sezionex=2"
        aggressive_url = "https://example.com/list"
        standard_cleaned = "https://example.com/list?sezionex=2"

        sig_orig = self._signals(dirty, title="Lista - Pagina 2")
        sig_aggressive_wrong_page = self._signals(aggressive_url, title="Lista - Pagina 1")
        sig_cleaned_ok = self._signals(standard_cleaned, title="Lista - Pagina 2")

        san.do_redirect = AsyncMock(return_value=sig_orig)
        with patch(
            "sanitizelinkbot.page_fetcher.PageFetcher.fetch",
            new=AsyncMock(side_effect=[sig_aggressive_wrong_page, sig_cleaned_ok]),
        ):
            result_url, _ = await san._sanitize_url_impl(dirty, opts=_opts())

        assert "sezionex=2" in result_url, (
            f"Contenuto perso ({result_url!r}): la rimozione aggressiva ha rotto la "
            "pagina e non si è ripiegato correttamente sulla pulizia standard"
        )
        assert "fbclid" not in result_url, "Il tracker noto fbclid doveva comunque sparire"

    async def test_disabled_via_config_skips_aggressive_attempt(self):
        """aggressive_query_strip=False: nessun tentativo di rimozione totale, solo comportamento standard."""
        san = _make_sanitizer({"fbclid"}, aggressive=False)
        dirty = "https://example.com/page?fbclid=x&unknown_future_tracker=1"
        standard_cleaned = "https://example.com/page?unknown_future_tracker=1"

        sig_orig = self._signals(dirty, title="Pagina")
        sig_cleaned = self._signals(standard_cleaned, title="Pagina")

        san.do_redirect = AsyncMock(return_value=sig_orig)
        fetch_mock = AsyncMock(return_value=sig_cleaned)
        with patch(
            "sanitizelinkbot.page_fetcher.PageFetcher.fetch", new=fetch_mock
        ):
            result_url, _ = await san._sanitize_url_impl(dirty, opts=_opts())

        fetch_mock.assert_awaited_once()  # una sola chiamata: niente tentativo aggressivo
        assert "unknown_future_tracker=1" in result_url, (
            "Con il flag disattivato il parametro sconosciuto deve restare (comportamento pre-esistente)"
        )

    async def test_domain_learned_unsafe_skips_future_aggressive_attempts(self):
        """Dopo un fallimento su un dominio, i link successivi dello stesso dominio non
        devono rifare la richiesta HTTP inutile per il tentativo aggressivo: va dritti
        alla pulizia standard, che risolve comunque il link (solo più veloce).
        """
        san = _make_sanitizer({"fbclid"})
        url1 = "https://example.com/list?fbclid=x&sezionex=2"
        url2 = "https://example.com/other?fbclid=y&sezionex=5"

        sig_orig1 = self._signals(url1, title="Lista - Pagina 2")
        sig_aggressive_wrong = self._signals("https://example.com/list", title="Lista - Pagina 1")
        sig_cleaned_ok1 = self._signals("https://example.com/list?sezionex=2", title="Lista - Pagina 2")

        san.do_redirect = AsyncMock(return_value=sig_orig1)
        with patch(
            "sanitizelinkbot.page_fetcher.PageFetcher.fetch",
            new=AsyncMock(side_effect=[sig_aggressive_wrong, sig_cleaned_ok1]),
        ):
            await san._sanitize_url_impl(url1, opts=_opts())  # impara che example.com non è sicuro

        sig_orig2 = self._signals(url2, title="Altra - Pagina 5")
        sig_cleaned_ok2 = self._signals("https://example.com/other?sezionex=5", title="Altra - Pagina 5")
        san.do_redirect = AsyncMock(return_value=sig_orig2)
        fetch_mock2 = AsyncMock(return_value=sig_cleaned_ok2)
        with patch(
            "sanitizelinkbot.page_fetcher.PageFetcher.fetch", new=fetch_mock2
        ):
            result_url, _ = await san._sanitize_url_impl(url2, opts=_opts())

        fetch_mock2.assert_awaited_once()  # niente tentativo aggressivo: dominio già noto come non sicuro
        assert "sezionex=5" in result_url and "fbclid" not in result_url


# ---------------------------------------------------------------------------
# Regole reali del progetto: casi in cui la pulizia rompeva (o ignorava) link veri
# ---------------------------------------------------------------------------


@pytest.fixture
def reale(tmp_path):
    """Sanitizer con keys.json e custom_providers.json veri e validazione attiva."""
    from pathlib import Path
    from sanitizelinkbot.app_config import AppConfig
    from sanitizelinkbot.clearurls_loader import ClearUrlsLoader
    from sanitizelinkbot.utils import CUSTOM_PROVIDERS_PATH, KEYS_PATH, load_json_file

    keys = load_json_file(KEYS_PATH, required=True)
    loader = ClearUrlsLoader(tmp_path / "assente.json", Path(CUSTOM_PROVIDERS_PATH))
    loader.load_sync()
    return Sanitizer(
        exact_keys=set(keys["EXACT_KEYS"]),
        prefix_keys=tuple(keys["PREFIX_KEYS"]),
        ends_with=tuple(keys["ENDS_WITH"]),
        frag_keys=tuple(keys["FRAG_KEYS"]),
        ambiguous_keys=keys["AMBIGUOUS_KEYS"],
        ambiguous_ends_with=keys["AMBIGUOUS_ENDS_WITH"],
        content_keys=keys["CONTENT_KEYS"],
        conf=AppConfig(
            max_concurrency=2, cache_max_size=10, connections_per_host=2, max_redirects=5,
            timeout_sec=10, ttl_dns_cache=60, valida_link_post_pulizia=True,
            max_unwrap_hops=3, max_consent_hops=3, scanmalware_api_key=None, log_level="DEBUG",
        ),
        clearurls=loader,
    )


def _pagina(url, **kw):
    from sanitizelinkbot.page_signals import PageSignals

    base = dict(
        final_url=url, url_path=PageSignals._normalize_url_path(url), status=200,
        content_type="text/html", etag=None, lastmod=None, canonical=None, og_url=None,
        title=None, chunk_hash=None,
    )
    return PageSignals(**{**base, **kw})


async def _pulisci(san, url, *risposte):
    """Esegue la pipeline con risposte di rete finte; restituisce (url pulito, n. richieste)."""
    fetch = AsyncMock(side_effect=list(risposte))
    with patch("sanitizelinkbot.page_fetcher.PageFetcher.fetch", new=fetch):
        pulito, _ = await san._sanitize_url_impl(url, opts=_opts())
    return pulito, fetch.await_count


class TestRegoleReali:
    @pytest.mark.parametrize(
        "sporco, atteso",
        [
            ("https://x.com/jack/status/20?s=46&t=abc", "https://x.com/jack/status/20"),
            (
                "https://open.spotify.com/intl-it/track/4cOdK2?si=a&context=b",
                "https://open.spotify.com/track/4cOdK2",
            ),
            (
                "https://www.amazon.it/Nome/dp/B08N5WRWNW/ref=sr_1_1?tag=x-21&psc=1&nuovo=2",
                "https://www.amazon.it/Nome/dp/B08N5WRWNW",
            ),
            (
                "https://www.instagram.com/utente/reel/C0ab-c/?parametro_futuro=1",
                "https://www.instagram.com/utente/reel/C0ab-c/",
            ),
            (
                "https://www.tiktok.com/@a.b/video/123?_r=1&_t=xyz&is_from_webapp=1",
                "https://www.tiktok.com/@a.b/video/123",
            ),
            (
                "https://www.pinterest.it/pin/123/sent/?invite_code=a&sender=1&sfo=1",
                "https://www.pinterest.it/pin/123/",
            ),
            (
                "https://www.reddit.com/r/a/comments/1b/c/d/?context=3&share_id=x",
                "https://www.reddit.com/r/a/comments/1b/c/d/?context=3",
            ),
            (
                "https://www.google.com/maps/place/Roma/@41.9,12.4,12z?entry=ttu&g_ep=x",
                "https://www.google.com/maps/place/Roma/@41.9,12.4,12z",
            ),
            (
                "https://negozio.it/a;jsessionid=AB12?id=3",
                "https://negozio.it/a?id=3",
            ),
        ],
    )
    async def test_piattaforme_senza_validazione_possibile(self, reale, sporco, atteso):
        """Anche se il sito respinge il bot (403) i tracker certi spariscono, con 1 sola richiesta."""
        pulito, richieste = await _pulisci(reale, sporco, _pagina(sporco, status=403))
        assert pulito == atteso
        assert richieste == 1

    @pytest.mark.parametrize(
        "url",
        [
            "https://www.google.com/maps?cid=1028",
            "https://github.com/a/b/contents?ref=dev",
            "https://www.facebook.com/permalink.php?story_fbid=1&id=2&comment_id=3",
            "https://negozio.it/scheda.php?product_id=42",
            "https://negozio.it/scheda.php?tessuto_id=42&variant=7",
            "https://conto.blob.core.windows.net/a.pdf?sv=1&se=2&sig=abc&utm_source=x",
            "https://b.s3.amazonaws.com/a?X-Amz-Signature=1&utm_source=x",
        ],
    )
    async def test_contenuto_mai_toccato_alla_cieca(self, reale, url):
        """Bug storico: "*_id", "cid", "sig", "variant" venivano tolti col solo path uguale."""
        assert (await _pulisci(reale, url, _pagina(url, status=403)))[0] == url
        diversa = [_pagina(url.split("?")[0], title="Altra pagina")] * 3
        assert (await _pulisci(reale, url, _pagina(url, title="Articolo 42"), *diversa))[0] == url

    async def test_articolo_regalato_mantiene_il_codice(self, reale):
        # Il canonical coincide con la pagina senza query, ma il codice sblocca il paywall
        url = "https://www.nytimes.com/a.html?unlocked_article_code=1.ab&smid=url-share"
        pagina = _pagina(url, canonical="https://www.nytimes.com/a.html", title="Articolo")
        pulito, _ = await _pulisci(reale, url, pagina, pagina)
        assert "unlocked_article_code=1.ab" in pulito

    async def test_titolo_generico_non_e_una_prova(self, reale):
        url = "https://www.sito.com/app?documento_x=5"
        vista = _pagina(url, title="Sito")
        altra = _pagina("https://www.sito.com/app", title="Sito")
        assert (await _pulisci(reale, url, vista, altra))[0] == url

    async def test_canonical_evita_la_seconda_richiesta(self, reale):
        url = "https://giornale.it/articolo?utm_source=x&mai_visto=1"
        pagina = _pagina(url, canonical="https://www.giornale.it/articolo/")
        assert await _pulisci(reale, url, pagina) == ("https://giornale.it/articolo", 1)

    async def test_rete_assente_toglie_comunque_i_tracker(self, reale):
        url = "https://giornale.it/a?utm_source=x&id=1"
        assert await _pulisci(reale, url, None) == ("https://giornale.it/a?id=1", 1)

    async def test_muro_di_login(self, reale):
        url = "https://www.facebook.com/photo/?fbid=10&mibextid=x"
        muro = _pagina(
            "https://www.facebook.com/login/?next=https%3A%2F%2Fwww.facebook.com%2Fphoto%2F%3Ffbid%3D10%26mibextid%3Dx",
            title="Facebook",
        )
        assert await _pulisci(reale, url, muro) == (
            "https://www.facebook.com/photo/?fbid=10", 1,
        )

    async def test_pagina_amp_diventa_quella_normale(self, reale):
        url = "https://giornale.it/amp/articolo"
        normale = "https://giornale.it/articolo"
        amp = _pagina(url, amp=True, canonical=normale)
        assert (await _pulisci(reale, url, amp, _pagina(normale, title="T")))[0] == normale


class TestStripRobusto:
    @pytest.mark.parametrize(
        "sporco, atteso",
        [
            # la codifica dei parametri rimasti non cambia
            ("https://e.it/?flag&q=a%20b~c&fbclid=1", "https://e.it/?flag&q=a%20b~c"),
            ("https://e.it/?id=1&amp;utm_source=x", "https://e.it/?id=1"),
            ("https://e.it/?id=1?utm_source=x&b=2", "https://e.it/?id=1&b=2"),
            ("https://e.it/pagina&utm_source=x", "https://e.it/pagina"),
            ("https://e.it/#/p?id=1&utm_source=x", "https://e.it/#/p?id=1"),
            ("https://e.it/R&D/a", "https://e.it/R&D/a"),
        ],
    )
    def test_casi(self, sanitizer, sporco, atteso):
        assert sanitizer.cleaner.strip_tracking_params(sporco) == atteso


class TestCacheEConcorrenza:
    async def test_richieste_contemporanee_condividono_il_lavoro(self, sanitizer):
        import asyncio

        async def lento(url, *, opts):
            await asyncio.sleep(0.01)
            return url, None

        sanitizer._sanitize_url_impl = AsyncMock(side_effect=lento)
        await asyncio.gather(
            *(sanitizer.sanitize_url("https://a.it/x", opts=_opts()) for _ in range(5))
        )
        assert sanitizer._sanitize_url_impl.await_count == 1

    async def test_fallimento_di_rete_non_va_in_cache(self, sanitizer):
        sanitizer.do_redirect = AsyncMock(return_value=None)
        for _ in range(2):
            await sanitizer.sanitize_url("https://bit.ly/x", opts=_opts())
        assert sanitizer.do_redirect.await_count == 2

    async def test_voce_scaduta_viene_rielaborata(self, sanitizer):
        sanitizer._cache._ttl_sec = -1
        sanitizer._sanitize_url_impl = AsyncMock(return_value=("https://a.it", None))
        for _ in range(2):
            await sanitizer.sanitize_url("https://a.it", opts=_opts())
        assert sanitizer._sanitize_url_impl.await_count == 2

    async def test_schema_non_web_invariato(self, sanitizer):
        url = "tg://resolve?domain=x&utm_source=y"
        assert await sanitizer.sanitize_url(url, opts=_opts()) == (url, None)
