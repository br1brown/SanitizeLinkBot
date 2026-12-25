"""Test per head_parser e per la lettura parziale della pagina."""

import pytest
from sanitizelinkbot.head_parser import leggi_head
from sanitizelinkbot.page_fetcher import _leggi_testa

URL = "https://e.it/a"


class TestSegnali:
    def test_ordine_attributi_e_virgolette_non_contano(self):
        info = leggi_head(
            "<link href=/b rel=canonical><meta content='https://e.it/c' property='og:url'>", URL
        )
        assert info.canonical == "https://e.it/b"
        assert info.og_url == "https://e.it/c"

    def test_apostrofo_nel_titolo(self):
        # Bug storico: la regex si fermava all'apostrofo e il titolo diventava "L"
        info = leggi_head('<meta property="og:title" content="L\'articolo > tutto">', URL)
        assert info.titoli == ["L'articolo > tutto"]

    def test_canonical_commentato_ignorato(self):
        assert leggi_head('<!-- <link rel="canonical" href="/x"> -->', URL).canonical is None

    @pytest.mark.parametrize("apertura", ["<html amp>", '<html lang="it" ⚡>', "<html ⚡ lang=it>"])
    def test_amp(self, apertura):
        assert leggi_head(apertura, URL).amp

    def test_non_amp(self):
        assert not leggi_head('<html lang="it" data-amp="x">', URL).amp


class TestRedirect:
    @pytest.mark.parametrize(
        "head",
        [
            '<meta http-equiv="refresh" content="0;url=https://b.it/x">',
            "<meta content=\"0; URL='https://b.it/x'\" http-equiv=refresh>",
            '<noscript><META http-equiv="refresh" content="0;URL=https://b.it/x"></noscript>',
            '<script>location.replace("https:\\/\\/b.it\\/x")</script>',
            "<script>window.location.href = 'https://b.it/x';</script>",
            '<script>top.location="https://b.it/x"</script>',
            '<script>document.location.assign("https://b.it/x")</script>',
        ],
    )
    def test_seguiti(self, head):
        assert leggi_head(head, URL).redirect == "https://b.it/x"

    @pytest.mark.parametrize(
        "head",
        [
            '<meta http-equiv="refresh" content="1800;url=https://e.it/">',  # aggiornamento periodico
            '<meta http-equiv="refresh" content="0;url=https://e.it/a">',  # verso sé stessa
            '<noscript><meta http-equiv="refresh" content="0;url=/a?noscript=1"></noscript>',
            # pagina di contenuto: il redirect sta in una funzione, non parte da solo
            '<link rel="canonical" href="https://e.it/a">'
            '<script>function f(){location.href="https://e.it/login"}</script>',
            '<script>mia.location = "https://b.it/x"</script>',
        ],
    )
    def test_ignorati(self, head):
        assert leggi_head(head, URL).redirect is None


class _Risposta:
    """Risposta finta che consegna il corpo a pezzi di dimensione arbitraria."""

    def __init__(self, corpo: bytes, passo: int):
        self.content = self
        self._pezzi = [corpo[i : i + passo] for i in range(0, len(corpo), passo)]

    async def iter_chunked(self, _):
        for pezzo in self._pezzi:
            yield pezzo


class TestLeggiTesta:
    async def test_taglio_indipendente_dai_chunk(self):
        """Bug storico: "</head>" a cavallo di due chunk sfuggiva, e l'hash cambiava ogni volta."""
        corpo = b"<head><title>T</title></head>" + b"x" * 5000
        letture = {await _leggi_testa(_Risposta(corpo, passo), 4000, 0) for passo in (1, 7, 26, 9999)}
        assert letture == {b"<head><title>T</title></head>"}

    async def test_limite_massimo(self):
        assert len(await _leggi_testa(_Risposta(b"x" * 5000, 999), 2000, 0)) == 2000

    async def test_head_enorme_si_ferma_dopo_il_titolo(self):
        corpo = b"<title>T</title>" + b"x" * 900_000 + b"</head>"
        assert len(await _leggi_testa(_Risposta(corpo, 16_384), 1_048_576, 0)) == 65_536
