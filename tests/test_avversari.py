"""Prove avversarie: pagine, URL e server costruiti per rompere o bloccare il bot.

Il server è locale: si attraversa lo stesso codice HTTP della produzione, senza internet.
"""

import asyncio
import time

import pytest
from aiohttp import web
from sanitizelinkbot.chat_prefs import SanitizerOpts
from sanitizelinkbot.getter_url import GetterUrl
from sanitizelinkbot.head_parser import leggi_head
from sanitizelinkbot.link_rescue import aggira_muro
from sanitizelinkbot.page_fetcher import _leggi_testa

OPTS = SanitizerOpts(show_url=True, show_title=True, use_privacy_frontend=False)
MEGA = 1_000_000


# ---------------------------------------------------------------------------
# Tempo: il bot ha un solo thread, un'analisi quadratica blocca tutte le chat
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "pezzo",
    [
        "<meta ", '<meta a="b" ', "<meta '", "<!--", "<title>", "<noscript>", "<html ",
        "location", "window.", "location='https://", "<link a", "</title ", "</noscript ",
        "<meta a='>'>", "<title", "a", " ", "<",
    ],
)
def test_head_ostile_analizzata_in_tempo_lineare(pezzo):
    pagina = pezzo * (MEGA // len(pezzo))
    inizio = time.perf_counter()
    leggi_head(pagina, "https://a.it/")
    leggi_head("<link " + pagina, "https://a.it/")
    assert time.perf_counter() - inizio < 3


@pytest.mark.parametrize("pezzo", [b"</head ", b"</title ", b"</head", b"<", b" "])
async def test_lettura_ostile_in_tempo_lineare(pezzo):
    class Risposta:
        async def iter_chunked(self, _):
            for _ in range(64):
                yield pezzo * (16_384 // len(pezzo))

    risposta = Risposta()
    risposta.content = risposta
    inizio = time.perf_counter()
    await _leggi_testa(risposta, 1_048_576, 16_384)
    assert time.perf_counter() - inizio < 3


@pytest.mark.parametrize("pezzo", ["a.", "a-", "(", "()", ".", "https://", "https://a.it/x) "])
def test_messaggio_ostile_in_tempo_ragionevole(pezzo):
    inizio = time.perf_counter()
    GetterUrl.extract_urls(pezzo * (4096 // len(pezzo)))
    assert time.perf_counter() - inizio < 2


# ---------------------------------------------------------------------------
# URL malformati o ambigui
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "https://", "http://[::1", "https://a.it:99999/?utm_source=1", "https://a.it:x/",
        "javascript:alert(1)", "https://a.it/" + "a" * 9000,
    ],
)
async def test_url_inutilizzabile_torna_invariato(sanitizer, url):
    assert await sanitizer.sanitize_url(url, opts=OPTS) == (url, None)


@pytest.mark.parametrize(
    "ritorno",
    [
        "https://evil.com/a", "//evil.com/a", "/\\evil.com/a", "\\\\evil.com/a",
        "https://v.it@evil.com/a", "javascript:alert(1)", "/login?next=/a", "https://v.it.evil.com/a",
    ],
)
def test_muro_non_porta_a_siti_estranei(ritorno):
    assert aggira_muro(f"https://v.it/login?next={ritorno}", "https://bit.ly/x") is None


def test_finto_captcha_google():
    muro = "https://google.evil/sorry/?continue=https://altro.com/a"
    assert aggira_muro(muro, "https://bit.ly/x") is None


@pytest.mark.parametrize("valore", ["http://[x", "https://a.it:x/", "javascript:alert(1)", "https://a.it/" + "a" * 9000])
def test_url_malformati_nella_pagina_ignorati(valore):
    info = leggi_head(
        f'<link rel=canonical href="{valore}"><meta property=og:url content="{valore}">'
        f'<meta http-equiv=refresh content="0;url={valore}"><title>Ok</title>',
        "https://b.it/",
    )
    assert (info.canonical, info.og_url, info.redirect, info.titoli) == (None, None, None, ["Ok"])


# ---------------------------------------------------------------------------
# Server ostile
# ---------------------------------------------------------------------------


@pytest.fixture
async def sito(conf):
    """(sanitizer, base, contatore richieste) collegati a un server locale pieno di trappole."""
    from sanitizelinkbot.sanitizer import Sanitizer

    richieste: list[str] = []

    def pagina(corpo, **kw):
        async def gestore(_):
            return web.Response(text=corpo, content_type="text/html", **kw)

        return gestore

    async def infinita(request):
        risposta = web.StreamResponse(headers={"Content-Type": "text/html"})
        await risposta.prepare(request)
        try:
            while True:
                await risposta.write(b"x" * 65_536)
        except (ConnectionError, asyncio.CancelledError):
            pass
        return risposta

    async def troncata(request):
        risposta = web.StreamResponse(headers={"Content-Type": "text/html", "Content-Length": "9999"})
        await risposta.prepare(request)
        await risposta.write(b"<title>a")
        request.transport.close()
        return risposta

    async def eco(request):
        titolo = f"Articolo {request.query.get('tessuto', 'nessuno')}"
        return web.Response(text=f"<title>{titolo}</title>", content_type="text/html")

    async def giro(request):
        raise web.HTTPFound("/giro")

    async def charset(_):
        return web.Response(
            body="<title>Perché</title>".encode(), headers={"Content-Type": "text/html; charset=inventato"}
        )

    @web.middleware
    async def conta(request, handler):
        richieste.append(str(request.rel_url))
        return await handler(request)

    app = web.Application(middlewares=[conta])
    app.router.add_get("/normale", pagina("<title>Articolo vero</title>"))
    app.router.add_get("/lungo", pagina(f"<title>{'t' * 50_000}</title>"))
    app.router.add_get("/refresh", pagina('<meta http-equiv="refresh" content="0;url=/refresh?x=1">'))
    app.router.add_get("/amp", pagina('<html amp><link rel=canonical href="https://evil.example/x"><title>Vera</title>'))
    app.router.add_get("/canonical", pagina('<link rel=canonical href="http://[x"><title>Titolo vero</title>'))
    app.router.add_get("/muto", pagina("", status=403))
    for percorso, gestore in (
        ("/infinita", infinita), ("/troncata", troncata), ("/eco", eco), ("/giro", giro), ("/charset", charset),
    ):
        app.router.add_get(percorso, gestore)

    runner = web.AppRunner(app, shutdown_timeout=0.1)
    await runner.setup()
    server = web.TCPSite(runner, "127.0.0.1", 0)
    await server.start()
    porta = runner.addresses[0][1]

    conf.valida_link_post_pulizia = True
    conf.timeout_sec = 5
    conf.consenti_rete_privata = True
    san = Sanitizer(
        exact_keys={"fbclid"}, prefix_keys=("utm_",), ends_with=(), frag_keys=(),
        content_keys=("id",), conf=conf,
    )
    yield san, f"http://127.0.0.1:{porta}", richieste
    await san.close()
    await runner.cleanup()


@pytest.mark.parametrize(
    "percorso, titolo",
    [
        ("/normale?utm_source=x", "Articolo vero"),
        ("/normale?sconosciuto=1", "Articolo vero"),
        ("/canonical?utm_source=x", "Titolo vero"),
        ("/charset?utm_source=x", "Perché"),
        ("/amp?utm_source=x", "Vera"),
        ("/muto?utm_source=x", None),
        ("/infinita?utm_source=x", None),
    ],
)
async def test_server_ostile_tracker_tolti_e_sito_giusto(sito, percorso, titolo):
    san, base, _ = sito
    url, trovato = await san.sanitize_url(base + percorso, opts=OPTS)
    assert url == base + percorso.partition("?")[0]
    assert trovato == titolo


async def test_parametro_sconosciuto_che_cambia_la_pagina_resta(sito):
    san, base, _ = sito
    url, titolo = await san.sanitize_url(f"{base}/eco?tessuto=42&utm_source=x", opts=OPTS)
    assert (url, titolo) == (f"{base}/eco?tessuto=42", "Articolo 42")


@pytest.mark.parametrize("percorso", ["/giro", "/refresh", "/troncata"])
async def test_cicli_e_connessioni_rotte_terminano(sito, percorso):
    san, base, richieste = sito
    url, _ = await asyncio.wait_for(san.sanitize_url(base + percorso, opts=OPTS), 15)
    assert url.startswith(base + percorso)
    assert len(richieste) < 40


async def test_titolo_enorme_troncato(sito):
    san, base, _ = sito
    _, titolo = await san.sanitize_url(f"{base}/lungo", opts=OPTS)
    assert len(titolo) <= 301


async def test_raffica_con_annullamenti(sito):
    """50 richieste dello stesso link, metà annullate: le altre ricevono comunque il risultato."""
    san, base, richieste = sito
    lavori = [
        asyncio.create_task(san.sanitize_url(f"{base}/normale?utm_source=x", opts=OPTS))
        for _ in range(50)
    ]
    await asyncio.sleep(0)
    for lavoro in lavori[::2]:
        lavoro.cancel()
    esiti = await asyncio.gather(*lavori, return_exceptions=True)
    assert set(esiti[1::2]) == {(f"{base}/normale", "Articolo vero")}
    assert len(richieste) <= 2
    assert not san._in_corso
