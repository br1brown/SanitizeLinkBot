"""Casi trovati provando il bot su internet e contro un server ostile: ognuno rompeva un link,
bloccava il bot o apriva pagine che non doveva. Server locale, nessun accesso a internet."""

import asyncio
import json
import time
from pathlib import Path

import pytest
from aiohttp import CookieJar, web
from sanitizelinkbot.chat_prefs import SanitizerOpts
from sanitizelinkbot.head_parser import leggi_head
from sanitizelinkbot.http_session import e_pubblico
from sanitizelinkbot.link_rescue import destinazione_consenso
from sanitizelinkbot.page_signals import PageSignals
from sanitizelinkbot.sanitizer import Sanitizer
from sanitizelinkbot.telegram_io import TelegramIO

OPTS = SanitizerOpts(show_url=True, show_title=True, use_privacy_frontend=False)
CHIAVI = json.loads((Path(__file__).parent.parent / "keys.json").read_text(encoding="utf-8"))


# --- <head> ---


@pytest.mark.parametrize("testa, pezzo, coda", [("99;url=x", " ", "x"), ("99;", " ", ""), ("99;url", " ", "x"), ("", "9", ";url=/a")])
def test_refresh_ostile_non_blocca(testa, pezzo, coda):
    # Molti <meta>, ognuno sotto il limite di lunghezza di un tag
    pagina = f'<meta http-equiv=refresh content="{testa}{pezzo * 8000}{coda}">' * 120
    inizio = time.perf_counter()
    leggi_head(pagina, "https://a.it/")
    assert time.perf_counter() - inizio < 1


@pytest.mark.parametrize(
    "contenuto, atteso",
    [
        ("0;url=/b", "https://a.it/b"), ("0; URL = '/b' ", "https://a.it/b"),
        ("0.5, /b", "https://a.it/b"), ("0;url=", None), ("600;url=/b", None),
    ],
)
def test_refresh_forme_valide(contenuto, atteso):
    assert leggi_head(f'<meta http-equiv=refresh content="{contenuto}">', "https://a.it/").redirect == atteso


@pytest.mark.parametrize("coda, segue", [("", True), (";", True), ("+location.search", False), (" + q", False)])
def test_redirect_js_composto_a_runtime_ignorato(coda, segue):
    info = leggi_head(f"<script>location='https://b.it/x'{coda}</script>", "https://a.it/?q=gatti")
    assert info.redirect == ("https://b.it/x" if segue else None)


# --- Rete privata ---


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1", "10.0.0.1", "192.168.1.1", "172.16.0.1", "169.254.169.254", "0.0.0.0", "100.64.0.1",
        "224.0.0.1", "::1", "::", "fe80::1%eth0", "fd00::1", "::ffff:127.0.0.1", "64:ff9b::7f00:1", "2002:7f00:1::",
    ],
)
def test_indirizzi_interni_riconosciuti(ip):
    assert not e_pubblico(ip)


@pytest.mark.parametrize("ip", ["8.8.8.8", "2606:4700:4700::1111", "::ffff:8.8.8.8", "64:ff9b::808:808"])
def test_indirizzi_pubblici_ammessi(ip):
    assert e_pubblico(ip)


# --- Regole ---


@pytest.mark.parametrize("host", ["consent.google.com", "consent.google.it", "consent.google.co.uk", "consent.youtube.com"])
def test_consenso_nazionale(host):
    assert destinazione_consenso(f"https://{host}/m?continue=https%3A%2F%2Fa.it%2F") == "https://a.it/"


@pytest.mark.parametrize("host", ["consent.google.evil.com", "consent.google.com.evil.it", "xconsent.google.com"])
def test_finto_consenso(host):
    assert destinazione_consenso(f"https://{host}/m?continue=https://a.it/") is None


def test_canonical_con_id_nella_query_non_equivalenti():
    def segnali(canonical, titolo):
        return PageSignals("https://a.it/s", "https://a.it/s", 200, "text/html", None, None, canonical, None, titolo, None)

    assert not segnali("https://a.it/s?id=77", "Uno").equivalent_to(segnali("https://a.it/s", "Due"))
    assert segnali("https://a.it/s?id=77", "Uno").equivalent_to(segnali("https://a.it/s?id=77", "Due"))


def test_testo_inline_senza_entita_html():
    testo = TelegramIO.build_plain_output(("https://a.it/?a=1&b=2", "Rock & Roll"), OPTS)
    assert "&amp;" not in testo and "https://a.it/?a=1&b=2" in testo


@pytest.mark.parametrize("url", ["https://a.it/#capitolo", "http://www.a.it/x#capitolo"])
def test_frammento_conservato_passando_a_https(url):
    arrivo = url.replace("http://www.", "https://").partition("#")[0]
    assert Sanitizer._con_frammento_originale(arrivo, url) == arrivo + "#capitolo"


# --- Server locale ---


@pytest.fixture
async def sito(conf):
    richieste: list[str] = []

    async def gestore(request):
        richieste.append(str(request.rel_url))
        percorso, query = request.path, request.query
        if percorso == "/cerca":
            return web.Response(text="<title>gatti - Cerca</title>", content_type="text/html")
        if percorso == "/ricorda":  # la scelta fatta con ?lato resta in un cookie
            lato = query.get("lato") or request.cookies.get("lato", "nessuno")
            risposta = web.Response(text=f"<title>Lato {lato}</title>", content_type="text/html")
            risposta.set_cookie("lato", lato)
            return risposta
        if percorso == "/login":  # uguale con o senza la pagina a cui riporta
            return web.Response(text="<title>Accedi</title>", content_type="text/html")
        if percorso == "/porta":  # un sito che lascia entrare solo chi riporta il cookie del redirect
            if "entrato" in request.cookies:
                return web.Response(text="<title>Dentro</title>", content_type="text/html")
            risposta = web.HTTPFound("/porta")
            risposta.set_cookie("entrato", "1")
            raise risposta
        if percorso == "/dopo":  # la verifica del link pulito trova il server in affanno
            if "fbclid" in query:
                return web.Response(text="<title>Articolo vero</title>", content_type="text/html")
            return web.Response(status=503)
        if percorso == "/sezione":
            raise web.HTTPFound("/pagina#capitolo")
        if percorso == "/lento":
            await asyncio.sleep(1)
        return web.Response(text="<title>Articolo vero</title>", content_type="text/html")

    app = web.Application()
    app.router.add_get("/{resto:.*}", gestore)
    runner = web.AppRunner(app, shutdown_timeout=0.1)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", 0).start()
    conf.valida_link_post_pulizia = conf.consenti_rete_privata = True
    conf.connections_per_host = 20
    san = Sanitizer(
        exact_keys={"fbclid"}, prefix_keys=(), ends_with=(), frag_keys=(),
        content_keys=CHIAVI["CONTENT_KEYS"], conf=conf,
    )
    yield san, f"http://127.0.0.1:{runner.addresses[0][1]}", richieste
    await san.close()
    await runner.cleanup()


async def test_rete_privata_chiusa_di_default(sito):
    san, base, richieste = sito
    san.conf.consenti_rete_privata = False
    porta = base.rpartition(":")[2]
    for host in ("127.0.0.1", "localhost", "2130706433", "0x7f.1"):
        _, titolo = await san.sanitize_url(f"http://{host}:{porta}/segreto?fbclid=1", opts=OPTS)
        assert titolo is None
    assert richieste == []


@pytest.mark.parametrize("coda", ["/cerca?q=gatti&udm=2", "/cerca?q=gatti&first=11", "/cerca?search=x&compare=a"])
async def test_ricerca_non_perde_i_filtri(sito, coda):
    san, base, _ = sito
    url, _ = await san.sanitize_url(base + coda + "&fbclid=1", opts=OPTS)
    assert url == base + coda


async def test_cookie_non_nascondono_un_parametro(sito):
    san, base, _ = sito
    base = base.replace("127.0.0.1", "localhost")  # aiohttp ignora i cookie degli IP
    url, titolo = await san.sanitize_url(f"{base}/ricorda?lato=b", opts=OPTS)
    assert (url, titolo) == (f"{base}/ricorda?lato=b", "Lato b")
    assert (await san.sanitize_url(f"{base}/ricorda", opts=OPTS))[1] == "Lato nessuno"


async def test_login_incollato_apre_la_pagina_dietro(sito):
    san, base, _ = sito
    assert await san.sanitize_url(f"{base}/login?next=/pagina&lang=en", opts=OPTS) == (f"{base}/pagina", "Articolo vero")


async def test_login_non_perde_la_destinazione(sito):
    san, base, _ = sito
    link = f"{base}/login?next=https://altro.example/a&lang=en"
    assert (await san.sanitize_url(link + "&fbclid=1", opts=OPTS))[0] == link


async def test_cookie_del_redirect_valgono_nella_visita_e_non_restano_in_comune(sito):
    san, base, _ = sito
    base = base.replace("127.0.0.1", "localhost")
    assert (await san.sanitize_url(f"{base}/porta?fbclid=1", opts=OPTS))[1] == "Dentro"
    comune = (await san._get_session()).cookie_jar
    assert list(CookieJar.__iter__(comune)) == []  # il contenitore condiviso resta vuoto


async def test_verifica_fallita_toglie_i_tracker_e_non_va_in_cache(sito):
    san, base, richieste = sito
    for _ in range(2):
        assert (await san.sanitize_url(f"{base}/dopo?fbclid=1", opts=OPTS))[0] == f"{base}/dopo"
    assert richieste.count("/dopo?fbclid=1") == 2
    assert not san._esiti_provvisori


async def test_frammento_del_redirect_conservato(sito):
    san, base, _ = sito
    assert (await san.sanitize_url(f"{base}/sezione", opts=OPTS))[0] == f"{base}/pagina#capitolo"


async def test_link_lenti_non_fermano_le_altre_chat(sito):
    san, base, _ = sito
    lenti = asyncio.create_task(san.sanitize_batch(OPTS, [f"{base}/lento?id={n}" for n in range(8)]))
    await asyncio.sleep(0.1)
    inizio = time.perf_counter()
    await san.sanitize_batch(OPTS, [f"{base}/pagina"])
    assert time.perf_counter() - inizio < 0.8
    await lenti


async def test_tempo_scaduto_toglie_comunque_i_tracker(sito):
    san, base, _ = sito
    san.conf.timeout_sec = 0.3
    assert await san.sanitize_url(f"{base}/lento?id=1&fbclid=1", opts=OPTS) == (f"{base}/lento?id=1", None)


async def test_consenso_che_rimanda_a_se_stesso(sanitizer, monkeypatch):
    muro = "https://consent.google.com/m?continue=https%3A%2F%2Fwww.google.com%2Fmaps%2Fplace%2FRoma"

    async def fetch(url, opts):
        return PageSignals(muro, muro, 200, "text/html", None, None, None, None, "Prima di continuare", None)

    monkeypatch.setattr(sanitizer.fetcher, "fetch", fetch)
    assert await sanitizer.sanitize_url("https://maps.google.it/x", opts=OPTS) == (
        "https://www.google.com/maps/place/Roma", None,
    )
