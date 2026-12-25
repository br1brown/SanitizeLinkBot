"""Test per link_rescue: wrapper con codifica propria, muri di login e captcha."""

import base64
import json
from pathlib import Path

import pytest
from sanitizelinkbot.clearurls_loader import ClearUrlsLoader
from sanitizelinkbot.link_rescue import aggira_muro, smonta_wrapper_codificato
from sanitizelinkbot.utils import CUSTOM_PROVIDERS_PATH

_SUBSTACK = (
    base64.urlsafe_b64encode(json.dumps({"e": "https://e.it/a?b=1"}).encode()).decode().rstrip("=")
)


@pytest.mark.parametrize(
    "wrapper, atteso",
    [
        ("https://www.bing.com/ck/a?!&&p=1&u=a1aHR0cHM6Ly93d3cucHl0aG9uLm9yZy8&ntb=1", "https://www.python.org/"),
        ("https://r.search.yahoo.com/_ylt=A/RV=2/RE=1/RO=10/RU=https%3a%2f%2fe.it%2fa/RK=2/RS=x-", "https://e.it/a"),
        ("https://urldefense.proofpoint.com/v1/url?u=http://e.it/a&k=x", "http://e.it/a"),
        ("https://urldefense.proofpoint.com/v2/url?u=https-3A__e.it_a-3Fb-3D1&d=x", "https://e.it/a?b=1"),
        ("https://urldefense.com/v3/__https://e.it/a__;!!abc!x$", "https://e.it/a"),
        ("https://urldefense.com/v3/__https://e.it/a*b__;Iw!!abc!x$", "https://e.it/a#b"),
        (f"https://substack.com/redirect/2/{_SUBSTACK}.firma?r=x", "https://e.it/a?b=1"),
    ],
)
def test_wrapper_codificati(wrapper, atteso):
    assert smonta_wrapper_codificato(wrapper) == atteso


@pytest.mark.parametrize(
    "url",
    [
        "https://www.bing.com/search?q=a",
        "https://www.bing.com/ck/a?u=a1%%%",
        "https://substack.com/redirect/2/nonvalido",
        "https://e.it/ck/a?u=a1aHR0cHM6Ly93d3cucHl0aG9uLm9yZy8",
    ],
)
def test_non_wrapper_invariati(url):
    assert smonta_wrapper_codificato(url) == url


@pytest.mark.parametrize(
    "wrapper",
    [
        "https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fe.it%2Fa&data=05",
        "https://slack-redir.net/link?url=https%3A%2F%2Fe.it%2Fa&v=3",
        "https://l.instagram.com/?u=https%3A%2F%2Fe.it%2Fa&e=AT",
        "https://l.threads.com/?u=https%3A%2F%2Fe.it%2Fa&e=AT",
        "https://l.wl.co/l?u=https%3A%2F%2Fe.it%2Fa",
        "https://www.google.com/imgres?imgurl=https%3A%2F%2Fx.it%2Fi.png&imgrefurl=https%3A%2F%2Fe.it%2Fa",
        "https://www.tiktok.com/link/v2?aid=1&target=https%3A%2F%2Fe.it%2Fa",
        "https://away.vk.com/away.php?to=https%3A%2F%2Fe.it%2Fa&cc_key=",
        "https://steamcommunity.com/linkfilter/?u=https%3A%2F%2Fe.it%2Fa",
        "https://t.me/iv?url=https%3A%2F%2Fe.it%2Fa&rhash=1",
    ],
)
def test_wrapper_semplici_da_custom_providers(tmp_path, wrapper):
    loader = ClearUrlsLoader(tmp_path / "assente.json", Path(CUSTOM_PROVIDERS_PATH))
    loader.load_sync()
    assert loader.apply_redirections(wrapper, loader.find_providers(wrapper)) == "https://e.it/a"


class TestMuri:
    def test_captcha_google_verso_youtube(self):
        muro = "https://www.google.com/sorry/index?continue=https://www.youtube.com/watch?v%3Dabc%26t%3D1&q=x"
        assert aggira_muro(muro, "https://youtu.be/abc") == "https://www.youtube.com/watch?v=abc&t=1"

    def test_parametro_relativo(self):
        muro = "https://x.com/i/flow/login?redirect_after_login=%2Futente%2Fstatus%2F1"
        assert aggira_muro(muro, "https://t.co/a") == "https://x.com/utente/status/1"

    def test_senza_parametro_torna_al_link_di_partenza(self):
        partenza = "https://www.sito.co.uk/doc?id=1"
        assert aggira_muro("https://accounts.sito.co.uk/login", partenza) == partenza

    def test_destinazione_su_sito_estraneo_ignorata(self):
        muro = "https://sito.it/login?next=https%3A%2F%2Fmalevolo.example%2Fx"
        assert aggira_muro(muro, "https://bit.ly/a") is None

    def test_login_condiviso_apposta_non_toccato(self):
        assert aggira_muro("https://sito.it/login?next=/a", "https://sito.it/login?next=/a") is None

    def test_pagina_normale(self):
        assert aggira_muro("https://sito.it/articolo-login-facile", "https://bit.ly/a") is None
