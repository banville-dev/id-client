"""banville_id.testing, the fake id apps test with: the package's own checks accept what it
signs, in pytest (MockTransport) and as a server (browser tests)."""

import httpx
from fastapi import FastAPI
from fastapi.testclient import TestClient

from banville_id import IdClient, sign_in_router
from banville_id.testing import FakeId

APP = "https://app.test"


def an_app(fake, http):
    seen: dict[str, list] = {"in": [], "re": [], "out": []}
    current: dict[str, str | None] = {"sub": None}

    async def on_sign_in(request, identity, response):
        seen["in"].append(identity)
        current["sub"] = identity.sub

    async def on_reconfirm(request, identity, response):
        seen["re"].append(identity)

    async def current_subject(request):
        return current["sub"]

    async def on_logout(request, logout):
        seen["out"].append(logout)

    client = IdClient(fake.issuer, "app", "secret", f"{APP}/auth/callback", http=http)
    app = FastAPI()
    app.include_router(
        sign_in_router(
            client,
            on_sign_in=on_sign_in,
            on_reconfirm=on_reconfirm,
            current_subject=current_subject,
            on_logout=on_logout,
        )
    )
    return TestClient(app, base_url=APP, follow_redirects=False), seen


def test_in_pytest():
    fake = FakeId()
    browser, seen = an_app(fake, httpx.AsyncClient(transport=fake.transport()))
    r = browser.get("/auth/login")
    assert (
        browser.get("/auth/callback", params=fake.callback(r.headers["location"])).status_code
        == 303
    )
    [identity] = seen["in"]
    assert identity.sub == fake.sub and identity.sid == fake.sid
    r = browser.get("/auth/reconfirm")
    browser.get("/auth/callback", params=fake.callback(r.headers["location"]))
    assert seen["re"]
    r = browser.post("/auth/backchannel-logout", data={"logout_token": fake.logout_token()})
    assert r.status_code == 200 and seen["out"][0].sid == fake.sid


def test_as_a_server():
    """The browser goes to the fake's /authorize, which sends it straight back with a code; the
    app's server then calls the same fake's /token and /jwks."""
    fake = FakeId("http://127.0.0.1:8099")
    browser, seen = an_app(fake, httpx.AsyncClient(transport=httpx.ASGITransport(fake.asgi())))
    fake_server = TestClient(fake.asgi(), base_url=fake.issuer, follow_redirects=False)
    location = browser.get("/auth/login?next=/x").headers["location"]
    back = fake_server.get(location.removeprefix(fake.issuer)).headers["location"]
    assert back.startswith(f"{APP}/auth/callback?")
    r = browser.get(back.removeprefix(APP))
    assert r.status_code == 303 and r.headers["location"] == "/x"
    assert seen["in"][-1].sub == fake.sub
