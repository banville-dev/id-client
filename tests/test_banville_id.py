"""The client package against a fake id: a good sign-in, a good re-confirmation, and every way the
callback or the token can be wrong. The suite in backend/tests runs it against the real id."""

import base64
import hashlib
import json
import secrets
import time
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

import banville_id.client as client_module
from banville_id import IdClient, IdError, Transaction, safe_next, sign_in_router

ISSUER = "https://id.test"
APP = "https://app.test"
REDIRECT = f"{APP}/auth/callback"
SECRET = "the-client-secret"
SUB = "6f1c0f7e-0000-4000-8000-000000000001"


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class Key:
    def __init__(self, kid: str | None = None):
        self.private = ec.generate_private_key(ec.SECP256R1())
        jwk = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(self.private.public_key()))
        self.jwk = {**jwk, "kid": kid or secrets.token_hex(8), "alg": "ES256", "use": "sig"}
        self.kid = self.jwk["kid"]

    def sign(self, claims, **header):
        return jwt.encode(
            claims, self.private, algorithm="ES256", headers={"kid": self.kid, **header}
        )


class FakeId:
    """id's /token and /jwks. The authorize step is done by the tests: `code()` stands for the
    browser coming back from id."""

    def __init__(self):
        self.key = Key()
        self.published = [self.key]
        self.codes: dict[str, tuple[dict, str]] = {}
        self.jwks_fetches = 0
        self.token_status = 200

    def code(self, authorize_url, **claims):
        """id's answer to an authorization request: the callback's query, with a code whose ID
        token has `claims` over the right ones (None removes one)."""
        params = {k: v[0] for k, v in parse_qs(urlsplit(authorize_url).query).items()}
        now = int(time.time())
        good = {
            "iss": ISSUER,
            "sub": SUB,
            "aud": params["client_id"],
            "iat": now,
            "exp": now + 300,
            "auth_time": now,
            "nonce": params["nonce"],
            "name": "Olivier",
            "preferred_username": "oli",
        }
        good.update(claims)
        good = {k: v for k, v in good.items() if v is not None}
        code = secrets.token_urlsafe(16)
        self.codes[code] = (good, params["code_challenge"])
        return {"code": code, "state": params["state"], "iss": ISSUER}

    def token_for(self, claims):
        return self.key.sign(claims)

    def handle(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/jwks":
            self.jwks_fetches += 1
            return httpx.Response(200, json={"keys": [k.jwk for k in self.published]})
        assert request.url.path == "/token"
        form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
        expected = "Basic " + base64.b64encode(f"app:{SECRET}".encode()).decode()
        if request.headers.get("authorization") != expected:
            return httpx.Response(401, json={"error": "invalid_client"})
        claims, challenge = self.codes.pop(form["code"])
        verifier = b64(hashlib.sha256(form["code_verifier"].encode()).digest())
        if verifier != challenge or form["redirect_uri"] != REDIRECT:
            return httpx.Response(400, json={"error": "invalid_grant"})
        token = claims.pop("__token__", None) or self.token_for(claims)
        return httpx.Response(self.token_status, json={"id_token": token, "token_type": "Bearer"})


@pytest.fixture
def fake():
    return FakeId()


@pytest.fixture
def id_client(fake):
    http = httpx.AsyncClient(transport=httpx.MockTransport(fake.handle))
    return IdClient(ISSUER, "app", SECRET, REDIRECT, http=http)


class App:
    """An app that mounts the router: signs people in, and lets the signed-in one re-confirm."""

    def __init__(self, id_client):
        self.signed_in: list = []
        self.reconfirmed: list = []
        self.current: str | None = None

        async def on_sign_in(request, identity, response):
            self.signed_in.append(identity)
            self.current = identity.sub
            response.set_cookie("app_session", "s")

        async def on_reconfirm(request, identity, response):
            self.reconfirmed.append(identity)

        async def current_subject(request: Request):
            return self.current

        app = FastAPI()
        app.include_router(
            sign_in_router(
                id_client,
                on_sign_in=on_sign_in,
                on_reconfirm=on_reconfirm,
                current_subject=current_subject,
            )
        )
        self.browser = TestClient(app, base_url=APP, follow_redirects=False)

    def start(self, path="/auth/login", **params):
        r = self.browser.get(path, params=params)
        assert r.status_code == 302, r.text
        return r.headers["location"]

    def callback(self, params):
        return self.browser.get("/auth/callback", params=params)


@pytest.fixture
def app(id_client):
    return App(id_client)


def clock(monkeypatch, wall=None, monotonic=None):
    """The package's clock, moved: `wall` for time.time(), `monotonic` for time.monotonic()."""
    monkeypatch.setattr(
        client_module,
        "time",
        SimpleNamespace(
            time=(lambda: wall) if wall else time.time,
            monotonic=(lambda: monotonic) if monotonic else time.monotonic,
        ),
    )


def refused(response, code):
    assert response.status_code == 400, response.text
    assert f"({code})" in response.text
    return True


class TestSigningIn:
    def test_the_redirect_to_id(self, app):
        location = app.start(next="/notes/1")
        assert location.startswith(f"{ISSUER}/authorize?")
        params = parse_qs(urlsplit(location).query)
        assert params["client_id"] == ["app"] and params["redirect_uri"] == [REDIRECT]
        assert params["response_type"] == ["code"] and params["scope"] == ["openid profile"]
        assert params["code_challenge_method"] == ["S256"]
        assert len(params["state"][0]) >= 32 and len(params["nonce"][0]) >= 32
        assert "max_age" not in params and "prompt" not in params

    def test_the_transaction_cookie(self, app):
        r = app.browser.get("/auth/login")
        cookie = r.headers["set-cookie"]
        assert cookie.startswith("__Host-id_tx=")
        for part in ("HttpOnly", "Max-Age=600", "Path=/", "SameSite=lax", "Secure"):
            assert part in cookie
        assert "Domain" not in cookie
        # The verifier never leaves the app in the clear: the cookie is signed, but the browser
        # sees it, so the challenge is all id gets.
        assert r.headers["cache-control"] == "no-store"

    def test_plain_http_on_localhost_has_no_host_prefix(self, fake):
        local = IdClient(
            "http://localhost:8000", "app", SECRET, "http://localhost:5173/auth/callback"
        )
        app = App(local)
        cookie = app.browser.get("/auth/login").headers["set-cookie"]
        assert cookie.startswith("id_tx=") and "Secure" not in cookie

    def test_a_good_sign_in(self, app, fake):
        r = app.callback(fake.code(app.start(next="/notes/1")))
        assert r.status_code == 303 and r.headers["location"] == "/notes/1"
        [identity] = app.signed_in
        assert identity.sub == SUB and identity.username == "oli" and identity.name == "Olivier"
        assert not identity.reconfirmed and not app.reconfirmed
        cookies = r.headers.get_list("set-cookie")
        assert any(c.startswith("app_session=s") for c in cookies)
        # The transaction is used up.
        assert any(c.startswith('__Host-id_tx=""') and "Max-Age=0" in c for c in cookies)

    def test_the_callback_works_once(self, app, fake):
        params = fake.code(app.start())
        assert app.callback(params).status_code == 303
        assert refused(app.callback(params), "no_transaction")

    @pytest.mark.parametrize(
        "next", ["https://evil.test/", "//evil.test/", "/\\evil.test", "evil", "/a\nb", ""]
    )
    def test_next_is_a_path_on_the_app(self, app, fake, next):
        r = app.callback(fake.code(app.start(next=next)))
        assert r.headers["location"] == "/"

    def test_safe_next_keeps_paths(self):
        assert safe_next("/a/b?c=d#e") == "/a/b?c=d#e"
        assert safe_next(None) == "/"


class TestTheCallback:
    def test_errors_from_id_are_refused(self, app, fake):
        location = app.start()
        state = parse_qs(urlsplit(location).query)["state"][0]
        r = app.callback({"error": "access_denied", "state": state, "iss": ISSUER})
        assert refused(r, "access_denied") and not app.signed_in

    def test_another_state(self, app, fake):
        params = fake.code(app.start())
        assert refused(app.callback({**params, "state": "x" * 32}), "state_mismatch")
        params.pop("state")
        assert refused(app.callback(params), "no_transaction")  # the first try used it up

    def test_a_state_that_isnt_ascii(self, app, fake):
        """Compared as bytes: compare_digest raises on non-ASCII text, which would be a 500."""
        params = fake.code(app.start())
        assert refused(app.callback({**params, "state": "é" * 32}), "state_mismatch")

    def test_no_state(self, app, fake):
        params = fake.code(app.start())
        params.pop("state")
        assert refused(app.callback(params), "state_mismatch")

    @pytest.mark.parametrize("iss", [None, "https://evil.test", "https://id.test/"])
    def test_another_issuer_in_the_callback(self, app, fake, iss):
        """RFC 9207: a code from another server (a mix-up) is never exchanged."""
        params = {**fake.code(app.start()), "iss": iss}
        params = {k: v for k, v in params.items() if v is not None}
        assert refused(app.callback(params), "issuer_mismatch")

    def test_a_callback_this_browser_did_not_start(self, app, fake, id_client):
        """Login CSRF: someone else's code and state, in a browser with no transaction."""
        other = App(id_client)
        params = fake.code(other.start())
        assert refused(app.callback(params), "no_transaction") and not app.signed_in

    def test_a_tampered_transaction(self, app, fake):
        params = fake.code(app.start())
        value = app.browser.cookies["__Host-id_tx"]
        body, mac = value.split(".")
        data = json.loads(base64.urlsafe_b64decode(body + "=="))
        forged = b64(json.dumps({**data, "next": "https://evil.test"}).encode())
        app.browser.cookies.set("__Host-id_tx", f"{forged}.{mac}", domain="app.test")
        assert refused(app.callback(params), "no_transaction")

    def test_a_transaction_signed_for_another_client(self, fake):
        other = IdClient(ISSUER, "app", "another-secret", REDIRECT)
        tx = Transaction.new()
        with pytest.raises(IdError, match="no_transaction"):
            IdClient(ISSUER, "app", SECRET, REDIRECT).unseal(other.seal(tx))

    def test_an_old_transaction(self, id_client, monkeypatch):
        tx = Transaction.new()
        sealed = id_client.seal(tx)
        clock(monkeypatch, wall=tx.started + 601)
        with pytest.raises(IdError, match="took too long"):
            id_client.unseal(sealed)

    def test_the_token_request_fails(self, app, fake):
        fake.token_status = 500
        assert refused(app.callback(fake.code(app.start())), "token_request_failed")

    def test_the_code_is_exchanged_with_the_secret_and_verifier(self, app, fake):
        params = fake.code(app.start())
        # The fake id checks both; a wrong verifier comes back as invalid_grant.
        code, (claims, _) = params["code"], fake.codes[params["code"]]
        fake.codes[code] = (claims, "not-the-challenge")
        assert refused(app.callback(params), "token_request_failed")


def other_key_token(claims):
    return Key().sign(claims)


class TestTheToken:
    """Every way an ID token can be wrong, each refused."""

    def now(self):
        return int(time.time())

    @pytest.mark.parametrize(
        "claims",
        [
            {"iss": "https://evil.test"},
            {"iss": None},
            {"aud": "another-app"},
            {"aud": ["app", "another-app"]},
            {"aud": None},
            {"exp": int(time.time()) - 60},
            {"exp": None},
            {"iat": int(time.time()) + 600},
            {"iat": None},
            {"nonce": "another-sign-in"},
            {"nonce": "é"},
            {"nonce": None},
            {"auth_time": None},
            {"auth_time": "yesterday"},
            {"auth_time": int(time.time()) + 600},
            {"sub": None},
            {"sub": ""},
        ],
        # Stable names (no times in them): xdist workers must collect the same tests.
        ids=lambda c: ",".join(
            f"{k}={v if not isinstance(v, int) else 'time'}" for k, v in c.items()
        ),
    )
    def test_wrong_claims(self, app, fake, claims):
        assert refused(app.callback(fake.code(app.start(), **claims)), "invalid_token")
        assert not app.signed_in

    def test_some_clock_skew_is_fine(self, app, fake):
        now = self.now()
        r = app.callback(fake.code(app.start(), exp=now - 10, iat=now + 10, auth_time=now + 10))
        assert r.status_code == 303

    def forge(self, fake, location, make):
        params = fake.code(location)
        claims, challenge = fake.codes[params["code"]]
        fake.codes[params["code"]] = ({**claims, "__token__": make(claims)}, challenge)
        return params

    def test_signed_by_another_key(self, app, fake):
        params = self.forge(fake, app.start(), lambda c: Key(kid=fake.key.kid).sign(c))
        assert refused(app.callback(params), "invalid_token")

    def test_alg_none(self, app, fake):
        def unsigned(claims):
            header = b64(json.dumps({"alg": "none", "kid": fake.key.kid}).encode())
            return f"{header}.{b64(json.dumps(claims).encode())}."

        assert refused(app.callback(self.forge(fake, app.start(), unsigned)), "invalid_token")

    def test_hs256_with_the_public_key_as_secret(self, app, fake):
        """The classic confusion: an HMAC keyed with what /jwks publishes."""
        public = fake.key.private.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )

        def confused(claims):
            return jwt.encode(
                claims,
                hashlib.sha256(public).digest(),
                algorithm="HS256",
                headers={"kid": fake.key.kid},
            )

        assert refused(app.callback(self.forge(fake, app.start(), confused)), "invalid_token")

    def test_no_kid(self, app, fake):
        def no_kid(claims):
            return jwt.encode(claims, fake.key.private, algorithm="ES256")

        assert refused(app.callback(self.forge(fake, app.start(), no_kid)), "invalid_token")

    def test_garbage(self, app, fake):
        params = self.forge(fake, app.start(), lambda c: "not.a.token")
        assert refused(app.callback(params), "invalid_token")


class TestKeys:
    def test_jwks_is_cached(self, app, fake):
        for _ in range(3):
            assert app.callback(fake.code(app.start())).status_code == 303
        assert fake.jwks_fetches == 1

    def test_a_rotation_is_picked_up(self, app, fake, monkeypatch):
        assert app.callback(fake.code(app.start())).status_code == 303
        fake.key = Key()
        fake.published = [fake.key]
        # A new kid right after a fetch: not fetched again yet (no hammering id)...
        assert refused(app.callback(fake.code(app.start())), "invalid_token")
        assert fake.jwks_fetches == 1
        # ...but a minute later, it is.
        clock(monkeypatch, monotonic=time.monotonic() + 61)
        assert app.callback(fake.code(app.start())).status_code == 303
        assert fake.jwks_fetches == 2

    def test_a_dropped_key_stops_working_after_the_cache(self, app, fake, monkeypatch):
        assert app.callback(fake.code(app.start())).status_code == 303
        fake.published = [Key()]
        clock(monkeypatch, monotonic=time.monotonic() + 301)
        assert refused(app.callback(fake.code(app.start())), "invalid_token")

    def test_only_p256_keys_are_taken(self, app, fake):
        fake.published = []
        fake.key.jwk = {**fake.key.jwk, "crv": "P-384"}
        fake.published = [fake.key]
        assert refused(app.callback(fake.code(app.start())), "invalid_token")


class TestReconfirming:
    def signed_in(self, app, fake):
        assert app.callback(fake.code(app.start())).status_code == 303
        return app

    def test_the_redirect_asks_for_the_passkey(self, app, fake):
        params = parse_qs(urlsplit(self.signed_in(app, fake).start("/auth/reconfirm")).query)
        assert params["max_age"] == ["0"] and params["prompt"] == ["login"]

    def test_a_good_reconfirmation(self, app, fake):
        self.signed_in(app, fake)
        location = app.start("/auth/reconfirm", next="/settings")
        r = app.callback(fake.code(location, auth_time=int(time.time())))
        assert r.status_code == 303 and r.headers["location"] == "/settings"
        [identity] = app.reconfirmed
        assert identity.reconfirmed and identity.sub == SUB
        assert len(app.signed_in) == 1  # not a new sign-in

    def test_signed_out_there_is_nothing_to_reconfirm(self, app):
        assert app.browser.get("/auth/reconfirm").status_code == 401

    def test_an_earlier_passkey_check_is_refused(self, app, fake):
        """A token from an earlier sign-in (say id ignored max_age): auth_time predates the
        request."""
        self.signed_in(app, fake)
        location = app.start("/auth/reconfirm")
        r = app.callback(fake.code(location, auth_time=int(time.time()) - 60))
        assert refused(r, "reconfirm_stale") and not app.reconfirmed

    def test_a_check_too_long_ago_is_refused(self, app, fake, monkeypatch):
        self.signed_in(app, fake)
        location = app.start("/auth/reconfirm")
        params = fake.code(location, auth_time=int(time.time()))
        clock(monkeypatch, wall=time.time() + 301)  # the package's clock only, not PyJWT's
        assert refused(app.callback(params), "reconfirm_stale")

    def test_someone_else_confirming_is_refused(self, app, fake):
        self.signed_in(app, fake)
        location = app.start("/auth/reconfirm")
        r = app.callback(fake.code(location, sub="someone-else"))
        assert refused(r, "reconfirm_other_user") and not app.reconfirmed

    def test_the_app_session_changed_in_between(self, app, fake):
        self.signed_in(app, fake)
        location = app.start("/auth/reconfirm")
        app.current = "someone-else"
        assert refused(app.callback(fake.code(location)), "reconfirm_other_user")

    def test_a_plain_sign_in_token_never_counts_as_a_reconfirmation(self, app, fake):
        """A callback for /auth/login doesn't unlock anything, whatever its auth_time."""
        self.signed_in(app, fake)
        app.callback(fake.code(app.start()))
        assert not app.reconfirmed

    def test_reconfirm_needs_a_subject(self):
        with pytest.raises(ValueError):
            Transaction.new(reconfirm=True)

    def test_the_router_needs_both_reconfirm_handlers(self, id_client):
        async def handler(request, identity, response):
            return None

        with pytest.raises(ValueError):
            sign_in_router(id_client, on_sign_in=handler, on_reconfirm=handler)


def test_the_secret_is_required():
    with pytest.raises(ValueError):
        IdClient(ISSUER, "app", "", REDIRECT)


LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout"


def logout_token(fake, typ="logout+jwt", **claims):
    """A logout token from the fake id, with `claims` over the right ones (None removes one)."""
    now = int(time.time())
    good = {
        "iss": ISSUER,
        "aud": "app",
        "iat": now,
        "exp": now + 120,
        "jti": secrets.token_urlsafe(8),
        "sub": SUB,
        "sid": "the-sid",
        "events": {LOGOUT_EVENT: {}},
    }
    good.update(claims)
    good = {k: v for k, v in good.items() if v is not None}
    return fake.key.sign(good, typ=typ)


class LogoutApp:
    """An app that mounts the router with `on_logout`."""

    def __init__(self, id_client):
        self.logouts: list = []

        async def on_sign_in(request, identity, response):
            return None

        async def on_logout(request, logout):
            self.logouts.append(logout)

        app = FastAPI()
        app.include_router(sign_in_router(id_client, on_sign_in=on_sign_in, on_logout=on_logout))
        self.server = TestClient(app, base_url=APP)

    def post(self, token, **kwargs):
        return self.server.post("/auth/backchannel-logout", data={"logout_token": token}, **kwargs)


@pytest.fixture
def logout_app(id_client):
    return LogoutApp(id_client)


class TestBackchannelLogout:
    def test_a_good_logout_token(self, logout_app, fake):
        r = logout_app.post(logout_token(fake))
        assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
        [logout] = logout_app.logouts
        assert logout.sid == "the-sid" and logout.sub == SUB

    def test_application_typ_is_fine_too(self, logout_app, fake):
        assert logout_app.post(logout_token(fake, typ="application/logout+jwt")).status_code == 200

    @pytest.mark.parametrize(
        "claims",
        [
            {"iss": "https://evil.test"},
            {"aud": "another-app"},
            {"aud": ["app", "another-app"]},
            {"events": None},
            {"events": {"http://example.test/other": {}}},
            {"events": {LOGOUT_EVENT: "yes"}},
            {"nonce": "x"},
            {"sid": None},
            {"sid": ""},
            {"sub": 42},
            {"jti": None},
            {"iat": None},
            {"exp": None},
            {"exp": int(time.time()) - 600},
            {"iat": int(time.time()) - 600, "exp": int(time.time()) + 60},
        ],
        ids=lambda c: ",".join(f"{k}={'time' if isinstance(v, int) else v}" for k, v in c.items()),
    )
    def test_wrong_claims(self, logout_app, fake, claims):
        r = logout_app.post(logout_token(fake, **claims))
        assert r.status_code == 400 and r.json()["error"] == "invalid_request"
        assert not logout_app.logouts

    def test_an_id_token_is_not_a_logout_token(self, logout_app, fake):
        """Same key, same issuer and audience: the typ (and the missing event) still refuse it."""
        assert logout_app.post(logout_token(fake, typ="JWT")).status_code == 400
        now = int(time.time())
        id_token = fake.key.sign(
            {
                "iss": ISSUER,
                "sub": SUB,
                "aud": "app",
                "iat": now,
                "exp": now + 300,
                "auth_time": now,
                "nonce": "n",
                "sid": "the-sid",
            },
            typ="JWT",
        )
        assert logout_app.post(id_token).status_code == 400
        assert not logout_app.logouts

    def test_another_key(self, logout_app, fake):
        stranger = Key(kid=fake.key.kid)
        token = stranger.sign(
            jwt.decode(logout_token(fake), options={"verify_signature": False}), typ="logout+jwt"
        )
        assert logout_app.post(token).status_code == 400

    @pytest.mark.parametrize("alg", ["none", "HS256"])
    def test_other_algorithms(self, logout_app, fake, alg):
        claims = jwt.decode(logout_token(fake), options={"verify_signature": False})
        if alg == "none":
            token = jwt.encode(claims, None, algorithm="none", headers={"typ": "logout+jwt"})
        else:
            pem = fake.key.private.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )
            token = jwt.encode(
                claims,
                hashlib.sha256(pem).digest(),
                algorithm="HS256",
                headers={"kid": fake.key.kid, "typ": "logout+jwt"},
            )
        assert logout_app.post(token).status_code == 400

    def test_used_once(self, logout_app, fake):
        token = logout_token(fake)
        assert logout_app.post(token).status_code == 200
        assert logout_app.post(token).status_code == 400
        assert len(logout_app.logouts) == 1

    def test_a_form_with_one_token(self, logout_app, fake):
        token = logout_token(fake)
        r = logout_app.server.post("/auth/backchannel-logout", json={"logout_token": token})
        assert r.status_code == 400
        r = logout_app.server.post(
            "/auth/backchannel-logout",
            content=f"logout_token={token}&logout_token={token}",
            headers={"content-type": "application/x-www-form-urlencoded"},
        )
        assert r.status_code == 400
        assert not logout_app.logouts

    def test_no_route_without_on_logout(self, app, fake):
        r = app.browser.post("/auth/backchannel-logout", data={"logout_token": logout_token(fake)})
        assert r.status_code in (404, 405)


class TestSid:
    def test_the_identity_carries_the_sid(self, app, fake):
        assert app.callback(fake.code(app.start(), sid="s-1")).status_code == 303
        assert app.signed_in[0].sid == "s-1"

    def test_none_without_one(self, app, fake):
        app.callback(fake.code(app.start()))
        assert app.signed_in[0].sid is None


class TestPopup:
    REF = "a1b2c3d4e5f6g7h8"

    def signed_in(self, app, fake):
        app.callback(fake.code(app.start()))
        return app

    def test_comes_back_with_its_value(self, app, fake):
        app = self.signed_in(app, fake)
        location = app.start("/auth/reconfirm", next="/notes/1?tab=x", popup=self.REF)
        r = app.callback(fake.code(location))
        assert r.status_code == 303
        assert r.headers["location"] == f"/notes/1?tab=x&id_popup={self.REF}"
        assert app.reconfirmed

    def test_an_error_comes_back_with_it_too(self, app, fake):
        app = self.signed_in(app, fake)
        location = app.start("/auth/reconfirm", popup=self.REF)
        old = int(time.time()) - 3600
        r = app.callback(fake.code(location, auth_time=old))
        # plain_error answers 400 without a Location: nothing to add to, nothing broken.
        assert refused(r, "reconfirm_stale") and "location" not in r.headers

    @pytest.mark.parametrize("ref", ["short", "has spaces in it", "<script>alert(1)</script>"])
    def test_a_value_that_isnt_one_is_ignored(self, app, fake, ref):
        app = self.signed_in(app, fake)
        r = app.callback(fake.code(app.start("/auth/reconfirm", next="/x", popup=ref)))
        assert r.headers["location"] == "/x"

    def test_only_for_a_reconfirmation(self, app, fake):
        r = app.callback(fake.code(app.start("/auth/login", next="/x", popup=self.REF)))
        assert r.headers["location"] == "/x"
