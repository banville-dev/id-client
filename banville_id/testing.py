"""A stand-in for id, for an app's own tests. Never used in production: nothing imports it but
tests, and it signs whatever it's told to.

In pytest, through `httpx.MockTransport`::

    fake = FakeId(client_id="knowledge")
    app = create_app(..., id_url=fake.issuer, id_client_secret="x", id_subject=fake.sub,
                     id_transport=fake.transport())
    r = browser.get("/auth/login")                       # → id's /authorize
    browser.get("/auth/callback", params=fake.callback(r.headers["location"]))

`callback()` takes claims over the good ones (None removes one): `auth_time=...`, `sub=...`.
`logout_token(sid)` is what id posts to `/auth/backchannel-logout`.

In a browser test (Playwright), as a server the app's `<APP>_ID_URL` points at::

    python -m banville_id.testing --port 8099 --client-id knowledge --sub <sub>

Its `/authorize` signs the owner in at once (`auth_time` now, so a re-confirmation passes) and
sends the browser back with a code; `/token` and `/jwks` answer like id's.
"""

import base64
import hashlib
import json
import secrets
import time
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import ec

LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout"
DEFAULT_SUB = "6f1c0f7e-0000-4000-8000-000000000001"


class FakeId:
    def __init__(
        self,
        issuer: str = "https://id.test",
        client_id: str = "app",
        *,
        sub: str = DEFAULT_SUB,
        sid: str = "fake-sid",
    ) -> None:
        self.issuer = issuer.rstrip("/")
        self.client_id = client_id
        self.sub = sub
        self.sid = sid
        self.key = ec.generate_private_key(ec.SECP256R1())
        public = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(self.key.public_key()))
        self.kid = secrets.token_hex(8)
        self.jwk = {**public, "kid": self.kid, "alg": "ES256", "use": "sig"}
        self._codes: dict[str, tuple[str, str]] = {}  # code → (id token, PKCE challenge)

    def sign(self, claims: dict[str, Any], typ: str = "JWT") -> str:
        return jwt.encode(
            claims, self.key, algorithm="ES256", headers={"kid": self.kid, "typ": typ}
        )

    def authorize(self, params: dict[str, str], **claims: Any) -> dict[str, str]:
        """id's answer to an authorization request's parameters: the callback's query."""
        now = int(time.time())
        good: dict[str, Any] = {
            "iss": self.issuer,
            "sub": self.sub,
            "aud": params["client_id"],
            "iat": now,
            "exp": now + 300,
            "auth_time": now,
            "nonce": params["nonce"],
            "sid": self.sid,
            "name": "Olivier",
            "preferred_username": "oli",
        }
        good.update(claims)
        good = {k: v for k, v in good.items() if v is not None}
        code = secrets.token_urlsafe(16)
        self._codes[code] = (self.sign(good), params.get("code_challenge", ""))
        return {"code": code, "state": params["state"], "iss": self.issuer}

    def callback(self, location: str, **claims: Any) -> dict[str, str]:
        """The browser coming back from id, given the app's redirect to /authorize."""
        assert location.startswith(f"{self.issuer}/authorize?"), location
        params = {k: v[0] for k, v in parse_qs(urlsplit(location).query).items()}
        return self.authorize(params, **claims)

    def logout_token(self, sid: str | None = None, **claims: Any) -> str:
        """What id posts to the app when the id session `sid` ends."""
        now = int(time.time())
        good: dict[str, Any] = {
            "iss": self.issuer,
            "aud": self.client_id,
            "iat": now,
            "exp": now + 120,
            "jti": secrets.token_urlsafe(8),
            "sub": self.sub,
            "sid": sid or self.sid,
            "events": {LOGOUT_EVENT: {}},
        }
        good.update(claims)
        return self.sign({k: v for k, v in good.items() if v is not None}, typ="logout+jwt")

    def _token(self, form: dict[str, str]) -> tuple[int, dict[str, Any]]:
        entry = self._codes.pop(form.get("code", ""), None)
        if entry is None:
            return 400, {"error": "invalid_grant"}
        token, challenge = entry
        verifier = form.get("code_verifier", "")
        digest = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        if challenge and digest.rstrip(b"=").decode() != challenge:
            return 400, {"error": "invalid_grant"}
        return 200, {"id_token": token, "token_type": "Bearer"}

    def handle(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/jwks":
            return httpx.Response(200, json={"keys": [self.jwk]})
        form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
        status, body = self._token(form)
        return httpx.Response(status, json=body)

    def transport(self) -> httpx.MockTransport:
        """For the app's IdClient (`http=httpx.AsyncClient(transport=fake.transport())`)."""
        return httpx.MockTransport(self.handle)

    def asgi(self) -> Any:
        """The fake as a server, for browser tests."""
        from fastapi import FastAPI, Request
        from fastapi.responses import JSONResponse, RedirectResponse

        app = FastAPI()

        @app.get("/authorize")
        async def authorize(request: Request) -> RedirectResponse:
            params = dict(request.query_params)
            back = self.authorize(params)
            joiner = "&" if "?" in params["redirect_uri"] else "?"
            return RedirectResponse(params["redirect_uri"] + joiner + urlencode(back), 302)

        @app.post("/token")
        async def token(request: Request) -> JSONResponse:
            form = {k: v[0] for k, v in parse_qs((await request.body()).decode()).items()}
            status, body = self._token(form)
            return JSONResponse(body, status_code=status)

        @app.get("/jwks")
        async def jwks() -> dict[str, Any]:
            return {"keys": [self.jwk]}

        return app


def main() -> None:
    import argparse

    import uvicorn  # type: ignore[import-not-found]  # the app's dependency, not ours

    parser = argparse.ArgumentParser(description="A fake id for an app's browser tests.")
    parser.add_argument("--port", type=int, default=8099)
    parser.add_argument("--client-id", required=True)
    parser.add_argument("--sub", default=DEFAULT_SUB)
    args = parser.parse_args()
    fake = FakeId(f"http://127.0.0.1:{args.port}", args.client_id, sub=args.sub)
    uvicorn.run(fake.asgi(), host="127.0.0.1", port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
