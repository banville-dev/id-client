"""The checks an app makes on what id sends back. They live here and nowhere else.

A sign-in is a `Transaction` (kept by the browser in a signed cookie between the redirect to id
and the callback) and the callback's parameters. `IdClient.complete` turns the two into an
`Identity`, or raises `IdError`:

- the callback: `state` is the transaction's, `iss` is id (RFC 9207), no `error`;
- the code is exchanged at `/token` with the client secret and the PKCE verifier;
- the ID token: ES256 only, signed by a key in id's `/jwks`, `iss`, `aud` (exactly this client),
  `exp` and `iat` (30 seconds of leeway), the transaction's `nonce`, `auth_time` present;
- a re-confirmation also needs a passkey check made after the transaction started and at most
  five minutes ago, by the user who asked for it.

A **logout token** (OIDC Back-Channel Logout, posted by id when an id session ends) goes through
`IdClient.verify_logout_token`: ES256 with `typ: logout+jwt`, signed by id, `iss`, `aud`, fresh
`iat`, the logout event, a `sid`, no `nonce`, and a `jti` not seen before.
"""

import base64
import hashlib
import hmac
import json
import re
import secrets
import time
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import urlencode

import httpx
import jwt

LEEWAY = 30  # seconds of clock skew allowed on exp, iat and auth_time
TRANSACTION_TTL = 600  # between the redirect to id and the callback
RECONFIRM_MAX_AGE = 300  # a re-confirmation's passkey check is at most this old
JWKS_TTL = 300  # id serves /jwks with max-age 300
JWKS_REFETCH = 60  # an unknown kid fetches /jwks again at most this often
LOGOUT_MAX_AGE = 120  # a logout token's iat is at most this old (plus LEEWAY)
LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout"
# The page's own random value for a popup re-confirmation, echoed back as `id_popup`.
POPUP_REF = re.compile(r"^[A-Za-z0-9_-]{8,64}$")


def _same(a: str, b: str) -> bool:
    """Constant-time equality for any text (compare_digest refuses non-ASCII strings)."""
    return hmac.compare_digest(a.encode(), b.encode())


class IdError(Exception):
    """A sign-in that must not go through. `code` is id's OIDC error (`access_denied`,
    `login_required`...) or one of this package's (`state_mismatch`, `invalid_token`...)."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


@dataclass(frozen=True)
class Identity:
    sub: str  # the user's id at id: stable, what the app keys its users on
    username: str
    name: str
    auth_time: int  # when the passkey check behind this sign-in happened
    reconfirmed: bool  # a re-confirmation (max_age=0) that passed its checks
    next: str  # where the app sends the browser afterwards (a path on the app)
    claims: dict[str, Any] = field(repr=False)
    # The id session behind it: a logout token names it when that session ends. Store it with
    # the app's session.
    sid: str | None = None


@dataclass(frozen=True)
class Logout:
    """A verified logout token: the id session `sid` (of user `sub`) has ended."""

    sid: str
    sub: str | None


@dataclass(frozen=True)
class Transaction:
    state: str
    nonce: str
    verifier: str
    started: float
    next: str = "/"
    reconfirm: bool = False
    subject: str | None = None  # who asked for the re-confirmation
    popup: str | None = None  # a popup re-confirmation: the page's value, echoed as `id_popup`

    @classmethod
    def new(
        cls,
        next: str = "/",
        *,
        reconfirm: bool = False,
        subject: str | None = None,
        popup: str | None = None,
    ) -> "Transaction":
        if reconfirm and not subject:
            raise ValueError("a re-confirmation is for a signed-in user")
        return cls(
            state=secrets.token_urlsafe(24),
            nonce=secrets.token_urlsafe(24),
            verifier=secrets.token_urlsafe(48),
            started=time.time(),
            next=safe_next(next),
            reconfirm=reconfirm,
            subject=subject,
            popup=popup if reconfirm and popup and POPUP_REF.match(popup) else None,
        )


def safe_next(value: str | None) -> str:
    """A path on the app, or `/`: never another site (`//evil`, `/\\evil`, `https://...`)."""
    if (
        not value
        or not value.startswith("/")
        or value.startswith("//")
        or "\\" in value
        or any(ord(c) < 0x20 or c == "\x7f" for c in value)
    ):
        return "/"
    return value


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def s256(verifier: str) -> str:
    return _b64(hashlib.sha256(verifier.encode()).digest())


class IdClient:
    def __init__(
        self,
        issuer: str,
        client_id: str,
        client_secret: str,
        redirect_uri: str,
        *,
        http: httpx.AsyncClient | None = None,
    ) -> None:
        if not client_secret:
            raise ValueError("client_secret is required")
        self.issuer = issuer.rstrip("/")
        self.client_id = client_id
        self.client_secret = client_secret
        self.redirect_uri = redirect_uri
        self.http = http or httpx.AsyncClient(timeout=10)
        # The transaction cookie's key, derived from the secret: nothing more to configure.
        self._seal_key = hmac.new(
            client_secret.encode(), b"banville-id transaction", hashlib.sha256
        ).digest()
        self._jwks: dict[str, jwt.PyJWK] = {}
        self._jwks_at = 0.0  # time.monotonic() of the last fetch
        self._logout_jtis: dict[str, float] = {}  # jti → when it can be forgotten

    async def aclose(self) -> None:
        await self.http.aclose()

    # The redirect to id.

    def authorization_url(self, tx: Transaction) -> str:
        params = {
            "client_id": self.client_id,
            "redirect_uri": self.redirect_uri,
            "response_type": "code",
            "scope": "openid profile",
            "state": tx.state,
            "nonce": tx.nonce,
            "code_challenge": s256(tx.verifier),
            "code_challenge_method": "S256",
        }
        if tx.reconfirm:
            params |= {"max_age": "0", "prompt": "login"}
        return f"{self.issuer}/authorize?{urlencode(params)}"

    def seal(self, tx: Transaction) -> str:
        body = _b64(json.dumps(asdict(tx), separators=(",", ":")).encode())
        mac = hmac.new(self._seal_key, body.encode(), hashlib.sha256).digest()
        return f"{body}.{_b64(mac)}"

    def unseal(self, value: str | None) -> Transaction:
        if not value:
            raise IdError("no_transaction", "no sign-in in progress in this browser")
        body, _, mac = value.partition(".")
        expected = hmac.new(self._seal_key, body.encode(), hashlib.sha256).digest()
        try:
            if not hmac.compare_digest(_unb64(mac), expected):
                raise ValueError("bad signature")
            tx = Transaction(**json.loads(_unb64(body)))
        except (ValueError, TypeError) as exc:
            raise IdError("no_transaction", "the sign-in cookie is not valid") from exc
        if not 0 <= time.time() - tx.started <= TRANSACTION_TTL:
            raise IdError("no_transaction", "the sign-in took too long")
        return tx

    # The callback.

    async def complete(self, tx: Transaction, params: dict[str, str]) -> Identity:
        if not _same(params.get("state", ""), tx.state):
            raise IdError("state_mismatch", "the callback is not for this browser's sign-in")
        if params.get("iss") != self.issuer:
            raise IdError("issuer_mismatch", "the callback does not come from id")
        if "error" in params:
            raise IdError(params["error"], params.get("error_description", ""))
        if not params.get("code"):
            raise IdError("invalid_request", "no code")
        id_token = await self._exchange(params["code"], tx.verifier)
        claims = await self.verify_id_token(id_token, tx.nonce)
        if tx.reconfirm:
            self._check_reconfirmation(claims, tx)
        return Identity(
            sub=claims["sub"],
            username=claims.get("preferred_username", ""),
            name=claims.get("name", ""),
            auth_time=claims["auth_time"],
            reconfirmed=tx.reconfirm,
            next=tx.next,
            claims=claims,
            sid=claims["sid"] if isinstance(claims.get("sid"), str) and claims["sid"] else None,
        )

    async def _exchange(self, code: str, verifier: str) -> str:
        try:
            r = await self.http.post(
                f"{self.issuer}/token",
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": self.redirect_uri,
                    "code_verifier": verifier,
                },
                auth=(self.client_id, self.client_secret),
                headers={"Accept": "application/json"},
            )
            body = r.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise IdError("token_request_failed", str(exc)) from exc
        if r.status_code != 200 or not isinstance(body, dict):
            error = body.get("error") if isinstance(body, dict) else None
            raise IdError("token_request_failed", f"{r.status_code} {error or ''}".strip())
        token = body.get("id_token")
        if not isinstance(token, str):
            raise IdError("token_request_failed", "no id_token")
        return token

    # The ID token.

    async def verify_id_token(self, token: str, nonce: str) -> dict[str, Any]:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.InvalidTokenError as exc:
            raise IdError("invalid_token", str(exc)) from exc
        # The algorithm is fixed, never taken from the token: no `none`, no HS256 with the
        # public key as its secret.
        if header.get("alg") != "ES256" or not isinstance(header.get("kid"), str):
            raise IdError("invalid_token", "not an ES256 token with a kid")
        key = await self._key(header["kid"])
        try:
            claims: dict[str, Any] = jwt.decode(
                token,
                key,
                algorithms=["ES256"],
                audience=self.client_id,
                issuer=self.issuer,
                leeway=LEEWAY,
                options={
                    "require": ["iss", "sub", "aud", "exp", "iat", "auth_time", "nonce"],
                    "verify_iat": True,
                },
            )
        except jwt.InvalidTokenError as exc:
            raise IdError("invalid_token", str(exc)) from exc
        # id issues a single audience; anything else is not a token for this app alone.
        if claims["aud"] != self.client_id:
            raise IdError("invalid_token", "the audience is not this client alone")
        if not isinstance(claims["nonce"], str) or not _same(claims["nonce"], nonce):
            raise IdError("invalid_token", "the nonce belongs to another sign-in")
        if not isinstance(claims["sub"], str) or not claims["sub"]:
            raise IdError("invalid_token", "no subject")
        auth_time = claims["auth_time"]
        if not isinstance(auth_time, int) or isinstance(auth_time, bool):
            raise IdError("invalid_token", "auth_time is not a time")
        if auth_time > time.time() + LEEWAY:
            raise IdError("invalid_token", "auth_time is in the future")
        return claims

    # The logout token.

    async def verify_logout_token(self, token: str) -> Logout:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.InvalidTokenError as exc:
            raise IdError("invalid_token", str(exc)) from exc
        if header.get("alg") != "ES256" or not isinstance(header.get("kid"), str):
            raise IdError("invalid_token", "not an ES256 token with a kid")
        # Explicit typing, so an ID token never passes for a logout token (§2.4).
        if str(header.get("typ", "")).lower() not in ("logout+jwt", "application/logout+jwt"):
            raise IdError("invalid_token", "not a logout token")
        key = await self._key(header["kid"])
        try:
            claims: dict[str, Any] = jwt.decode(
                token,
                key,
                algorithms=["ES256"],
                audience=self.client_id,
                issuer=self.issuer,
                leeway=LEEWAY,
                options={"require": ["iss", "aud", "iat", "exp", "jti", "events"]},
            )
        except jwt.InvalidTokenError as exc:
            raise IdError("invalid_token", str(exc)) from exc
        if claims["aud"] != self.client_id:
            raise IdError("invalid_token", "the audience is not this client alone")
        events = claims["events"]
        if not isinstance(events, dict) or not isinstance(events.get(LOGOUT_EVENT), dict):
            raise IdError("invalid_token", "not a logout event")
        if "nonce" in claims:
            raise IdError("invalid_token", "a logout token has no nonce")
        iat = claims["iat"]
        if (
            not isinstance(iat, int)
            or isinstance(iat, bool)
            or iat < time.time() - (LOGOUT_MAX_AGE + LEEWAY)
        ):
            raise IdError("invalid_token", "too old")
        sid, sub = claims.get("sid"), claims.get("sub")
        if not isinstance(sid, str) or not sid:
            raise IdError("invalid_token", "no sid")
        if sub is not None and (not isinstance(sub, str) or not sub):
            raise IdError("invalid_token", "a bad sub")
        jti = claims["jti"]
        if not isinstance(jti, str) or not jti:
            raise IdError("invalid_token", "no jti")
        now = time.time()
        self._logout_jtis = {j: t for j, t in self._logout_jtis.items() if t > now}
        if jti in self._logout_jtis:
            raise IdError("invalid_token", "this logout token was already used")
        self._logout_jtis[jti] = now + LOGOUT_MAX_AGE + 2 * LEEWAY
        return Logout(sid=sid, sub=sub)

    async def _key(self, kid: str) -> jwt.PyJWK:
        now = time.monotonic()
        stale = not self._jwks_at or now - self._jwks_at > JWKS_TTL
        if stale or (kid not in self._jwks and now - self._jwks_at > JWKS_REFETCH):
            await self._fetch_jwks()
        jwk = self._jwks.get(kid)
        if jwk is None:
            raise IdError("invalid_token", "signed with a key that id does not publish")
        return jwk

    async def _fetch_jwks(self) -> None:
        self._jwks_at = time.monotonic()  # failures count too: no hammering id
        try:
            r = await self.http.get(f"{self.issuer}/jwks")
            r.raise_for_status()
            keys = r.json()["keys"]
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
            raise IdError("jwks_unavailable", str(exc)) from exc
        jwks = {}
        for k in keys:
            if (
                isinstance(k, dict)
                and k.get("kty") == "EC"
                and k.get("crv") == "P-256"
                and isinstance(k.get("kid"), str)
            ):
                jwks[k["kid"]] = jwt.PyJWK(k, algorithm="ES256")
        self._jwks = jwks

    @staticmethod
    def _check_reconfirmation(claims: dict[str, Any], tx: Transaction) -> None:
        auth_time = claims["auth_time"]
        # A check from before this request is an earlier sign-in, not a re-confirmation. A few
        # seconds of slack: auth_time is whole seconds, and the clocks are two machines'.
        if auth_time < tx.started - 5 or auth_time < time.time() - RECONFIRM_MAX_AGE:
            raise IdError("reconfirm_stale", "no passkey check for this re-confirmation")
        if claims["sub"] != tx.subject:
            raise IdError("reconfirm_other_user", "someone else confirmed")
