# banville-id

The apps' side of id, the single sign-on service at `id.banville.dev` (passkeys, and a small
subset of OpenID Connect with re-confirmation on demand): a FastAPI router that signs people in
through it, and every check on what it sends back. The checks live here and nowhere else; an
app never verifies an ID token by itself.

id itself is in a private repo; this package is public so the apps install it without
credentials. It holds no secrets: each app's client secret is in that app's configuration.

## Install

From this repo, by tag (the tags are `vX.Y.Z`, the package's version):

```bash
poetry add "git+https://github.com/banville-dev/id-client.git@v0.1.1"
```

It needs `pyjwt[crypto]`, `httpx` and `fastapi`.

## Use

Register the app with id first (`python -m id.clients add <app> --redirect
https://<app>/auth/callback`, then `allow`), and keep the secret in the app's configuration.

```python
from banville_id import IdClient, sign_in_router

id_client = IdClient(
    "https://id.banville.dev",
    "olihome",
    settings.id_client_secret,
    "https://home.banville.dev/auth/callback",
)


async def on_sign_in(request, identity, response):
    # Open the app's own session for identity.sub, and set its cookie on `response`
    # (a redirect to identity.next). Return another response to replace it.
    ...


async def on_reconfirm(request, identity, response):
    # The signed-in user just passed a passkey check: unlock the sensitive action.
    ...


async def current_subject(request):
    return ...  # the `sub` of the user signed in to the app now, or None


app.include_router(
    sign_in_router(
        id_client,
        on_sign_in=on_sign_in,
        on_reconfirm=on_reconfirm,
        current_subject=current_subject,
    )
)
```

| Route | |
|---|---|
| `GET /auth/login?next=/path` | Off to id; back at `next` (a path on the app, else `/`) once signed in |
| `GET /auth/reconfirm?next=/path` | Off to id with `max_age=0&prompt=login`: id asks for the passkey whatever its session. 401 when nobody is signed in to the app |
| `GET /auth/callback` | id comes back here: the checks, then `on_sign_in` or `on_reconfirm`. A refusal goes to `on_error` (default: a plain 400 with the code) |

`Identity` has `sub` (key the app's users on it), `username`, `name`, `auth_time`, `reconfirmed`,
`next` and the raw `claims`.

## What it checks

Between the redirect and the callback, the browser holds the sign-in in a cookie
(`__Host-id_tx`, or `id_tx` on http localhost): `state`, `nonce`, the PKCE verifier, when it
started, `next`, and for a re-confirmation who asked. HMAC-signed with a key derived from the
client secret, `HttpOnly`, `SameSite=Lax`, 10 minutes, used once.

- The callback: `state` is this browser's, `iss` is id (RFC 9207, against mix-ups), no `error`.
- The code goes to `/token` with the client secret (Basic) and the PKCE verifier.
- The ID token: ES256 only, whatever its header says (no `none`, no HS256 keyed with the public
  key); a key from id's `/jwks` (cached 5 minutes; an unknown `kid` fetches it again at most once
  a minute, which picks up a rotation); `iss`; `aud` exactly this client; `exp` and `iat` with
  30 seconds of leeway; the transaction's `nonce`; `sub` and `auth_time` present.
- A re-confirmation: `auth_time` after the request started (5 seconds of slack) and at most
  5 minutes ago, by the same `sub` that asked, still signed in to the app at the callback.

## Develop

```bash
poetry install
poetry run pytest                 # against a fake id
poetry run ruff check . && poetry run ruff format --check . && poetry run mypy
```

id's own suite runs this package against the real id (`backend/tests/test_client_package.py`
there, with the released tag as a dev dependency).

A release: bump `version` in `pyproject.toml`, commit, tag `v<version>` and push the tag; CI
checks the tag matches. Then the apps (and id's dev dependency) move to the new tag.

## Licence

MIT, see [LICENSE](LICENSE).
