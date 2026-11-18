"""The sign-in routes an app mounts: `/auth/login`, `/auth/reconfirm`, `/auth/callback`, and
`POST /auth/backchannel-logout` when the app handles logout tokens.

The app hands over what only it knows: how to open its session (`on_sign_in`), what a passed
re-confirmation unlocks (`on_reconfirm`), who is signed in now (`current_subject`, the `sub` it
stored at sign-in), and how to end the sessions an id session opened (`on_logout`, given the
`sid` it stored with them). Each sign-in handler gets the `Identity` and the redirect to
`identity.next`; it sets its cookies on that response, or returns a response of its own.

**A popup re-confirmation:** `/auth/reconfirm?popup=<value>`, opened by the page in a window of
its own, comes back to `next` with `id_popup=<value>` added, whatever happened; the page there
tells its opener (same origin, the same value) and closes. The opener then retries what the
owner clicked. The value is the page's own random one, so it only answers the request it made.
"""

import logging
from collections.abc import Awaitable, Callable
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse, RedirectResponse, Response

from .client import TRANSACTION_TTL, IdClient, Identity, IdError, Logout, Transaction

log = logging.getLogger("banville_id")

Handler = Callable[[Request, Identity, RedirectResponse], Awaitable[Response | None]]
CurrentSubject = Callable[[Request], Awaitable[str | None]]
ErrorHandler = Callable[[Request, IdError], Awaitable[Response]]
LogoutHandler = Callable[[Request, Logout], Awaitable[None]]


async def plain_error(request: Request, error: IdError) -> Response:
    return PlainTextResponse(f"Sign-in failed ({error.code}).", status_code=400)


def with_popup(response: Response, popup: str) -> None:
    """Adds `id_popup=<popup>` to a redirect's Location, keeping its path and query."""
    location = response.headers.get("location")
    if location is None:
        return
    parts = urlsplit(location)
    query = (parts.query + "&" if parts.query else "") + urlencode({"id_popup": popup})
    response.headers["location"] = urlunsplit(parts._replace(query=query))


def sign_in_router(
    id_client: IdClient,
    *,
    on_sign_in: Handler,
    on_reconfirm: Handler | None = None,
    current_subject: CurrentSubject | None = None,
    on_error: ErrorHandler = plain_error,
    on_logout: LogoutHandler | None = None,
    prefix: str = "/auth",
) -> APIRouter:
    """`on_reconfirm` and `current_subject` go together: without them, there is no
    `/auth/reconfirm`. The callback's path must be `id_client.redirect_uri`'s."""
    if (on_reconfirm is None) != (current_subject is None):
        raise ValueError("on_reconfirm and current_subject go together")
    router = APIRouter(prefix=prefix)
    # Host-only, sent back on id's top-level redirect to the callback (Lax), never to scripts.
    secure = id_client.redirect_uri.startswith("https://")
    cookie = "__Host-id_tx" if secure else "id_tx"

    def start(tx: Transaction) -> RedirectResponse:
        response = RedirectResponse(id_client.authorization_url(tx), status_code=302)
        response.set_cookie(
            cookie,
            id_client.seal(tx),
            max_age=TRANSACTION_TTL,
            path="/",
            secure=secure,
            httponly=True,
            samesite="lax",
        )
        response.headers["Cache-Control"] = "no-store"
        return response

    @router.get("/login")
    async def login(next: str = "/") -> Response:
        return start(Transaction.new(next))

    if on_reconfirm is not None and current_subject is not None:

        @router.get("/reconfirm")
        async def reconfirm(
            request: Request, next: str = "/", popup: str | None = None
        ) -> Response:
            subject = await current_subject(request)
            if not subject:
                return PlainTextResponse("Sign in first.", status_code=401)
            return start(Transaction.new(next, reconfirm=True, subject=subject, popup=popup))

    @router.get("/callback")
    async def callback(request: Request) -> Response:
        popup = None
        try:
            tx = id_client.unseal(request.cookies.get(cookie))
            popup = tx.popup
            identity = await id_client.complete(tx, dict(request.query_params))
            if tx.reconfirm:
                # Still the same person signed in to the app as when it was asked for.
                assert current_subject is not None
                if await current_subject(request) != tx.subject:
                    raise IdError("reconfirm_other_user", "the app's session changed")
        except IdError as error:
            log.warning("sign-in through id refused: %s", error)
            response = await on_error(request, error)
        else:
            redirect = RedirectResponse(identity.next, status_code=303)
            handler = on_reconfirm if identity.reconfirmed else on_sign_in
            assert handler is not None
            response = await handler(request, identity, redirect) or redirect
        if popup:
            with_popup(response, popup)
        # Used once, whatever happened.
        response.delete_cookie(cookie, path="/", secure=secure, httponly=True, samesite="lax")
        response.headers["Cache-Control"] = "no-store"
        return response

    if on_logout is not None:

        @router.post("/backchannel-logout")
        async def backchannel_logout(request: Request) -> Response:
            """id's server posts here (OIDC Back-Channel Logout §2.5): no cookie, no Origin."""
            headers = {"Cache-Control": "no-store"}
            content_type = request.headers.get("content-type", "").split(";")[0].strip()
            form = parse_qs((await request.body()).decode("utf-8", "replace"))
            tokens = form.get("logout_token", [])
            try:
                if content_type != "application/x-www-form-urlencoded" or len(tokens) != 1:
                    raise IdError("invalid_request", "one logout_token, form-encoded")
                logout = await id_client.verify_logout_token(tokens[0])
            except IdError as error:
                log.warning("logout token refused: %s", error)
                return JSONResponse(
                    {"error": "invalid_request", "error_description": str(error)},
                    status_code=400,
                    headers=headers,
                )
            await on_logout(request, logout)
            return Response(status_code=200, headers=headers)

    return router
