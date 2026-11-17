"""The sign-in routes an app mounts: `/auth/login`, `/auth/reconfirm` and `/auth/callback`.

The app hands over what only it knows: how to open its session (`on_sign_in`), what a passed
re-confirmation unlocks (`on_reconfirm`), and who is signed in now (`current_subject`, the `sub`
it stored at sign-in). Each handler gets the `Identity` and the redirect to `identity.next`; it
sets its cookies on that response, or returns a response of its own.
"""

import logging
from collections.abc import Awaitable, Callable

from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse, RedirectResponse, Response

from .client import TRANSACTION_TTL, IdClient, Identity, IdError, Transaction

log = logging.getLogger("banville_id")

Handler = Callable[[Request, Identity, RedirectResponse], Awaitable[Response | None]]
CurrentSubject = Callable[[Request], Awaitable[str | None]]
ErrorHandler = Callable[[Request, IdError], Awaitable[Response]]


async def plain_error(request: Request, error: IdError) -> Response:
    return PlainTextResponse(f"Sign-in failed ({error.code}).", status_code=400)


def sign_in_router(
    id_client: IdClient,
    *,
    on_sign_in: Handler,
    on_reconfirm: Handler | None = None,
    current_subject: CurrentSubject | None = None,
    on_error: ErrorHandler = plain_error,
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
        async def reconfirm(request: Request, next: str = "/") -> Response:
            subject = await current_subject(request)
            if not subject:
                return PlainTextResponse("Sign in first.", status_code=401)
            return start(Transaction.new(next, reconfirm=True, subject=subject))

    @router.get("/callback")
    async def callback(request: Request) -> Response:
        try:
            tx = id_client.unseal(request.cookies.get(cookie))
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
        # Used once, whatever happened.
        response.delete_cookie(cookie, path="/", secure=secure, httponly=True, samesite="lax")
        response.headers["Cache-Control"] = "no-store"
        return response

    return router
