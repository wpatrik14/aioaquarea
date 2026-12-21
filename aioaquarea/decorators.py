import asyncio
import functools
import logging
import time
from typing import TYPE_CHECKING  # Re-add TYPE_CHECKING

from .errors import (  # Added ApiError
    ApiError,
    AuthenticationError,
    AuthenticationErrorCodes,
)

if TYPE_CHECKING:  # Re-add TYPE_CHECKING block
    from .core import AquareaClient

_LOGGER = logging.getLogger(__name__)

# Panasonic can reject a token it has only just issued, for a few seconds. A
# rejected token younger than this is not replaced: the same request is sent
# again after each of these waits (seconds).
FRESH_TOKEN_MAX_AGE = 30.0
FRESH_TOKEN_RETRY_DELAYS = (1, 2, 4, 8)


def _is_token_problem(exception: ApiError) -> bool:
    """Whether a new or a later accepted token can make the request pass."""
    if isinstance(exception, AuthenticationError):
        return exception.error_code == AuthenticationErrorCodes.TOKEN_EXPIRED
    return "Missing Authentication Token" in str(exception)


def _token_is_fresh(client: "AquareaClient") -> bool:
    issued = client._token_issued_at
    return issued is not None and time.monotonic() - issued < FRESH_TOKEN_MAX_AGE


def auth_required(fn):
    """Decorator to require authentication and to refresh login if it's able to.

    A rejected token that was just issued is waited for (see
    ``FRESH_TOKEN_RETRY_DELAYS``); an older one is replaced by logging in, once.
    Do not stack it: the decorated method must not be decorated on an inner
    level too.

    A call can pass ``retry_login=False`` (the wrapped method must accept it)
    to get the first authentication failure raised instead of waiting, logging
    in and repeating the request; and to get one raised when not logged in at all.
    """

    @functools.wraps(fn)
    async def _wrap(
        client: "AquareaClient", *args, **kwargs
    ):  # Use string literal for type hint
        retry_login = kwargs.get("retry_login", True)
        if client.is_logged is False and not retry_login:
            raise AuthenticationError(
                AuthenticationErrorCodes.TOKEN_EXPIRED, "Not logged in"
            )
        if client.is_logged is False:
            client.logger.warning(f"{client}: User is not logged or session is too old")
            await client.login()

        delays = iter(FRESH_TOKEN_RETRY_DELAYS)
        logged_in_again = False
        while True:
            token = client._api_client.access_token if retry_login else None
            try:
                return await fn(client, *args, **kwargs)
            except (
                AuthenticationError,
                ApiError,
            ) as exception:  # Catch both AuthenticationError and ApiError
                client.logger.warning(
                    f"{client}: API Error: {getattr(exception, 'error_code', 'N/A')} - {getattr(exception, 'error_message', str(exception))}."
                )

                # Everything but a token problem (invalid credentials, ...) is
                # raised, as is everything if refreshing the login is not wanted.
                if (
                    not client.is_refresh_login_enabled
                    or not retry_login
                    or not _is_token_problem(exception)
                ):
                    raise

                if client._api_client.access_token != token:
                    # Another call logged in meanwhile: use its token.
                    if logged_in_again:
                        raise
                    logged_in_again = True
                    continue

                if _token_is_fresh(client):
                    # A 403 page is an address block: more requests prolong it.
                    delay = (
                        None
                        if getattr(exception, "http_status", None) == 403
                        or client._rejected_token == token
                        else next(delays, None)
                    )
                    if delay is None:
                        client._rejected_token = token
                        raise
                    await asyncio.sleep(delay)
                    continue

                if logged_in_again:
                    raise
                client.logger.warning(
                    f"{client}: Token expired or missing. Trying to login again."
                )
                await client.login()
                logged_in_again = True

    return _wrap
