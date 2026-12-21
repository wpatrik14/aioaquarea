"""Errors for aioaquarea."""

from __future__ import annotations

from collections.abc import Sequence
from enum import StrEnum

from .mfa import MfaChallenge


class ClientError(Exception):
    """Base exception for all client errors"""


class RequestFailedError(ClientError):
    """Exception raised when request to the server fails"""

    def __init__(self, response: str | object):
        self.response = response
        super().__init__()

    def __str__(self):
        if isinstance(self.response, str):
            return self.response
        return f"Invalid response: {self.response.status} - {self.response.reason}"


class ApiError(ClientError):
    """API error"""

    def __init__(self, error_code, error_message):
        super().__init__()
        self.error_code = error_code
        self.error_message = error_message

    def __str__(self) -> str:
        return f"API error: {self.error_code} - {self.error_message}"


class AuthenticationError(ApiError):
    """Authentication error"""

    #: The HTTP status, when the answer had no error body of its own.
    http_status: int | None = None

    def __str__(self) -> str:
        return f"Authentication error: {self.error_code} - {self.error_message}"


class AppVersionRejectedError(AuthenticationError):
    """Panasonic rejected the app version (error code 4106), not the credentials.

    Raised when every candidate ``x-app-version`` is rejected by the login gate
    (or the gate rejects the freshly chosen one). Logging in again or changing
    the password does not help: the library has to be updated, because Panasonic
    changed the version it accepts. Subclass of ``AuthenticationError`` with
    ``error_code`` ``APP_VERSION_REJECTED``, so callers that only know the plain
    error keep working.
    """

    def __init__(self, versions_tried: Sequence[str] = ()):
        tried = ", ".join(versions_tried) or "none"
        super().__init__(
            AuthenticationErrorCodes.APP_VERSION_REJECTED,
            "The Panasonic server rejected the app version this library "
            f"announces (code 4106; versions tried: {tried}); the credentials "
            "were not checked. Update aioaquarea-ng.",
        )
        self.versions_tried = tuple(versions_tried)


class AgreementNotAcceptedError(ApiError):
    """Panasonic updated its terms or privacy policy (error code 4103).

    Every request fails until the updated agreements are accepted, which has to
    be done in the Panasonic Comfort Cloud app; logging in again does not help.
    ``Client.get_agreement_status()`` lists the agreement versions the account
    has accepted.
    """

    AGREEMENT_ERROR_CODE = "4103"

    def __init__(self, error_message: str | None = None):
        super().__init__(
            self.AGREEMENT_ERROR_CODE,
            error_message
            or "Panasonic terms or privacy policy changed: open the Panasonic "
            "Comfort Cloud app and accept them",
        )


class MfaRequiredError(AuthenticationError):
    """The login needs a multi-factor code: pass it to ``Client.complete_mfa``.

    Subclass of ``AuthenticationError`` with ``error_code`` ``MFA_REQUIRED``, so
    callers that only know the plain error keep working.
    """

    def __init__(self, challenge: MfaChallenge):
        super().__init__(
            AuthenticationErrorCodes.MFA_REQUIRED,
            f"Multi-factor authentication required ({challenge.factor})",
        )
        self.challenge = challenge


class InvalidData(ClientError):
    """Invalid data"""

    def __init__(self, data):
        self.data = data
        super().__init__()

    def __str__(self):
        return f"Invalid data from server: {self.data!r}"


class AuthenticationErrorCodes(StrEnum):
    """Authentication error codes"""

    SESSION_CLOSED = "1001-0001"
    INVALID_USERNAME_OR_PASSWORD = "1001-1401"
    INVALID_CREDENTIALS = "1000-1401"
    API_ERROR = "API_ERROR"
    TOKEN_EXPIRED = "TOKEN_EXPIRED"  # Added for token expiration
    MFA_REQUIRED = "MFA_REQUIRED"
    MFA_INVALID_CODE = "MFA_INVALID_CODE"  # wrong code: may be retried
    MFA_EXPIRED = "MFA_EXPIRED"  # MFA transaction expired: log in again
    APP_VERSION_REJECTED = "APP_VERSION_REJECTED"  # gate code 4106, not the credentials


class DataNotAvailableError(Exception):
    """Exception raised when data is not available"""
