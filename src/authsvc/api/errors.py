"""Safe error-to-HTTP mapping without SQL, backend or raw exception details."""

from __future__ import annotations

from authsvc.api.middleware import RequestError
from authsvc.auth.sessions import AuthRateLimited
from authsvc.core.errors import AuthSvcError, ConfigError, PermissionDenied


def error_response(error):
    if isinstance(error, RequestError):
        return error.status, {"error_code": "HTTP-REQUEST", "message": error.message}
    if isinstance(error, AuthRateLimited):
        return 429, error.to_payload()
    if isinstance(error, PermissionDenied):
        status = 401 if error.message == "Authentication failed." else 403
        return status, error.to_payload()
    if isinstance(error, ConfigError):
        return 400, error.to_payload()
    if isinstance(error, AuthSvcError):
        return 409, error.to_payload()
    return 500, {"error_code": "HTTP-INTERNAL", "message": "Internal service failure."}
