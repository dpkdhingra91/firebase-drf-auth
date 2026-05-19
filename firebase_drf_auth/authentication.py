"""FirebaseAuthentication — DRF auth class backed by firebase_admin."""

import os
import time

from firebase_admin import auth
from rest_framework.authentication import BaseAuthentication
from rest_framework.exceptions import AuthenticationFailed


# In-process cache for verified Firebase ID tokens.
# Keyed by token string; value is (decoded_payload, cached_timestamp).
_token_cache: dict[str, tuple[dict, float]] = {}
_TOKEN_CACHE_TTL = int(os.environ.get("FIREBASE_TOKEN_CACHE_TTL", "300"))   # seconds
_TOKEN_CACHE_MAX = int(os.environ.get("FIREBASE_TOKEN_CACHE_MAX", "256"))


class FirebaseUser:
    """Minimal user object returned by FirebaseAuthentication.

    DRF only requires `.is_authenticated`; we add `.uid` so views can read it
    via `request.user.uid`. Extend in a subclass if you need email, name, etc.
    """

    def __init__(self, uid: str, claims: dict | None = None):
        self.uid = uid
        self.claims = claims or {}
        self.is_authenticated = True

    @property
    def is_anonymous(self) -> bool:
        return False

    def __repr__(self) -> str:
        return f"FirebaseUser(uid={self.uid!r})"


def _dev_bypass_enabled() -> bool:
    """When ON, accept an X-Dev-Uid header instead of a real Firebase token.

    Useful for staging environments where the recruiter UI hits the backend
    from a non-Firebase-authorized domain. NEVER enable this in production.
    """
    return os.environ.get("FIREBASE_DEV_BYPASS", "0").strip().lower() in {"1", "true", "yes", "on"}


class FirebaseAuthentication(BaseAuthentication):
    """DRF authentication class that verifies Firebase ID tokens.

    Reads the `Authorization: Bearer <token>` header, verifies via
    `firebase_admin.auth.verify_id_token()`, sets `request.user.uid`.

    Wire it up in settings.py:

        REST_FRAMEWORK = {
            "DEFAULT_AUTHENTICATION_CLASSES": [
                "firebase_drf_auth.FirebaseAuthentication",
            ],
            "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
        }

    Initialize firebase_admin separately (e.g. in your app's `AppConfig.ready`):

        from firebase_admin import credentials, initialize_app
        initialize_app(credentials.Certificate("/path/to/service-account.json"))
    """

    user_class = FirebaseUser

    def authenticate(self, request):
        # Dev bypass (optional, env-gated)
        if _dev_bypass_enabled():
            dev_uid = request.headers.get("X-Dev-Uid") or request.META.get("HTTP_X_DEV_UID")
            if dev_uid:
                return (self.user_class(dev_uid.strip()), None)

        auth_header = request.headers.get("Authorization")
        if not auth_header:
            return None  # let other auth classes try, or 401 if none

        if not auth_header.startswith("Bearer "):
            raise AuthenticationFailed("Invalid token format — expected 'Bearer <token>'")

        token = auth_header.split("Bearer ", 1)[1].strip()
        decoded = self._verify_cached(token)
        uid = decoded.get("uid")
        if not uid:
            raise AuthenticationFailed("Invalid token payload — no uid")
        return (self.user_class(uid, claims=decoded), None)

    def _verify_cached(self, token: str) -> dict:
        now = time.time()
        cached = _token_cache.get(token)
        if cached and (now - cached[1]) < _TOKEN_CACHE_TTL:
            decoded = cached[0]
            if decoded.get("exp", 0) < now:
                _token_cache.pop(token, None)
                raise AuthenticationFailed("Token expired")
            return decoded

        try:
            decoded = auth.verify_id_token(token)
        except auth.ExpiredIdTokenError as exc:
            raise AuthenticationFailed("Token expired") from exc
        except auth.InvalidIdTokenError as exc:
            raise AuthenticationFailed("Invalid token") from exc
        except Exception as exc:
            raise AuthenticationFailed("Authentication failed") from exc

        _token_cache[token] = (decoded, now)
        if len(_token_cache) > _TOKEN_CACHE_MAX:
            oldest_key = min(_token_cache, key=lambda k: _token_cache[k][1])
            _token_cache.pop(oldest_key, None)
        return decoded
