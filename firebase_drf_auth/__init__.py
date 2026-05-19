"""firebase-drf-auth — Firebase Authentication as a DRF auth class.

Wraps `firebase_admin.auth.verify_id_token()` in a `BaseAuthentication`
subclass for Django REST Framework, with an in-process LRU + TTL cache so
back-to-back requests from the same client don't re-verify the same token.
"""

from .authentication import FirebaseAuthentication, FirebaseUser

__all__ = ["FirebaseAuthentication", "FirebaseUser"]
__version__ = "0.1.0"
