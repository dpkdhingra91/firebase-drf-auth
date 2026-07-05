# firebase-drf-auth

Firebase Authentication as a Django REST Framework auth class. Verifies `Authorization: Bearer <firebase-id-token>` headers via `firebase_admin`, caches verified tokens for 5 minutes, exposes the uid on `request.user.uid`.

~120 lines, single file.

## Install

```bash
pip install firebase-drf-auth
```

You provide:
- `firebase-admin` (declared as a dependency)
- A Firebase service-account JSON
- Initialization in your app — `firebase_admin.initialize_app(...)`

## Setup

### 1. Initialize Firebase once

In your project's startup (e.g. an `AppConfig.ready()`):

```python
from firebase_admin import credentials, initialize_app

initialize_app(credentials.Certificate("/path/to/service-account.json"))
```

### 2. Wire it as the default DRF auth class

```python
# settings.py
REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": [
        "firebase_drf_auth.FirebaseAuthentication",
    ],
    "DEFAULT_PERMISSION_CLASSES": [
        "rest_framework.permissions.IsAuthenticated",
    ],
}
```

### 3. Read uid in views

```python
from rest_framework.views import APIView
from rest_framework.response import Response

class WhoAmIView(APIView):
    def get(self, request):
        return Response({"uid": request.user.uid, "claims": request.user.claims})
```

That's it.

## Token cache

Verified tokens are cached in-process for 5 minutes (LRU, 256 entries). Subsequent requests with the same token skip the network round-trip to Google.

Tune via env vars:
- `FIREBASE_TOKEN_CACHE_TTL` — seconds (default 300)
- `FIREBASE_TOKEN_CACHE_MAX` — max entries (default 256)

## Dev bypass

For staging where the UI is hosted on a non-Firebase-authorized domain (e.g. a raw IP), set `FIREBASE_DEV_BYPASS=1` and send `X-Dev-Uid: some-uid` to authenticate as that uid without a real token.

**DO NOT enable in production.** The class checks the env var explicitly — there's no other way to enable it — but be careful with cross-environment config.

## Why not `django-firebase-auth` / `firebase-token-auth-django`?

Both work, both have more features (custom user models, group sync, etc.). This package is intentionally smaller — one auth class, one cache, one env var. Use this when you want a 120-line dependency you can read in one sitting and don't need ORM-backed user records.

If you DO need ORM users, lift this code and add `Models.objects.update_or_create(uid=uid, defaults=...)` inside `authenticate()`. The cache layer stays useful.

## License

MIT — see [LICENSE](LICENSE).

---

*Extracted from the production stack behind [AI Interview Agents](https://www.aiinterviewagents.com) — an AI voice interview platform.*
