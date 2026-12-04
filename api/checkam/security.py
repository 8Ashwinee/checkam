"""Abuse limits and response headers. Checks call paid models, so every client gets a fair share;
sign-in is throttled against password guessing."""
import os
import threading
import time
from collections import defaultdict, deque

from fastapi import Request

from . import kv
from fastapi.responses import JSONResponse

# (requests, seconds) per client IP, per route group
LIMITS = {
    "check": [(8, 60), (60, 3600)],
    "login": [(5, 60), (20, 3600)],
    "feedback": [(3, 60), (12, 3600)],
    "analyst": [(120, 60)],
    "default": [(240, 60)],
}
_hits: dict[tuple[str, str], deque] = defaultdict(deque)
_lock = threading.Lock()

CSP = ("default-src 'self'; script-src 'self'; style-src 'self' https://fonts.googleapis.com 'unsafe-inline'; "
       "font-src https://fonts.gstatic.com; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; "
       "base-uri 'none'; form-action 'self'; object-src 'none'")


def group(path: str) -> str:
    if path.startswith("/check") or path == "/run":
        return "check"
    if path.startswith("/auth"):
        return "login"
    if path == "/feedback":
        return "feedback"
    if path.startswith(("/analyst", "/admin")):
        return "analyst"
    return "default"


def client_ip(request: Request) -> str:
    """The address our own proxy saw. A client can put anything at the start of X-Forwarded-For, so only
    the last entry (added by Render's proxy) is trusted; locally there is no proxy and the socket is used."""
    fwd = [p.strip() for p in request.headers.get("x-forwarded-for", "").split(",") if p.strip()]
    # each proxy we run appends one address; with our own Cloudflare in front of Render there are two
    hops = max(1, int(os.environ.get("CHECKAM_PROXY_HOPS", "1") or 1))
    return fwd[-hops] if len(fwd) >= hops else (fwd[0] if fwd else (request.client.host if request.client else "?"))


MAX_BODY = 8_000_000


def _shared(ip: str, g: str) -> tuple[bool, int] | None:
    """The same limits counted in Redis, so they hold across several instances. None: Redis is not in use or did not answer."""
    wall = time.time()
    verdict = (True, 0)
    for n, window in LIMITS[g]:
        count = kv.incr(f"rl:{g}:{ip}:{window}:{int(wall // window)}", int(window) + 1)
        if count is None:
            return None
        if count > n:
            verdict = (False, int(window - wall % window) + 1)
    return verdict


def allowed(ip: str, g: str) -> tuple[bool, int]:
    shared = _shared(ip, g)
    if shared is not None:
        return shared
    now = time.monotonic()
    longest = max(w for _, w in LIMITS[g])
    with _lock:
        q = _hits[(ip, g)]
        while q and now - q[0] > longest:
            q.popleft()
        for n, window in LIMITS[g]:
            recent = sum(1 for t in q if now - t <= window)
            if recent >= n:
                oldest = next(t for t in q if now - t <= window)
                return False, int(window - (now - oldest)) + 1
        q.append(now)
    return True, 0


async def middleware(request: Request, call_next):
    size = request.headers.get("content-length", "")
    if size.isdigit() and int(size) > MAX_BODY:
        return JSONResponse({"detail": "Request too large."}, status_code=413)
    if request.method != "GET" or request.url.path.startswith(("/analyst", "/admin", "/traces", "/stats", "/alerts", "/receipts", "/health")):
        ok, wait = allowed(client_ip(request), group(request.url.path))
        if not ok:
            return JSONResponse({"detail": f"Too many requests. Try again in {wait} s."}, status_code=429, headers={"Retry-After": str(wait)})
    resp = await call_next(request)
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    resp.headers.setdefault("Permissions-Policy", "camera=(), microphone=(self), geolocation=()")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    path = request.url.path
    if path.startswith(("/analyst", "/admin", "/api/", "/whatsapp")):
        resp.headers.setdefault("X-Robots-Tag", "noindex, nofollow")  # the desk and the machine routes are never listed
    if path.startswith(("/check", "/advice", "/run", "/auth", "/analyst", "/admin", "/traces", "/receipts", "/health")):
        resp.headers.setdefault("Cache-Control", "no-store")  # a person's answer is for that person
    elif path.startswith(("/stats", "/alerts")):
        resp.headers.setdefault("Cache-Control", "public, max-age=60")
    if not request.url.path.startswith(("/docs", "/openapi")):
        resp.headers.setdefault("Content-Security-Policy", CSP)
    if request.headers.get("x-forwarded-proto") == "https":
        resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    path = request.url.path
    if path.startswith("/assets/"):
        resp.headers["Cache-Control"] = "public, max-age=31536000, immutable"  # file names change with every build
    elif path.endswith((".png", ".svg", ".ico", ".webmanifest", ".woff2")):
        resp.headers.setdefault("Cache-Control", "public, max-age=86400")
    elif resp.headers.get("content-type", "").startswith("text/html"):
        resp.headers["Cache-Control"] = "no-cache"  # the page always asks for the newest build
    return resp


class Compress:
    """gzip for pages, scripts and JSON; never for the live agent streams, which must reach the phone step by step."""

    def __init__(self, app):
        from starlette.middleware.gzip import GZipMiddleware
        self.app, self.gzip = app, GZipMiddleware(app, minimum_size=800)

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and not scope["path"].endswith("/stream"):
            await self.gzip(scope, receive, send)
        else:
            await self.app(scope, receive, send)
