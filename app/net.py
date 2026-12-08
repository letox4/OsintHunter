from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from .config import DATA_DIR, settings

log = logging.getLogger("osint")

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
)


class _HttpCache:
    """Caché HTTP local en SQLite con TTL configurable para peticiones GET."""

    def __init__(self, db_path: Path | None = None):
        self.path = db_path or (DATA_DIR / "http_cache.db")
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS http_cache (
                    key TEXT PRIMARY KEY,
                    url TEXT NOT NULL,
                    status_code INTEGER NOT NULL,
                    headers_json TEXT NOT NULL,
                    content BLOB NOT NULL,
                    ts REAL NOT NULL
                )
                """
            )
            self._conn.execute("CREATE INDEX IF NOT EXISTS idx_http_cache_ts ON http_cache(ts)")
            self._conn.commit()

    @staticmethod
    def _make_key(method: str, url: str, params: Any = None) -> str:
        raw = f"{method.upper()}|{url}|{json.dumps(params, sort_keys=True, default=str) if params else ''}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def get(self, method: str, url: str, params: Any = None, ttl: int = 3600) -> httpx.Response | None:
        if ttl <= 0 or method.upper() != "GET":
            return None
        key = self._make_key(method, url, params)
        now = time.time()
        with self._lock:
            row = self._conn.execute(
                "SELECT status_code, headers_json, content, ts FROM http_cache WHERE key = ?",
                (key,),
            ).fetchone()
            if not row:
                return None
            status_code, headers_json, content, ts = row
            if now - ts > ttl:
                self._conn.execute("DELETE FROM http_cache WHERE key = ?", (key,))
                self._conn.commit()
                return None
        try:
            headers = json.loads(headers_json)
        except Exception:
            headers = {}
        req = httpx.Request(method.upper(), url)
        return httpx.Response(status_code=status_code, headers=headers, content=content, request=req)

    def set(self, method: str, url: str, resp: httpx.Response, params: Any = None) -> None:
        if method.upper() != "GET" or resp.status_code not in (200, 404):
            return
        # Evitar cachear respuestas enormes (>2 MB)
        if len(resp.content) > 2 * 1024 * 1024:
            return
        key = self._make_key(method, url, params)
        headers = {k: v for k, v in resp.headers.items() if k.lower() in ("content-type", "location", "etag")}
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO http_cache (key, url, status_code, headers_json, content, ts)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (key, url, resp.status_code, json.dumps(headers), resp.content, time.time()),
            )
            self._conn.commit()

    def clear_expired(self, ttl: int = 3600) -> int:
        cutoff = time.time() - max(0, ttl)
        with self._lock:
            cur = self._conn.execute("DELETE FROM http_cache WHERE ts < ?", (cutoff,))
            self._conn.commit()
            return cur.rowcount

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class _DomainRateLimiter:
    """Token bucket asyncio por dominio."""

    def __init__(self, rate_per_sec: float = 4.0):
        self.rate = max(0.2, float(rate_per_sec or 4.0))
        self._buckets: dict[str, tuple[float, float]] = {}  # host -> (tokens, last_ts)
        self._lock = asyncio.Lock()

    async def acquire(self, url: str, rate_override: float | None = None) -> None:
        rate = max(0.2, float(rate_override or self.rate))
        host = (urlparse(url).hostname or "").lower()
        if not host:
            return
        while True:
            wait_for = 0.0
            async with self._lock:
                now = time.monotonic()
                tokens, last = self._buckets.get(host, (rate, now))
                tokens = min(rate, tokens + (now - last) * rate)
                if tokens >= 1.0:
                    self._buckets[host] = (tokens - 1.0, now)
                    return
                wait_for = (1.0 - tokens) / rate
                self._buckets[host] = (tokens, now)
            await asyncio.sleep(min(wait_for, 2.0))


@dataclass
class StealthResponse:
    status_code: int
    text: str
    content: bytes
    headers: dict[str, str]
    url: str

    def json(self) -> Any:
        return json.loads(self.text)


class SmartClient:
    """Cliente HTTP inteligente con caché SQLite, rate-limit por dominio, proxy/Tor y curl_cffi."""

    def __init__(self, cache_path: Path | None = None):
        self.cache = _HttpCache(cache_path)
        self.limiter = _DomainRateLimiter(float(settings.get("domain_rate_limit", 4.0) or 4.0))
        self._clients: dict[str, httpx.AsyncClient] = {}

    def _build_httpx(self, proxy: str | None = None) -> httpx.AsyncClient:
        kw: dict[str, Any] = {
            "timeout": httpx.Timeout(20.0, connect=10.0),
            "follow_redirects": True,
            "headers": {"User-Agent": USER_AGENT, "Accept-Language": "es-ES,es;q=0.9,en;q=0.8"},
            "limits": httpx.Limits(max_connections=80, max_keepalive_connections=40),
        }
        if proxy:
            kw["proxy"] = proxy
        return httpx.AsyncClient(**kw)

    def _get_client(self, use_tor: bool = False) -> httpx.AsyncClient:
        proxy = ""
        if use_tor:
            proxy = (settings.get("tor_proxy") or "socks5://127.0.0.1:9050").strip()
        elif settings.get("http_proxy"):
            proxy = str(settings.get("http_proxy") or "").strip()

        key = f"tor:{proxy}" if use_tor else f"std:{proxy}"
        if key not in self._clients:
            self._clients[key] = self._build_httpx(proxy or None)
        return self._clients[key]

    def should_use_tor(self, module_name: str | None = None) -> bool:
        if settings.get("use_tor"):
            return True
        if module_name:
            tor_mods = settings.get("tor_modules") or []
            if module_name in tor_mods:
                return True
        return False

    async def request(
        self,
        method: str,
        url: str,
        *,
        bypass_cache: bool = False,
        cache_ttl: int | None = None,
        use_tor: bool = False,
        module_name: str | None = None,
        rate_limit: float | None = None,
        **kwargs: Any,
    ) -> httpx.Response:
        ttl = int(settings.get("http_cache_ttl", 3600) if cache_ttl is None else cache_ttl)
        params = kwargs.get("params")
        if not bypass_cache and method.upper() == "GET":
            cached = self.cache.get(method, url, params=params, ttl=ttl)
            if cached is not None:
                return cached

        await self.limiter.acquire(url, rate_override=rate_limit)
        tor = use_tor or self.should_use_tor(module_name)
        client = self._get_client(use_tor=tor)
        resp = await client.request(method, url, **kwargs)
        if not bypass_cache and method.upper() == "GET":
            self.cache.set(method, url, resp, params=params)
        return resp

    async def get(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self.request("GET", url, **kwargs)

    async def post(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self.request("POST", url, **kwargs)

    async def head(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self.request("HEAD", url, **kwargs)

    async def fetch_stealth(
        self,
        url: str,
        *,
        method: str = "GET",
        bypass_cache: bool = False,
        cache_ttl: int | None = None,
        use_tor: bool = False,
        headers: dict[str, str] | None = None,
        timeout: float = 20.0,
        **kwargs: Any,
    ) -> StealthResponse | httpx.Response:
        """Petición anti-WAF usando curl_cffi (impersonate='chrome') con fallback transparente a httpx."""
        ttl = int(settings.get("http_cache_ttl", 3600) if cache_ttl is None else cache_ttl)
        if not bypass_cache and method.upper() == "GET":
            cached = self.cache.get(method, url, ttl=ttl)
            if cached is not None:
                return cached

        await self.limiter.acquire(url)

        if settings.get("use_curl_cffi", True):
            try:
                from curl_cffi.requests import AsyncSession  # type: ignore

                proxy = None
                if use_tor:
                    proxy = (settings.get("tor_proxy") or "socks5://127.0.0.1:9050").strip()
                elif settings.get("http_proxy"):
                    proxy = str(settings.get("http_proxy") or "").strip()

                async with AsyncSession(impersonate="chrome", timeout=timeout) as session:
                    req_kw: dict[str, Any] = {"headers": headers or {}, **kwargs}
                    if proxy:
                        req_kw["proxies"] = {"http": proxy, "https": proxy}
                    r = await session.request(method.upper(), url, **req_kw)
                    sr = StealthResponse(
                        status_code=r.status_code,
                        text=r.text,
                        content=r.content,
                        headers={str(k): str(v) for k, v in r.headers.items()},
                        url=str(r.url),
                    )
                    if not bypass_cache and method.upper() == "GET" and sr.status_code in (200, 404):
                        fake_resp = httpx.Response(
                            status_code=sr.status_code,
                            headers=sr.headers,
                            content=sr.content,
                            request=httpx.Request(method.upper(), url),
                        )
                        self.cache.set(method, url, fake_resp)
                    return sr
            except Exception as exc:
                log.debug("curl_cffi fallback to httpx for %s: %s", url, exc)

        return await self.request(
            method,
            url,
            bypass_cache=bypass_cache,
            cache_ttl=ttl,
            use_tor=use_tor,
            headers=headers,
            timeout=timeout,
            **kwargs,
        )

    async def aclose(self) -> None:
        for client in self._clients.values():
            try:
                await client.aclose()
            except Exception:
                pass
        self._clients.clear()
        self.cache.close()
