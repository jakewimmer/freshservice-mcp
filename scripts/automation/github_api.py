#!/usr/bin/env python3
"""Thin GitHub/crates.io REST client for the trusted pipeline.

stdlib urllib only. The base URLs are constructor arguments so the exact
same decision code runs offline against the fake transport and hosted
against the real APIs. Non-2xx responses raise ApiError with the upstream
status; nothing is retried here (the workflow layer owns retries).
"""

from __future__ import annotations

import base64
import json
import urllib.error
import urllib.request


class ApiError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(f"HTTP {status}: {message}")
        self.status = status
        self.message = message


class Transport:
    """HTTP transport seam: production urllib, tests may inject the fake."""

    def request(self, method: str, url: str, body: dict | None, token: str | None) -> tuple[int, Any]:  # noqa: ANN401
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(url, data=data, method=method)
        request.add_header("Accept", "application/vnd.github+json")
        if body is not None:
            request.add_header("Content-Type", "application/json")
        if token:
            request.add_header("Authorization", f"Bearer {token}")
        try:
            with urllib.request.urlopen(request) as response:
                raw = response.read()
                return response.status, json.loads(raw) if raw else None
        except urllib.error.HTTPError as error:
            raw = error.read()
            try:
                payload = json.loads(raw) if raw else {}
            except json.JSONDecodeError:
                payload = {"message": raw.decode(errors="replace")}
            raise ApiError(error.code, payload.get("message", "")) from None


class GitHubApi:
    def __init__(
        self,
        base: str,
        repo: str,
        token: str | None = None,
        transport: Transport | None = None,
    ) -> None:
        self.base = base.rstrip("/")
        self.repo = repo
        self.token = token
        self.transport = transport or Transport()

    def request(self, method: str, path: str, body: dict | None = None) -> Any:  # noqa: ANN401
        # Repo-scoped calls may be written relative to the configured repo.
        if not path.startswith("/repos/") and not path.startswith("/api/"):
            path = f"/repos/{self.repo}{path}"
        url = f"{self.base}/{path.lstrip('/')}"
        status, payload = self.transport.request(method, url, body, self.token)
        if status >= 400:
            message = (payload or {}).get("message", "") if isinstance(payload, dict) else str(payload)
            raise ApiError(status, message)
        return payload

    def get(self, path: str) -> Any:  # noqa: ANN401
        return self.request("GET", path)

    def post(self, path: str, body: dict) -> Any:  # noqa: ANN401
        return self.request("POST", path, body)

    def put(self, path: str, body: dict) -> Any:  # noqa: ANN401
        return self.request("PUT", path, body)

    def delete(self, path: str) -> Any:  # noqa: ANN401
        return self.request("DELETE", path)

    def get_contents(self, ref: str, path: str) -> str | None:
        """Decode one file's content at a ref; missing files return None."""
        try:
            payload = self.get(f"/repos/{self.repo}/contents/{path.lstrip('/')}?ref={ref}")
        except ApiError as error:
            if error.status == 404:
                return None
            raise
        if payload.get("encoding") != "base64":
            raise ApiError(500, f"unexpected content encoding for {path}")
        return base64.b64decode(payload["content"]).decode()

    def get_all_pages(self, path: str, per_page: int = 100) -> list:
        """Collect every page of a list endpoint, bounded by short pages.

        A final full page ends the loop only because the next page returns
        empty; no result is ever dropped for size.
        """
        items: list = []
        page = 1
        separator = "&" if "?" in path else "?"
        while True:
            batch = self.get(f"{path}{separator}per_page={per_page}&page={page}")
            if not isinstance(batch, list):
                raise ApiError(500, f"expected a list from {path}, got {type(batch).__name__}")
            items.extend(batch)
            if len(batch) < per_page:
                return items
            page += 1


class RegistryApi:
    """crates.io read-only lookup client."""

    def __init__(self, base: str, transport: Transport | None = None) -> None:
        self.base = base.rstrip("/")
        self.transport = transport or Transport()

    def lookup(self, name: str, version: str) -> dict | None:
        """Return the crates.io version entry in the documented shape.

        The live API wraps the version object: {"version": {"crate": ...,
        "num": ..., "yanked": ...}}. The wrapper is validated and unwrapped
        here so callers see the inner object; missing or malformed metadata
        fails closed.
        """
        url = f"{self.base}/api/v1/crates/{name}/{version}"
        try:
            status, payload = self.transport.request("GET", url, None, None)
        except ApiError as error:
            if error.status == 404:
                return None
            raise
        if status != 200:
            return None
        inner = payload.get("version") if isinstance(payload, dict) else None
        if not isinstance(inner, dict):
            raise ApiError(502, "crates.io response carries no version object")
        if inner.get("crate") != name or inner.get("num") != version:
            raise ApiError(
                502,
                f"crates.io response identity mismatch for {name}/{version}",
            )
        if not isinstance(inner.get("yanked"), bool):
            raise ApiError(
                502, f"crates.io response carries no boolean yanked flag for {name}/{version}"
            )
        return inner
