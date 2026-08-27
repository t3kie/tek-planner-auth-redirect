# Version: 1.0.1
# Changes: Document that connection OAuth Scopes, Resource Parameter, and JSON Headers are preserved via register_client
# Previous Changes: Initial DCR fallback so missing MCP OAuth clients re-register on /authorize instead of 404
"""
title: MCP OAuth DCR Fallback
author: Tek District
author_url: https://github.com/t3kie/tek-planner-auth-redirect
version: 1.0.1
required_open_webui_version: 0.6.0
description: >
  After an Open WebUI restart (or when in-memory MCP OAuth clients disappear),
  Ticket Copilot opens /oauth/clients/mcp:<id>/authorize and Open WebUI returns
  {"detail":"Not Found"}. Clicking Admin > Integrations > Register Client works
  because that re-runs Dynamic Client Registration. This filter does that same
  re-registration automatically on the authorize request, then continues the
  normal redirect to Syncro/Hudu.

  Connection fields (OAuth Scopes, OAuth Resource Parameter, JSON Headers) are
  not the 404 cause. Leave Scopes empty (discovered) and Resource on Automatic
  unless a provider requires an override. JSON Headers are extra MCP HTTP
  headers, not OAuth authorize parameters. Re-registration calls Open WebUI's
  register_client(), which reapplies saved connection OAuth options.

  Also set a stable WEBUI_SECRET_KEY on the Open WebUI container. If that key
  changes across restarts, stored OAuth client blobs cannot be decrypted.
"""

from __future__ import annotations

import inspect
import logging
from typing import Any, Awaitable, Callable, Optional
from urllib.parse import unquote

from pydantic import BaseModel, Field

log = logging.getLogger("mcp_oauth_dcr_fallback")

AUTHORIZE_ROUTE_PATH = "/oauth/clients/{client_id}/authorize"
PATCH_ATTR = "_mcp_dcr_fallback"


async def maybe_await(value: Any) -> Any:
    if inspect.isawaitable(value):
        return await value
    return value


def parse_oauth_authorize_client_id(path: str) -> Optional[str]:
    """Return the MCP client id from an OWUI authorize path, or None."""
    if not path:
        return None
    decoded = unquote(path).rstrip("/")
    prefix = "/oauth/clients/"
    suffix = "/authorize"
    if not decoded.startswith(prefix) or not decoded.endswith(suffix):
        return None
    client_id = decoded[len(prefix) : -len(suffix)]
    if not client_id.startswith("mcp:") or "/" in client_id:
        return None
    return client_id


def _extract_named_arg(name: str, position: int, args: tuple[Any, ...], kwargs: dict[str, Any]) -> Any:
    if name in kwargs:
        return kwargs[name]
    if len(args) > position:
        return args[position]
    return None


def make_authorize_wrapper(
    original: Callable[..., Awaitable[Any]],
    register_client: Callable[..., Awaitable[Any]],
    get_client: Callable[..., Any],
    get_client_info: Callable[..., Any],
) -> Callable[..., Awaitable[Any]]:
    """Wrap oauth_client_authorize so a missing client is re-registered first.

    DCR is delegated to Open WebUI register_client() so saved connection
    options stay in effect: oauth_scope, oauth_resource_parameter, and MCP
    JSON headers from Admin > Integrations > Edit Connection.
    """

    async def wrapped(*args: Any, **kwargs: Any) -> Any:
        client_id = _extract_named_arg("client_id", 0, args, kwargs)
        request = _extract_named_arg("request", 1, args, kwargs)
        client = await maybe_await(get_client(client_id))
        client_info = await maybe_await(get_client_info(client_id))
        if client is None or client_info is None:
            log.info(
                "MCP OAuth client %s missing on authorize; attempting DCR re-registration",
                client_id,
            )
            try:
                await register_client(request, client_id)
            except Exception:
                log.exception("DCR re-registration failed for %s", client_id)
        return await original(*args, **kwargs)

    wrapped.__name__ = getattr(original, "__name__", "oauth_client_authorize")
    wrapped.__wrapped__ = original  # type: ignore[attr-defined]
    setattr(wrapped, PATCH_ATTR, True)
    return wrapped


def make_handle_authorize_wrapper(
    original: Callable[..., Awaitable[Any]],
    register_client: Callable[..., Awaitable[Any]],
) -> Callable[..., Awaitable[Any]]:
    """Wrap OAuthClientManager.handle_authorize for older OWUI builds."""

    async def wrapped(self: Any, request: Any, client_id: str, *args: Any, **kwargs: Any) -> Any:
        client = await maybe_await(self.get_client(client_id))
        client_info = None
        if hasattr(self, "get_client_info"):
            client_info = await maybe_await(self.get_client_info(client_id))
        if client is None or client_info is None:
            log.info(
                "MCP OAuth client %s missing in handle_authorize; attempting DCR re-registration",
                client_id,
            )
            try:
                await register_client(request, client_id)
            except Exception:
                log.exception("DCR re-registration failed for %s", client_id)
        return await original(self, request, client_id, *args, **kwargs)

    wrapped.__name__ = getattr(original, "__name__", "handle_authorize")
    wrapped.__wrapped__ = original  # type: ignore[attr-defined]
    setattr(wrapped, PATCH_ATTR, True)
    return wrapped


def patch_authorize_route(app: Any, wrapped: Callable[..., Awaitable[Any]]) -> int:
    """Point FastAPI's cached authorize endpoint at the DCR wrapper."""
    patched = 0
    routes = list(getattr(app, "routes", None) or [])
    router = getattr(app, "router", None)
    if router is not None:
        routes.extend(list(getattr(router, "routes", None) or []))

    seen: set[int] = set()
    for route in routes:
        marker = id(route)
        if marker in seen:
            continue
        seen.add(marker)
        path = getattr(route, "path", None) or getattr(route, "path_format", None)
        if path != AUTHORIZE_ROUTE_PATH:
            continue
        current = getattr(route, "endpoint", None)
        if current is wrapped or getattr(current, PATCH_ATTR, False):
            patched += 1
            continue
        route.endpoint = wrapped
        dependant = getattr(route, "dependant", None)
        if dependant is not None:
            dependant.call = wrapped
        get_handler = getattr(route, "get_route_handler", None)
        if callable(get_handler):
            try:
                route.app = get_handler()
            except Exception:
                log.debug("Could not rebuild authorize route handler", exc_info=True)
        patched += 1
    return patched


def apply_patch(main_module: Any = None) -> bool:
    """Install DCR fallback onto the running Open WebUI app. Idempotent."""
    if main_module is None:
        try:
            import open_webui.main as main_module
        except ImportError:
            log.debug("open_webui.main is not importable; skip MCP OAuth patch")
            return False

    register_client = getattr(main_module, "register_client", None)
    manager = getattr(main_module, "oauth_client_manager", None)
    original = getattr(main_module, "oauth_client_authorize", None)
    app = getattr(main_module, "app", None)
    if register_client is None or manager is None:
        log.warning("Open WebUI OAuth client manager is unavailable; cannot patch")
        return False

    installed = False

    if original is not None and not getattr(original, PATCH_ATTR, False):
        wrapped = make_authorize_wrapper(
            original,
            register_client,
            manager.get_client,
            manager.get_client_info,
        )
        main_module.oauth_client_authorize = wrapped
        if app is not None:
            patch_authorize_route(app, wrapped)
        installed = True
    elif original is not None:
        installed = True
        if app is not None:
            patch_authorize_route(app, original)

    handle_authorize = getattr(manager, "handle_authorize", None)
    manager_type = type(manager)
    class_handle = getattr(manager_type, "handle_authorize", None)
    target_handle = class_handle or handle_authorize
    if target_handle is not None and not getattr(target_handle, PATCH_ATTR, False):
        wrapped_handle = make_handle_authorize_wrapper(target_handle, register_client)
        if class_handle is not None:
            setattr(manager_type, "handle_authorize", wrapped_handle)
        else:
            manager.handle_authorize = wrapped_handle  # type: ignore[method-assign]
        installed = True

    if installed:
        log.info("Installed MCP OAuth DCR fallback for /oauth/clients/{client_id}/authorize")
    return installed


class Filter:
    class Valves(BaseModel):
        priority: int = Field(default=-1, description="Run as early as possible so the patch installs before chats")

    def __init__(self) -> None:
        self.valves = self.Valves()
        self._patched = False
        try:
            self._patched = apply_patch()
        except Exception:
            log.exception("Failed to install MCP OAuth DCR fallback on init")

    def inlet(self, body: dict, **kwargs: Any) -> dict:
        if not self._patched:
            try:
                self._patched = apply_patch()
            except Exception:
                log.exception("Failed to install MCP OAuth DCR fallback on inlet")
        return body

    def outlet(self, body: dict, **kwargs: Any) -> dict:
        return body
