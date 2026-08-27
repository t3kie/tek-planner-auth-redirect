# Version: 1.0.1
# Changes: Assert DCR fallback passes the original request into register_client
# Previous Changes: Tests for MCP OAuth DCR fallback helpers and authorize wrappers

from __future__ import annotations

import types
import unittest
from unittest.mock import AsyncMock

from openwebui.mcp_oauth_dcr_fallback import (
    PATCH_ATTR,
    apply_patch,
    make_authorize_wrapper,
    make_handle_authorize_wrapper,
    parse_oauth_authorize_client_id,
    patch_authorize_route,
)


class ParseAuthorizePathTests(unittest.TestCase):
    def test_plain_mcp_path(self):
        self.assertEqual(
            parse_oauth_authorize_client_id(
                "/oauth/clients/mcp:syncro_mcp_restricted/authorize"
            ),
            "mcp:syncro_mcp_restricted",
        )

    def test_url_encoded_colon(self):
        self.assertEqual(
            parse_oauth_authorize_client_id(
                "/oauth/clients/mcp%3Ahudu-mcp-restricted/authorize"
            ),
            "mcp:hudu-mcp-restricted",
        )

    def test_trailing_slash(self):
        self.assertEqual(
            parse_oauth_authorize_client_id(
                "/oauth/clients/mcp:syncro_mcp_restricted/authorize/"
            ),
            "mcp:syncro_mcp_restricted",
        )

    def test_rejects_non_mcp_and_non_authorize(self):
        self.assertIsNone(parse_oauth_authorize_client_id("/oauth/clients/mcp:x/callback"))
        self.assertIsNone(parse_oauth_authorize_client_id("/oauth/google/login"))
        self.assertIsNone(parse_oauth_authorize_client_id("/oauth/clients/not-mcp/authorize"))
        self.assertIsNone(parse_oauth_authorize_client_id(""))


class AuthorizeWrapperTests(unittest.IsolatedAsyncioTestCase):
    async def test_missing_client_triggers_dcr_then_original(self):
        clients = {}
        seen = {}

        async def get_client(client_id):
            return clients.get(client_id)

        async def get_client_info(client_id):
            return clients.get(client_id)

        async def register_client(request, client_id):
            seen["request"] = request
            seen["client_id"] = client_id
            clients[client_id] = {"client_id": "upstream-id"}
            return True

        original = AsyncMock(return_value="redirect-to-syncro")
        wrapped = make_authorize_wrapper(original, register_client, get_client, get_client_info)

        result = await wrapped(
            client_id="mcp:syncro_mcp_restricted",
            request="req",
            response="resp",
            user="tristan",
        )

        self.assertEqual(result, "redirect-to-syncro")
        self.assertEqual(seen["request"], "req")
        self.assertEqual(seen["client_id"], "mcp:syncro_mcp_restricted")
        original.assert_awaited_once_with(
            client_id="mcp:syncro_mcp_restricted",
            request="req",
            response="resp",
            user="tristan",
        )

    async def test_existing_client_skips_dcr(self):
        register_client = AsyncMock(return_value=True)
        original = AsyncMock(return_value="ok")
        wrapped = make_authorize_wrapper(
            original,
            register_client,
            lambda client_id: {"id": client_id},
            lambda client_id: {"id": client_id},
        )

        result = await wrapped("mcp:hudu-mcp-restricted", "req", "resp", "user")

        self.assertEqual(result, "ok")
        register_client.assert_not_awaited()
        original.assert_awaited_once()

    async def test_sync_get_client_is_supported(self):
        store = {}

        def get_client(client_id):
            return store.get(client_id)

        def get_client_info(client_id):
            return store.get(client_id)

        async def register_client(request, client_id):
            store[client_id] = object()
            return True

        original = AsyncMock(return_value="ok")
        wrapped = make_authorize_wrapper(original, register_client, get_client, get_client_info)
        result = await wrapped(client_id="mcp:hudu-mcp-restricted", request="req")
        self.assertEqual(result, "ok")
        original.assert_awaited_once()

    async def test_dcr_exception_still_calls_original(self):
        async def register_client(request, client_id):
            raise RuntimeError("syncro unreachable")

        original = AsyncMock(return_value="404-from-original")
        wrapped = make_authorize_wrapper(
            original,
            register_client,
            AsyncMock(return_value=None),
            AsyncMock(return_value=None),
        )
        result = await wrapped(client_id="mcp:syncro_mcp_restricted", request="req")
        self.assertEqual(result, "404-from-original")
        original.assert_awaited_once()


class HandleAuthorizeWrapperTests(unittest.IsolatedAsyncioTestCase):
    async def test_re_registers_when_manager_has_no_client(self):
        class Manager:
            def __init__(self):
                self.clients = {}

            async def get_client(self, client_id):
                return self.clients.get(client_id)

            async def get_client_info(self, client_id):
                return self.clients.get(client_id)

        manager = Manager()
        register_client = AsyncMock(side_effect=lambda request, client_id: manager.clients.__setitem__(client_id, {"ok": True}) or True)
        original = AsyncMock(return_value="redirect")
        wrapped = make_handle_authorize_wrapper(original, register_client)

        result = await wrapped(manager, "req", "mcp:syncro_mcp_restricted")

        self.assertEqual(result, "redirect")
        register_client.assert_awaited_once_with("req", "mcp:syncro_mcp_restricted")
        original.assert_awaited_once()


class RoutePatchTests(unittest.TestCase):
    def test_patches_dependant_call(self):
        class Dependant:
            def __init__(self):
                self.call = lambda: "old"

        class Route:
            path = "/oauth/clients/{client_id}/authorize"

            def __init__(self):
                self.endpoint = lambda: "old"
                self.dependant = Dependant()

        class App:
            def __init__(self):
                self.routes = [Route(), types.SimpleNamespace(path="/health")]
                self.router = types.SimpleNamespace(routes=self.routes)

        app = App()
        wrapped = lambda: "new"
        setattr(wrapped, PATCH_ATTR, True)
        self.assertEqual(patch_authorize_route(app, wrapped), 1)
        self.assertIs(app.routes[0].endpoint, wrapped)
        self.assertIs(app.routes[0].dependant.call, wrapped)

    def test_rebuilds_route_app_from_get_route_handler(self):
        class Route:
            path = "/oauth/clients/{client_id}/authorize"
            endpoint = lambda: "old"
            dependant = None
            app = "old-app"

            def get_route_handler(self):
                return ("handler", self.endpoint)

        app = types.SimpleNamespace(routes=[Route()], router=None)
        wrapped = lambda: "new"
        self.assertEqual(patch_authorize_route(app, wrapped), 1)
        self.assertEqual(app.routes[0].app, ("handler", wrapped))

    def test_skips_already_patched_endpoint(self):
        wrapped = lambda: "new"
        setattr(wrapped, PATCH_ATTR, True)

        class Route:
            path = "/oauth/clients/{client_id}/authorize"
            endpoint = wrapped
            dependant = None

        app = types.SimpleNamespace(routes=[Route()], router=None)
        self.assertEqual(patch_authorize_route(app, wrapped), 1)


class ApplyPatchTests(unittest.TestCase):
    def test_installs_wrappers_on_fake_main(self):
        class Manager:
            async def get_client(self, client_id):
                return None

            async def get_client_info(self, client_id):
                return None

            async def handle_authorize(self, request, client_id):
                return "old-handle"

        class Dependant:
            call = None

        class Route:
            path = "/oauth/clients/{client_id}/authorize"

            def __init__(self, endpoint):
                self.endpoint = endpoint
                self.dependant = Dependant()

        async def oauth_client_authorize(client_id, request, response, user=None):
            return "old-authorize"

        async def register_client(request, client_id):
            return True

        manager = Manager()
        route = Route(oauth_client_authorize)
        main_module = types.SimpleNamespace(
            register_client=register_client,
            oauth_client_manager=manager,
            oauth_client_authorize=oauth_client_authorize,
            app=types.SimpleNamespace(routes=[route], router=None),
        )

        self.assertTrue(apply_patch(main_module))
        self.assertTrue(getattr(main_module.oauth_client_authorize, PATCH_ATTR))
        self.assertIs(route.dependant.call, main_module.oauth_client_authorize)
        self.assertTrue(apply_patch(main_module))

    def test_returns_false_without_manager(self):
        self.assertFalse(apply_patch(types.SimpleNamespace()))


class FilterTests(unittest.TestCase):
    def test_inlet_retries_until_patch_succeeds(self):
        from openwebui.mcp_oauth_dcr_fallback import Filter

        filt = Filter()
        self.assertFalse(filt._patched)
        body = {"messages": []}
        self.assertEqual(filt.inlet(body), body)
        self.assertEqual(filt.outlet(body), body)


if __name__ == "__main__":
    unittest.main()
