import asyncio
import copy
import importlib.util
import os
from pathlib import Path
from types import SimpleNamespace
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.argv[0] = str(ROOT / "main.py")

import flet as ft
from app.auth.auth_manager import AuthManager
from app.ui.layout.responsive_layout import setup_responsive_layout


class Config:
    def __init__(self, path):
        self.config_path = path
        self.auth = {"users": [{
            "username": "tester", "salt": "test-salt",
            "password_hash": AuthManager._hash_password("test-password", "test-salt"),
            "is_admin": True,
        }]}

    def load_web_auth_config(self):
        return copy.deepcopy(self.auth)

    async def save_web_auth_config(self, auth):
        self.auth = copy.deepcopy(auth)


class AuthenticationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.config = Config(self.directory.name)
        self.app = SimpleNamespace(config_manager=self.config)
        self.auth = AuthManager(self.app)

    async def test_session_survives_new_browser_and_manager(self):
        ok, token = await self.auth.authenticate("tester", "test-password")
        self.assertTrue(ok)
        fresh = AuthManager(self.app)
        self.assertTrue(fresh.validate_session(token))
        self.assertEqual(fresh.active_sessions[token]["username"], "tester")
        self.assertNotIn(token.encode(), fresh.session_path.read_bytes())
        if os.name != "nt":
            self.assertEqual(fresh.session_path.stat().st_mode & 0o777, 0o600)

    async def test_expiry_logout_and_account_change(self):
        _, token = await self.auth.authenticate("tester", "test-password")
        with patch("app.auth.auth_manager.time.time", return_value=10**12):
            self.assertFalse(AuthManager(self.app).validate_session(token))
        _, token = await self.auth.authenticate("tester", "test-password")
        self.assertTrue(AuthManager(self.app).logout(token))
        self.assertFalse(self.auth.validate_session(token))
        _, token = await self.auth.authenticate("tester", "test-password")
        self.config.auth["users"][0]["salt"] = "changed"
        self.assertFalse(self.auth.validate_session(token))

    async def test_password_change_revokes_old_credentials(self):
        _, first = await self.auth.authenticate("tester", "test-password")
        _, second = await AuthManager(self.app).authenticate("tester", "test-password")
        self.assertFalse(await self.auth.change_password("tester", "wrong", "replacement"))
        self.assertTrue(await self.auth.change_password("tester", "test-password", "replacement"))
        self.assertFalse(self.auth.validate_session(first))
        self.assertFalse(AuthManager(self.app).validate_session(second))
        self.assertFalse((await self.auth.authenticate("tester", "test-password"))[0])
        self.assertTrue((await self.auth.authenticate("tester", "replacement"))[0])

    async def test_parallel_logins_survive(self):
        def login():
            return asyncio.run(AuthManager(self.app).authenticate("tester", "test-password"))[1]
        tokens = await asyncio.gather(*(asyncio.to_thread(login) for _ in range(12)))
        self.assertEqual(len(set(tokens)), 12)
        for token in tokens:
            self.assertTrue(AuthManager(self.app).validate_session(token))


class LayoutTests(unittest.IsolatedAsyncioTestCase):
    def make_app(self):
        self.page = SimpleNamespace(width=390, window=SimpleNamespace(width=1100), route="/recordings")
        self.routes = []
        async def push_route(route):
            self.routes.append(route)
        self.page.push_route = push_route
        self.app = SimpleNamespace(
            left_navigation_menu=ft.Column(width=192), content_area=ft.Column(expand=True),
            dialog_area=ft.Container(), snack_bar_area=ft.Container(),
            complete_page=ft.Column(), language_manager=SimpleNamespace(language={"sidebar": {
                "home": "Home", "recordings": "Recordings", "settings": "Settings",
                "storage": "Storage", "about": "About",
            }}),
        )

    async def test_phone_desktop_phone_keeps_root_and_selection(self):
        self.make_app()
        root = self.app.complete_page
        self.assertTrue(setup_responsive_layout(self.page, self.app))
        self.assertIs(root, self.app.complete_page)
        self.assertFalse(self.app.left_navigation_menu.visible)
        self.assertEqual(self.app.bottom_navigation.selected_index, 1)
        self.assertFalse(setup_responsive_layout(self.page, self.app))
        await self.app.bottom_navigation.on_change(SimpleNamespace(control=SimpleNamespace(selected_index=2)))
        self.assertEqual(self.routes, ["/settings"])
        self.page.width = 1100
        self.assertTrue(setup_responsive_layout(self.page, self.app))
        self.assertIs(root, self.app.complete_page)
        self.assertTrue(self.app.left_navigation_menu.visible)
        self.assertEqual(self.app.left_navigation_menu.width, 192)
        self.page.width = 320
        self.assertTrue(setup_responsive_layout(self.page, self.app))
        self.assertEqual(self.app.bottom_navigation.selected_index, 1)


if __name__ == "__main__":
    unittest.main()
