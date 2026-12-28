"""Regression tests for opt-in proxy header trust and escaped admin LIKE queries."""

import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import admin_panel
import app as app_module
import config
import database
import utils


class TestClientIpProxyTrust(unittest.TestCase):
    def setUp(self):
        self.flask_app = app_module.create_app()

    def test_proxy_headers_ignored_by_default(self):
        with (
            patch.object(config, "TRUST_PROXY_HEADERS", False),
            self.flask_app.test_request_context(
                "/r/test",
                headers={
                    "X-Forwarded-For": "203.0.113.99",
                    "X-Real-IP": "198.51.100.42",
                },
                environ_base={"REMOTE_ADDR": "192.0.2.10"},
            ),
        ):
            self.assertEqual(utils.get_client_ip(), "192.0.2.10")

    def test_proxy_headers_honored_when_enabled(self):
        with (
            patch.object(config, "TRUST_PROXY_HEADERS", True),
            patch.object(config, "PROXY_HOP_COUNT", 1),
            self.flask_app.test_request_context(
                "/r/test",
                headers={"X-Forwarded-For": "198.51.100.1, 203.0.113.50"},
                environ_base={"REMOTE_ADDR": "127.0.0.1"},
            ),
        ):
            self.assertEqual(utils.get_client_ip(), "203.0.113.50")

    def test_proxy_hop_count_selects_expected_hop_and_real_ip_fallback(self):
        with (
            patch.object(config, "TRUST_PROXY_HEADERS", True),
            patch.object(config, "PROXY_HOP_COUNT", 2),
            self.flask_app.test_request_context(
                "/r/test",
                headers={"X-Forwarded-For": "1.1.1.1, 203.0.113.7, 10.0.0.2"},
                environ_base={"REMOTE_ADDR": "127.0.0.1"},
            ),
        ):
            self.assertEqual(utils.get_client_ip(), "203.0.113.7")

        with (
            patch.object(config, "TRUST_PROXY_HEADERS", True),
            self.flask_app.test_request_context(
                "/r/test",
                headers={"X-Real-IP": "198.51.100.88"},
                environ_base={"REMOTE_ADDR": "127.0.0.1"},
            ),
        ):
            self.assertEqual(utils.get_client_ip(), "198.51.100.88")

    def test_invalid_forwarded_hop_falls_back_to_remote_addr(self):
        # A malformed selected hop must not become the client IP, and must
        # not fall through to X-Real-IP either.
        with (
            patch.object(config, "TRUST_PROXY_HEADERS", True),
            patch.object(config, "PROXY_HOP_COUNT", 1),
            self.flask_app.test_request_context(
                "/r/test",
                headers={
                    "X-Forwarded-For": "198.51.100.1, not-an-ip",
                    "X-Real-IP": "198.51.100.88",
                },
                environ_base={"REMOTE_ADDR": "192.0.2.10"},
            ),
        ):
            self.assertEqual(utils.get_client_ip(), "192.0.2.10")

        # Only the selected hop is validated; a valid selected hop is used
        # even when an earlier, unselected entry is malformed.
        with (
            patch.object(config, "TRUST_PROXY_HEADERS", True),
            patch.object(config, "PROXY_HOP_COUNT", 1),
            self.flask_app.test_request_context(
                "/r/test",
                headers={"X-Forwarded-For": "garbage, 203.0.113.50"},
                environ_base={"REMOTE_ADDR": "192.0.2.10"},
            ),
        ):
            self.assertEqual(utils.get_client_ip(), "203.0.113.50")

    def test_invalid_real_ip_falls_back_to_remote_addr(self):
        for bad_value in ("unknown", "999.999.999.999", "example.com"):
            with self.subTest(x_real_ip=bad_value):
                with (
                    patch.object(config, "TRUST_PROXY_HEADERS", True),
                    self.flask_app.test_request_context(
                        "/r/test",
                        headers={"X-Real-IP": bad_value},
                        environ_base={"REMOTE_ADDR": "192.0.2.10"},
                    ),
                ):
                    self.assertEqual(utils.get_client_ip(), "192.0.2.10")

    def test_short_forwarded_chain_falls_back_to_remote_addr(self):
        # Chain shorter than the configured hop count: the leftmost entry is
        # the most spoofable, so fall back instead of returning it.
        with (
            patch.object(config, "TRUST_PROXY_HEADERS", True),
            patch.object(config, "PROXY_HOP_COUNT", 3),
            self.flask_app.test_request_context(
                "/r/test",
                headers={
                    "X-Forwarded-For": "203.0.113.7, 10.0.0.2",
                    "X-Real-IP": "198.51.100.88",
                },
                environ_base={"REMOTE_ADDR": "192.0.2.10"},
            ),
        ):
            self.assertEqual(utils.get_client_ip(), "192.0.2.10")

    def test_valid_ipv6_proxy_headers_are_normalized(self):
        with (
            patch.object(config, "TRUST_PROXY_HEADERS", True),
            patch.object(config, "PROXY_HOP_COUNT", 1),
            self.flask_app.test_request_context(
                "/r/test",
                headers={"X-Forwarded-For": "2001:0db8:0000:0000:0000:0000:0000:0001"},
                environ_base={"REMOTE_ADDR": "192.0.2.10"},
            ),
        ):
            self.assertEqual(utils.get_client_ip(), "2001:db8::1")

        with (
            patch.object(config, "TRUST_PROXY_HEADERS", True),
            self.flask_app.test_request_context(
                "/r/test",
                headers={"X-Real-IP": "2001:0db8:0000:0000:0000:0000:0000:0002"},
                environ_base={"REMOTE_ADDR": "192.0.2.10"},
            ),
        ):
            self.assertEqual(utils.get_client_ip(), "2001:db8::2")

    def test_malformed_hop_count_config_defaults_to_one(self):
        with (
            patch.object(config, "TRUST_PROXY_HEADERS", True),
            patch.object(config, "PROXY_HOP_COUNT", "bogus"),
            self.flask_app.test_request_context(
                "/r/test",
                headers={"X-Forwarded-For": "198.51.100.1, 203.0.113.50"},
                environ_base={"REMOTE_ADDR": "192.0.2.10"},
            ),
        ):
            self.assertEqual(utils.get_client_ip(), "203.0.113.50")


class TestProxyHopCountParsing(unittest.TestCase):
    def test_env_positive_int_falls_back_on_bad_values(self):
        for bad_value in ("bogus", "", "  ", "0", "-3", "1.5"):
            with self.subTest(value=bad_value):
                with patch.dict(os.environ, {"PROXY_HOP_COUNT": bad_value}):
                    self.assertEqual(config._env_positive_int("PROXY_HOP_COUNT", 1), 1)

        with patch.dict(os.environ, {"PROXY_HOP_COUNT": " 3 "}):
            self.assertEqual(config._env_positive_int("PROXY_HOP_COUNT", 1), 3)

    def test_config_import_survives_malformed_hop_count(self):
        repo_root = os.path.join(os.path.dirname(__file__), "..")
        env = dict(os.environ, PROXY_HOP_COUNT="not-a-number")
        result = subprocess.run(
            [sys.executable, "-c", "import config; print(config.PROXY_HOP_COUNT)"],
            cwd=repo_root,
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "1")


class TestAdminSearchLikeEscaping(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.test_db = os.path.join(self.tmpdir.name, "admin_search.db")
        self.orig_config_db = config.DATABASE
        self.orig_database_db = database.DATABASE
        self.orig_app_db = app_module.DATABASE
        self.orig_admin_db = admin_panel.DATABASE

        config.DATABASE = self.test_db
        database.DATABASE = self.test_db
        app_module.DATABASE = self.test_db
        admin_panel.DATABASE = self.test_db

        self.flask_app = app_module.create_app()
        self.flask_app.config["TESTING"] = True

        conn = sqlite3.connect(self.test_db)
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
            ("alice_dev", "alice@example.com", "hash"),
        )
        alice_id = cur.lastrowid
        cur.execute(
            "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
            ("100%_real", "pct@example.com", "hash"),
        )
        pct_id = cur.lastrowid
        cur.execute(
            "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
            ("bobplain", "bob@example.com", "hash"),
        )
        bob_id = cur.lastrowid

        cur.execute(
            "INSERT INTO personalized_ads (user_id, title, description, cta_text, cta_url, ad_type, is_active) VALUES (?, ?, 'desc', 'Go', 'https://example.com', 'small', 1)",
            (alice_id, "Promo_Banner"),
        )
        cur.execute(
            "INSERT INTO personalized_ads (user_id, title, description, cta_text, cta_url, ad_type, is_active) VALUES (?, ?, 'desc', 'Go', 'https://example.com', 'small', 1)",
            (pct_id, "Save 50% Today"),
        )
        cur.execute(
            "INSERT INTO personalized_ads (user_id, title, description, cta_text, cta_url, ad_type, is_active) VALUES (?, ?, 'desc', 'Go', 'https://example.com', 'small', 1)",
            (bob_id, "Regular Ad"),
        )

        cur.execute(
            "INSERT INTO user_activity (user_id, activity_type, details) VALUES (?, ?, '')",
            (alice_id, "create_link"),
        )
        cur.execute(
            "INSERT INTO user_activity (user_id, activity_type, details) VALUES (?, ?, '')",
            (pct_id, "rate_100%"),
        )
        cur.execute(
            "INSERT INTO user_activity (user_id, activity_type, details) VALUES (?, ?, '')",
            (bob_id, "login"),
        )
        conn.commit()
        conn.close()

    def tearDown(self):
        config.DATABASE = self.orig_config_db
        database.DATABASE = self.orig_database_db
        app_module.DATABASE = self.orig_app_db
        admin_panel.DATABASE = self.orig_admin_db
        try:
            self.tmpdir.cleanup()
        except PermissionError:
            pass

    def _call_admin_route(self, path: str, view_fn):
        captured = {}
        with (
            self.flask_app.test_request_context(path),
            patch.object(
                admin_panel, "render_template", lambda _tpl, **ctx: captured.update(ctx) or ""
            ),
        ):
            from flask import session as flask_session

            flask_session[admin_panel.ADMIN_SESSION_KEY] = True
            view_fn()
        return captured

    def test_admin_users_search_treats_percent_and_underscore_literally(self):
        pct = self._call_admin_route("/admin/users?search=%25", admin_panel.users)
        self.assertEqual([u["username"] for u in pct["users"]], ["100%_real"])

        under = self._call_admin_route("/admin/users?search=_", admin_panel.users)
        self.assertEqual(
            sorted(u["username"] for u in under["users"]),
            ["100%_real", "alice_dev"],
        )

    def test_admin_ads_search_treats_percent_and_underscore_literally(self):
        pct = self._call_admin_route("/admin/ads?search=%25", admin_panel.ads)
        self.assertEqual([a["title"] for a in pct["ads"]], ["Save 50% Today"])

        under = self._call_admin_route("/admin/ads?search=_", admin_panel.ads)
        self.assertEqual(
            sorted(a["title"] for a in under["ads"]),
            ["Promo_Banner", "Save 50% Today"],
        )

    def test_admin_activity_filters_treat_percent_and_underscore_literally(self):
        pct = self._call_admin_route("/admin/activity?activity=%25", admin_panel.activity)
        self.assertEqual([a["activity_type"] for a in pct["activities"]], ["rate_100%"])

        under = self._call_admin_route("/admin/activity?user=_", admin_panel.activity)
        self.assertEqual(
            sorted(a["username"] for a in under["activities"]),
            ["100%_real", "alice_dev"],
        )


if __name__ == "__main__":
    unittest.main()
