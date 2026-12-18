"""Tests for config_api.app — application factory."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from config_api.app import create_app


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _write_config(config_dir: Path, config: dict) -> Path:
    """Write a config dict to the standard config file location."""
    config_dir.mkdir(parents=True, exist_ok=True)
    config_path = config_dir / "ssh-mcp-config.json"
    config_path.write_text(json.dumps(config, indent=2), encoding="utf-8")
    return config_path


def _minimal_config() -> dict:
    """Return a minimal valid config dict."""
    return {
        "version": 1,
        "ssh_targets": {
            "test-server": {
                "host": "10.0.0.1",
                "port": 22,
                "username": "admin",
                "password": "secret123",
            },
        },
        "block_patterns": [],
        "allowed_commands": {
            "default": [
                {"targets": ["*"], "commands": ["echo", "whoami"]},
            ],
            "api_keys": [],
            "networks": [],
        },
        "settings": {
            "max_output_length": 50000,
            "command_timeout_max": 120,
        },
    }


# ---------------------------------------------------------------------------
# create_app() tests
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _reset_singletons():  # noqa: ANN201
    """Reset module-level singletons between tests."""
    from config_api import auth as auth_mod
    from config_api import routes as routes_mod

    auth_mod._token = None
    routes_mod._config_service = None
    yield
    auth_mod._token = None
    routes_mod._config_service = None


class TestCreateApp:
    """Tests for the create_app() factory function."""

    def test_returns_fastapi_instance(self, tmp_path: Path) -> None:
        """create_app() returns a FastAPI instance."""
        _write_config(tmp_path, _minimal_config())
        app = create_app(config_dir=str(tmp_path))
        assert isinstance(app, FastAPI)

    def test_app_metadata(self, tmp_path: Path) -> None:
        """App has correct title, description, and version."""
        _write_config(tmp_path, _minimal_config())
        app = create_app(config_dir=str(tmp_path))
        assert app.title == "MCP SSH Config API"
        assert app.description == "REST API for managing SSH MCP server configuration"
        assert app.version == "1.0.0"

    def test_docs_endpoints_enabled(self, tmp_path: Path) -> None:
        """/docs and /redoc endpoints are available."""
        _write_config(tmp_path, _minimal_config())
        app = create_app(config_dir=str(tmp_path))
        assert app.docs_url == "/docs"
        assert app.redoc_url == "/redoc"

    def test_config_service_stored_on_app_state(
        self, tmp_path: Path
    ) -> None:
        """The config service is stored on app.state.config_service."""
        _write_config(tmp_path, _minimal_config())
        app = create_app(config_dir=str(tmp_path))
        assert hasattr(app.state, "config_service")
        assert app.state.config_service is not None

    def test_health_endpoint_works(self, tmp_path: Path) -> None:
        """The /health endpoint returns 200 with status ok."""
        _write_config(tmp_path, _minimal_config())
        app = create_app(config_dir=str(tmp_path))
        client = TestClient(app)
        response = client.get("/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "ok"

    def test_api_config_endpoint_requires_auth(self, tmp_path: Path) -> None:
        """The /config endpoint requires Bearer token auth."""
        _write_config(tmp_path, _minimal_config())
        app = create_app(config_dir=str(tmp_path))
        client = TestClient(app)
        response = client.get("/config")
        assert response.status_code == 401  # HTTPBearer returns 401 when missing

    def test_api_config_endpoint_with_valid_token(self, tmp_path: Path) -> None:
        """The /config endpoint returns config with a valid token."""
        _write_config(tmp_path, _minimal_config())
        # Set token in the auth module
        from config_api import auth as auth_mod

        auth_mod._token = "test-token-123"

        app = create_app(config_dir=str(tmp_path))
        client = TestClient(app)
        response = client.get(
            "/config",
            headers={"Authorization": "Bearer test-token-123"},
        )
        assert response.status_code == 200
        data = response.json()
        assert "ssh_targets" in data

        # Cleanup
        auth_mod._token = None

    def test_config_dir_from_env_var(self, tmp_path: Path) -> None:
        """create_app() uses CONFIG_DIR env var when config_dir is None."""
        _write_config(tmp_path, _minimal_config())
        with patch.dict(os.environ, {"CONFIG_DIR": str(tmp_path)}):
            app = create_app(config_dir=None)
        assert isinstance(app, FastAPI)
        assert hasattr(app.state, "config_service")

    def test_router_mounted(self, tmp_path: Path) -> None:
        """The routes from routes.py are mounted on the app."""
        _write_config(tmp_path, _minimal_config())
        app = create_app(config_dir=str(tmp_path))
        client = TestClient(app)
        # /health should respond without auth
        health_resp = client.get("/health")
        assert health_resp.status_code == 200
        # /config should exist (returns 401 without token)
        config_resp = client.get("/config")
        assert config_resp.status_code == 401

    def test_ui_spa_served_at_slash_ui(self, tmp_path: Path) -> None:
        """/ui/ serves the SPA index.html without requiring auth."""
        _write_config(tmp_path, _minimal_config())
        app = create_app(config_dir=str(tmp_path))
        client = TestClient(app)
        resp = client.get("/ui/")
        assert resp.status_code == 200
        assert "text/html" in resp.headers["content-type"]
        assert "<title>" in resp.text
        assert "tailwindcss" in resp.text

    def test_ui_index_html_direct(self, tmp_path: Path) -> None:
        """/ui/index.html serves the same SPA content."""
        _write_config(tmp_path, _minimal_config())
        app = create_app(config_dir=str(tmp_path))
        client = TestClient(app)
        resp = client.get("/ui/index.html")
        assert resp.status_code == 200
        assert "text/html" in resp.headers["content-type"]
        assert "<title>" in resp.text

    def test_api_routes_not_intercepted_by_ui(self, tmp_path: Path) -> None:
        """/config still requires auth — the UI mount does not shadow it."""
        _write_config(tmp_path, _minimal_config())
        app = create_app(config_dir=str(tmp_path))
        client = TestClient(app)
        resp = client.get("/config")
        assert resp.status_code == 401

    def test_ui_response_sets_csp_header(self, tmp_path: Path) -> None:
        """SPA responses carry a restrictive Content-Security-Policy."""
        _write_config(tmp_path, _minimal_config())
        app = create_app(config_dir=str(tmp_path))
        client = TestClient(app)
        resp = client.get("/ui/")
        assert resp.status_code == 200
        csp = resp.headers["content-security-policy"]
        assert "default-src 'self'" in csp
        script_src = csp.split("script-src", 1)[1].split(";", 1)[0]
        assert "'self'" in script_src
        assert "'unsafe-inline'" not in script_src
        assert "'unsafe-eval'" not in script_src
        assert "style-src 'self' 'unsafe-inline'" in csp
        assert "img-src 'self' data:" in csp

    def test_ui_csp_hashes_inline_app_script(self, tmp_path: Path) -> None:
        """The CSP script hash matches the SPA's inline application script."""
        _write_config(tmp_path, _minimal_config())
        app = create_app(config_dir=str(tmp_path))
        client = TestClient(app)
        resp = client.get("/ui/")
        assert resp.status_code == 200
        scripts = re.findall(
            r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>",
            resp.text,
            re.DOTALL | re.IGNORECASE,
        )
        assert len(scripts) == 1
        digest = hashlib.sha256(scripts[0].encode("utf-8")).digest()
        expected = base64.b64encode(digest).decode("ascii")
        csp = resp.headers["content-security-policy"]
        assert f"'sha256-{expected}'" in csp

    def test_ui_csp_applies_to_static_assets(self, tmp_path: Path) -> None:
        """Static SPA assets also receive the CSP header."""
        _write_config(tmp_path, _minimal_config())
        app = create_app(config_dir=str(tmp_path))
        client = TestClient(app)
        resp = client.get("/ui/tailwindcss.js")
        assert resp.status_code == 200
        assert "content-security-policy" in resp.headers

    def test_csp_header_not_added_to_non_ui_responses(
        self, tmp_path: Path
    ) -> None:
        """API and docs responses are outside the SPA CSP scope."""
        _write_config(tmp_path, _minimal_config())
        app = create_app(config_dir=str(tmp_path))
        client = TestClient(app)
        assert "content-security-policy" not in client.get("/health").headers
        assert "content-security-policy" not in client.get("/docs").headers


# ---------------------------------------------------------------------------
# Cookie-based authentication integration tests
# ---------------------------------------------------------------------------


class TestCookieAuth:
    """End-to-end tests verifying cookie-based auth through the full app.

    These tests exercise the login → cookie → protected endpoint flow
    using create_app() and TestClient, ensuring the session cookie is
    correctly set, validated, and rejected.
    """

    def test_login_endpoint_accessible_without_auth(
        self, tmp_path: Path,
    ) -> None:
        """/auth/login is accessible without any auth header or cookie."""
        _write_config(tmp_path, _minimal_config())
        # Set token so get_token() works inside the login handler
        from config_api import auth as auth_mod

        auth_mod._token = "app-test-token"
        app = create_app(config_dir=str(tmp_path))
        client = TestClient(app)
        response = client.post(
            "/auth/login", json={"token": "app-test-token"},
        )
        assert response.status_code == 200
        assert response.json() == {"status": "ok"}
        # Session cookie must be set on the response
        assert "config_api_session" in response.cookies

    def test_login_sets_httponly_session_cookie(
        self, tmp_path: Path,
    ) -> None:
        """/auth/login sets an HttpOnly session cookie on success."""
        _write_config(tmp_path, _minimal_config())
        from config_api import auth as auth_mod

        auth_mod._token = "app-test-token"
        app = create_app(config_dir=str(tmp_path))
        client = TestClient(app)
        response = client.post(
            "/auth/login", json={"token": "app-test-token"},
        )
        assert response.status_code == 200
        cookie = response.cookies.get("config_api_session")
        assert cookie is not None
        assert len(cookie) > 0

    def test_login_wrong_token_returns_401(self, tmp_path: Path) -> None:
        """/auth/login rejects an invalid token with 401."""
        _write_config(tmp_path, _minimal_config())
        from config_api import auth as auth_mod

        auth_mod._token = "app-test-token"
        app = create_app(config_dir=str(tmp_path))
        client = TestClient(app)
        response = client.post(
            "/auth/login", json={"token": "wrong-token"},
        )
        assert response.status_code == 401
        data = response.json()
        assert data["error"] is True
        assert data["message"] == "Invalid token"

    def test_cookie_auth_grants_access_to_protected_endpoint(
        self, tmp_path: Path,
    ) -> None:
        """Login → receive cookie → use cookie on /config → 200."""
        _write_config(tmp_path, _minimal_config())
        from config_api import auth as auth_mod

        auth_mod._token = "app-test-token"
        app = create_app(config_dir=str(tmp_path))
        client = TestClient(app)

        # Step 1: login
        login_resp = client.post(
            "/auth/login", json={"token": "app-test-token"},
        )
        assert login_resp.status_code == 200

        # Step 2: use the session cookie on a protected endpoint
        session_cookie = login_resp.cookies.get("config_api_session")
        assert session_cookie is not None

        config_resp = client.get(
            "/config",
            cookies={"config_api_session": session_cookie},
        )
        assert config_resp.status_code == 200
        data = config_resp.json()
        assert "ssh_targets" in data
        assert "block_patterns" in data

    def test_cookie_auth_on_auth_session_endpoint(
        self, tmp_path: Path,
    ) -> None:
        """Login → use cookie on /auth/session → returns authenticated."""
        _write_config(tmp_path, _minimal_config())
        from config_api import auth as auth_mod

        auth_mod._token = "app-test-token"
        app = create_app(config_dir=str(tmp_path))
        client = TestClient(app)

        login_resp = client.post(
            "/auth/login", json={"token": "app-test-token"},
        )
        assert login_resp.status_code == 200
        session_cookie = login_resp.cookies.get("config_api_session")

        session_resp = client.get(
            "/auth/session",
            cookies={"config_api_session": session_cookie},
        )
        assert session_resp.status_code == 200
        assert session_resp.json() == {"authenticated": True}

    def test_expired_session_cookie_returns_401(
        self, tmp_path: Path,
    ) -> None:
        """An expired session cookie is rejected with 401."""
        import time

        _write_config(tmp_path, _minimal_config())
        from config_api import auth as auth_mod

        auth_mod._token = "app-test-token"
        app = create_app(config_dir=str(tmp_path))
        client = TestClient(app)

        # Manually inject an expired session
        expired_id = "f" * 64
        auth_mod._sessions[expired_id] = (
            time.time() - auth_mod.CONFIG_API_SESSION_MAX_AGE_SECONDS - 10
        )
        try:
            response = client.get(
                "/config",
                cookies={"config_api_session": expired_id},
            )
            assert response.status_code == 401
        finally:
            auth_mod._sessions.pop(expired_id, None)

    def test_unknown_session_cookie_returns_401(
        self, tmp_path: Path,
    ) -> None:
        """A session cookie with an unknown ID is rejected with 401."""
        _write_config(tmp_path, _minimal_config())
        from config_api import auth as auth_mod

        auth_mod._token = "app-test-token"
        app = create_app(config_dir=str(tmp_path))
        client = TestClient(app)

        response = client.get(
            "/config",
            cookies={"config_api_session": "deadbeef" * 8},
        )
        assert response.status_code == 401

    def test_bearer_auth_still_works_backward_compat(
        self, tmp_path: Path,
    ) -> None:
        """Bearer token auth continues to work alongside cookie auth."""
        _write_config(tmp_path, _minimal_config())
        from config_api import auth as auth_mod

        auth_mod._token = "app-test-token"
        app = create_app(config_dir=str(tmp_path))
        client = TestClient(app)

        response = client.get(
            "/config",
            headers={"Authorization": "Bearer app-test-token"},
        )
        assert response.status_code == 200
        data = response.json()
        assert "ssh_targets" in data

    def test_logout_clears_session_cookie(
        self, tmp_path: Path,
    ) -> None:
        """Login → logout → cookie is cleared and session revoked."""
        _write_config(tmp_path, _minimal_config())
        from config_api import auth as auth_mod

        auth_mod._token = "app-test-token"
        app = create_app(config_dir=str(tmp_path))
        client = TestClient(app)

        # Login
        login_resp = client.post(
            "/auth/login", json={"token": "app-test-token"},
        )
        assert login_resp.status_code == 200
        session_cookie = login_resp.cookies.get("config_api_session")
        assert session_cookie is not None

        # Logout
        logout_resp = client.post(
            "/auth/logout",
            cookies={"config_api_session": session_cookie},
        )
        assert logout_resp.status_code == 200
        assert logout_resp.json() == {"status": "ok"}

        # Session should be revoked — accessing protected route fails
        config_resp = client.get(
            "/config",
            cookies={"config_api_session": session_cookie},
        )
        assert config_resp.status_code == 401
