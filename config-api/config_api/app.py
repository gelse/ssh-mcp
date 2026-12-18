"""FastAPI application factory for the config API.

Creates and configures the FastAPI application with all routes,
middleware, and dependencies.  No module-level side effects —
everything is initialized inside create_app().
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import logging
import re
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from starlette.responses import Response
from starlette.types import Scope

from config_api.auth import load_token
from config_api.config_service import ConfigService
from config_api.routes import auth_router, init_config_service, router


# ---------------------------------------------------------------------------
# Dashboard static files with Content Security Policy
# ---------------------------------------------------------------------------

_INLINE_SCRIPT_RE = re.compile(
    r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>",
    re.DOTALL | re.IGNORECASE,
)


def _build_spa_csp(ui_dir: Path) -> str:
    """Build the Content-Security-Policy header for the dashboard SPA.

    The SPA keeps its application code in one inline ``<script>`` block.
    The policy allows that exact block by hash, plus same-origin scripts
    (the self-hosted Tailwind bundle), while rejecting injected inline
    scripts and event handlers.  Inline styles remain permitted because
    Tailwind injects its generated stylesheet at runtime.

    Args:
        ui_dir: Directory holding the SPA static files.

    Returns:
        The Content-Security-Policy header value.
    """
    script_hashes: list[str] = []
    try:
        html = (ui_dir / "index.html").read_bytes().decode("utf-8")
    except OSError:
        html = ""
    for script in _INLINE_SCRIPT_RE.findall(html):
        digest = hashlib.sha256(script.encode("utf-8")).digest()
        script_hashes.append(
            f"'sha256-{base64.b64encode(digest).decode('ascii')}'"
        )
    script_src = " ".join(["'self'", *script_hashes])
    return (
        "default-src 'self'; "
        f"script-src {script_src}; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:"
    )


class _SPAStaticFiles(StaticFiles):
    """StaticFiles mount that attaches the SPA CSP header to responses."""

    def __init__(self, *args: Any, csp: str, **kwargs: Any) -> None:
        """Initialize the static files mount.

        Args:
            *args: Positional arguments forwarded to ``StaticFiles``.
            csp: Content-Security-Policy header value.
            **kwargs: Keyword arguments forwarded to ``StaticFiles``.
        """
        super().__init__(*args, **kwargs)
        self._csp = csp

    async def get_response(self, path: str, scope: Scope) -> Response:
        """Serve a static file with the configured CSP header."""
        response = await super().get_response(path, scope)
        response.headers.setdefault("Content-Security-Policy", self._csp)
        return response


# ---------------------------------------------------------------------------
# Lifespan & background tasks
# ---------------------------------------------------------------------------


async def _periodic_cleanup(svc: ConfigService) -> None:
    """Run backup cleanup every hour."""
    logger = logging.getLogger("config_api")
    logger.debug("_periodic_cleanup: starting periodic cleanup loop")
    while True:
        await asyncio.sleep(3600)  # 1 hour
        logger.debug("_periodic_cleanup: running cleanup")
        try:
            deleted = svc.cleanup_old_backups()
            if deleted:
                logging.getLogger("config_api").info(
                    "Cleaned up %d old backup(s)", deleted
                )
        except Exception:
            logging.getLogger("config_api").exception(
                "Backup cleanup failed"
            )


@asynccontextmanager
async def lifespan(app: FastAPI):  # type: ignore[type-arg]
    """Manage background tasks during app lifecycle."""
    logger = logging.getLogger("config_api")
    logger.debug("lifespan entry: starting background tasks")
    # Start background cleanup task
    svc: ConfigService = app.state.config_service
    task = asyncio.create_task(_periodic_cleanup(svc))
    yield
    logger.debug("lifespan exit: cancelling background tasks")
    # Cancel on shutdown
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass


def create_app(
    config_dir: str | None = None,
    *,
    ssh_client_manager: object | None = None,
    ssh_config_manager: object | None = None,
    ssh_key_path: str | None = None,
) -> FastAPI:
    """Create and configure the FastAPI application.

    Args:
        config_dir: Path to the config directory.  If None, uses the
                    CONFIG_DIR env var or defaults to /config.
        ssh_client_manager: Optional SSHClientManager for unified mode.
        ssh_config_manager: Optional ConfigManager for unified mode.
        ssh_key_path: Optional path to the SSH key for unified mode.

    Returns:
        Configured FastAPI application instance.
    """
    logger = logging.getLogger("config_api")
    logger.debug(
        "create_app entry: config_dir=%s, ssh_client_manager=%s",
        config_dir, type(ssh_client_manager).__name__ if ssh_client_manager else None,
    )
    app = FastAPI(
        title="MCP SSH Config API",
        description="REST API for managing SSH MCP server configuration",
        version="1.0.0",
        docs_url="/docs",
        redoc_url="/redoc",
        lifespan=lifespan,
    )

    # Load Bearer token from environment (required for auth).
    # create_app() is the entry point so we must load here.
    from config_api.auth import load_token  # noqa: PLC0415

    try:
        load_token()
    except RuntimeError:
        # Token is optional — if not set, auth-protected routes will
        # reject requests at call time rather than crashing at startup.
        pass

    # Initialize config service
    svc = init_config_service(
        config_dir,
        ssh_client_manager=ssh_client_manager,
        ssh_config_manager=ssh_config_manager,
        ssh_key_path=ssh_key_path,
    )

    # Register body-size limit middleware before routes
    from config_api.body_size_middleware import BodySizeLimitMiddleware
    from lib.constants import CONFIG_API_MAX_BODY_SIZE_BYTES

    app.add_middleware(
        BodySizeLimitMiddleware,
        max_body_size=CONFIG_API_MAX_BODY_SIZE_BYTES,
    )

    # Mount routes
    app.include_router(auth_router)
    app.include_router(router)

    # Store service reference for shutdown/cleanup
    app.state.config_service = svc

    # Mount SPA static files — must be AFTER router so API routes take priority
    _ui_dir = Path(__file__).resolve().parent / "ui"
    if _ui_dir.is_dir():
        app.mount(
            "/ui",
            _SPAStaticFiles(
                directory=str(_ui_dir),
                html=True,
                csp=_build_spa_csp(_ui_dir),
            ),
            name="ui",
        )

    logger.debug("create_app exit: app created with routes mounted")
    return app
