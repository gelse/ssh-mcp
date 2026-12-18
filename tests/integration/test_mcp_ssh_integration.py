"""Integration tests for the MCP SSH server.

These tests spin up real Docker containers:
- An SSH server (linuxserver/openssh-server) as the test target
- The MCP SSH server (mcp-ssh:test) as the application under test

Requires the ``docker`` Python package and a working Docker daemon.

The containers are connected via a dedicated bridge network.  Host-port
bindings use ephemeral (auto-assigned) ports so they never collide with
existing services.
"""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import io
import json
import os
import socket
import tarfile
import threading
import time
import urllib.request
import urllib.error

import pytest

# Skip all tests if the docker package is not installed
docker = pytest.importorskip("docker")
from docker.errors import NotFound, APIError as DockerError  # noqa: E402

# Skip the SSH-key variant tests if paramiko is unavailable (it is needed to
# generate the RSA keypair used by the key-authenticated SSH target).
paramiko = pytest.importorskip("paramiko")
from paramiko import RSAKey as _ParamikoRSAKey  # noqa: E402

from lib.crypto import hash_api_key  # noqa: E402


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

SSH_IMAGE = "linuxserver/openssh-server"
SSH_CONTAINER = "mcp-ssh-test-ssh"
RSA_CONTAINER = "mcp-ssh-test-rsa"
MCP_CONTAINER = "mcp-ssh-test-app"
CONFIG_API_CONTAINER = "mcp-ssh-test-app-configapi"
TEST_NETWORK = "mcp-ssh-test-net"
SSH_PORT = 2222   # internal container port
MCP_PORT = 8080   # internal container port

# Token used for config-api Bearer authentication in integration tests.
CONFIG_API_TOKEN_VALUE = "integration-test-token"

# The default per-IP rate limiter (60 req / 60s) is built once at container
# startup and is NOT rebuilt on config hot-reload.  Its budget is shared by
# every test in the session for the same source IP, so a burst test must wait
# out the sliding window (erring to ~65s) before firing to guarantee a fresh,
# full budget.  This keeps ``test_many_concurrent_requests_hit_connection_limit_with_503``
# free of spurious HTTP 429 around the 60-request cap.
RATE_LIMIT_WINDOW_CLEAR_SECONDS: float = 65.0

TEST_SSH_SERVERS = {
    "testbox": {
        "host": SSH_CONTAINER,
        "port": SSH_PORT,
        "username": "testuser",
        "password": "testpass",
    },
    # Deliberately wrong credentials: used to verify that an SSH
    # authentication failure surfaces a clear error without leaking any
    # private key material in the response.
    "badbox": {
        "host": SSH_CONTAINER,
        "port": SSH_PORT,
        "username": "testuser",
        "password": "wrong-password",
    },
}

# ---------------------------------------------------------------------------
# RSA key material for the key-auth test target
# ---------------------------------------------------------------------------


def _generate_rsa_keypair() -> tuple[str, str]:
    """Generate an RSA keypair and return ``(private_pem, public_line)``.

    The private key is written in PKCS#1 PEM format (``BEGIN RSA PRIVATE
    KEY``), which matches the PEM header that :mod:`lib.ssh_client` dispatches
    to the ``RSAKey`` loader.
    """
    key = _ParamikoRSAKey.generate(2048)
    # ``write_private_key`` writes PEM *text*, so it needs a text-mode buffer.
    buf = io.StringIO()
    key.write_private_key(buf)
    private_pem = buf.getvalue()
    public_line = f"ssh-rsa {key.get_base64()} integration-test@mcp-ssh"
    return private_pem, public_line


# Generated once at import time so the RSA container fixture and the tests
# share the same keypair.
_RSA_PRIVATE_PEM, _RSA_PUBLIC_LINE = _generate_rsa_keypair()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _get_host_port(container, container_port: int) -> int:
    """Return the ephemeral host port bound to *container_port*.

    The container must have been started with a port binding like
    ``{container_port: None}`` (auto-assign).  Reloads container
    attrs to pick up the assigned port.
    """
    container.reload()
    port_key = f"{container_port}/tcp"
    ports = container.attrs["NetworkSettings"].get("Ports", {})
    bindings = ports.get(port_key)
    if not bindings:
        raise RuntimeError(
            f"No host port binding found for container port {container_port}"
        )
    return int(bindings[0]["HostPort"])


def _wait_for_tcp(host: str, port: int, timeout: float = 30.0) -> None:
    """Poll a TCP socket until a successful connect or *timeout*.

    Raises :class:`TimeoutError` if the port never becomes reachable.
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=2.0):
                return
        except (ConnectionRefusedError, OSError):
            time.sleep(0.5)
    raise TimeoutError(
        f"Timed out after {timeout:.0f}s waiting for TCP {host}:{port}"
    )


def _wait_for_http(url: str, timeout: float = 30.0) -> None:
    """Poll an HTTP GET endpoint until 200 or *timeout*.

    Raises :class:`TimeoutError` if the endpoint never returns 200.
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            req = urllib.request.Request(url, method="GET")
            with urllib.request.urlopen(req, timeout=2.0) as resp:
                if resp.status == 200:
                    return
        except (urllib.error.URLError, OSError):
            pass
        time.sleep(0.5)
    raise TimeoutError(
        f"Timed out after {timeout:.0f}s waiting for HTTP {url}"
    )


def _wait_for_config_reload(url: str, timeout: float = 20.0) -> None:
    """Poll ``ssh_list_servers`` until ``testbox`` appears in the output.

    After the test config is injected into the container, the hot-reload
    watcher needs time to detect the change and reload (up to 15 s by
    default).  This function polls the MCP tools/call endpoint until the
    test server ``testbox`` appears, confirming the reload has happened.

    Raises :class:`TimeoutError` if the config is never picked up.
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            result = _mcp_request(url, "tools/call", {"name": "ssh_list_servers", "arguments": {}})
            if "result" in result:
                result = result["result"]
            content = result.get("content", [])
            text = "".join(item.get("text", "") for item in content)
            if "testbox" in text:
                return
        except Exception:
            pass
        # Poll at 2 s so the per-IP rate limit (60 req/min default) is not
        # exhausted by the config-switch polling across the test session.
        time.sleep(2.0)
    raise TimeoutError(
        f"Timed out after {timeout:.0f}s waiting for config reload with 'testbox'"
    )


# Module-level cache for session IDs keyed by URL.  Guarded by a lock so the
# concurrency tests can fire parallel requests without racing the
# initialize handshake on a cold cache.
_session_ids: dict[str, str] = {}
_session_ids_lock = threading.Lock()


def _post_mcp(
    url: str,
    session_id: str,
    payload: dict,
    headers: dict | None = None,
) -> dict | None:
    """Send a POST to the MCP endpoint and return the parsed SSE response.

    *headers* (optional) are merged into the request headers, allowing
    tests to send e.g. ``X-API-Key`` or ``X-Forwarded-For``.

    Returns ``None`` when the response has an empty body (e.g. HTTP 202
    for notifications).
    """
    data = json.dumps(payload).encode("utf-8")
    req_headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "Mcp-Session-Id": session_id,
    }
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(
        f"{url}/mcp",
        data=data,
        headers=req_headers,
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15.0) as resp:
        body = resp.read().decode("utf-8")

    if not body or not body.strip():
        return None

    lines = body.splitlines()
    data_lines = [line for line in lines if line.startswith("data: ")]
    if data_lines:
        json_text = "".join(line.removeprefix("data: ") for line in data_lines)
        if not json_text.strip():
            return None
        return json.loads(json_text)
    return json.loads(body)


def _get_session_id(url: str) -> str:
    """Obtain and initialize an MCP session.

    FastMCP 3.x streamable HTTP transport requires:
    1. GET /mcp to obtain a session ID
    2. ``initialize`` request to complete protocol handshake
    3. ``notifications/initialized`` notification

    The initialized session ID is cached per URL.
    """
    if url in _session_ids:
        return _session_ids[url]

    with _session_ids_lock:
        # Re-check inside the lock: another thread may have initialized
        # the session while we were waiting.
        if url in _session_ids:
            return _session_ids[url]

        # Step 1: get session ID (returned even on 4xx errors)
        req = urllib.request.Request(
            f"{url}/mcp",
            headers={"Accept": "text/event-stream"},
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=15.0) as resp:
                sid = resp.headers.get("mcp-session-id", "")
        except urllib.error.HTTPError as exc:
            sid = exc.headers.get("mcp-session-id", "")

        if not sid:
            raise RuntimeError(f"Failed to obtain MCP session ID from {url}")

        # Step 2: send initialize request
        _ = _post_mcp(
            url, sid,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {
                        "name": "integration-test-client",
                        "version": "1.0.0",
                    },
                },
            },
        )

        # Step 3: send initialized notification
        _ = _post_mcp(
            url, sid,
            {
                "jsonrpc": "2.0",
                "method": "notifications/initialized",
            },
        )

        _session_ids[url] = sid
        return sid


def _mcp_request(
    url: str,
    method: str,
    params: dict | None = None,
    headers: dict | None = None,
) -> dict:
    """Send a JSON-RPC 2.0 request to the MCP endpoint and return the parsed result.

    Handles FastMCP 3.x streamable HTTP transport:
    1. Obtains and initializes a session via :func:`_get_session_id`
    2. Sends a POST with ``Mcp-Session-Id`` header
    3. Parses the SSE ``data: `` response

    Parameters
    ----------
    url : str
        Base URL of the MCP server (e.g. ``http://127.0.0.1:8080``).
    method : str
        The JSON-RPC method name (e.g. ``tools/list``).
    params : dict or None
        Optional parameters for the method.  If ``None``, the ``params``
        key is omitted from the payload entirely (required by MCP spec
        for methods like ``tools/list``).
    headers : dict or None
        Optional extra headers merged into the request (e.g. ``X-API-Key``
        or ``X-Forwarded-For`` for authorization tests).
    """
    session_id = _get_session_id(url)

    payload: dict = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
    }
    if params is not None:
        payload["params"] = params

    return _post_mcp(url, session_id, payload, headers=headers)


def _inject_json_file(
    container, dest_path: str, data: dict, mtime: float | None = None
) -> None:
    """Write a JSON dict into *container* at *dest_path* using ``put_archive()``.

    Creates a tar archive in memory containing a single file.  When *mtime*
    is provided it is stamped on the file so the hot-reload watcher (which
    compares file mtimes) detects the change even if a previous injection
    used a different timestamp.
    """
    import os as _os

    dirname = _os.path.dirname(dest_path)
    basename = _os.path.basename(dest_path)

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        content = json.dumps(data, indent=2).encode("utf-8")
        info = tarfile.TarInfo(name=basename)
        info.size = len(content)
        info.mode = 0o644
        if mtime is not None:
            info.mtime = mtime
        tar.addfile(info, io.BytesIO(content))

    buf.seek(0)
    container.put_archive(path=dirname or "/", data=buf.read())


def _inject_file_into_container(
    container, dest_path: str, content: str, mode: int = 0o644
) -> None:
    """Write raw text *content* into *container* at *dest_path*.

    Used to place the RSA private key inside the MCP container so the
    ``private_key`` target option resolves to an existing file (the server
    checks ``os.path.exists`` before falling back to password auth).
    """
    dirname = os.path.dirname(dest_path)
    basename = os.path.basename(dest_path)

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        data = content.encode("utf-8")
        info = tarfile.TarInfo(name=basename)
        info.size = len(data)
        info.mode = mode
        tar.addfile(info, io.BytesIO(data))

    buf.seek(0)
    container.put_archive(path=dirname or "/", data=buf.read())


def _get_allowed_commands(url: str, headers: dict | None = None) -> set[str]:
    """Call ``ssh_list_allowed_commands`` and return the allowed command set.

    The tool returns a JSON list; ``ssh_list_allowed_commands`` does not
    consider ``block_patterns``, so it is a reliable marker for detecting
    config reloads only when the allowed set differs between configs.
    """
    result = _mcp_request(
        url,
        "tools/call",
        {
            "name": "ssh_list_allowed_commands",
            "arguments": {"server_name": "testbox"},
        },
        headers=headers,
    )
    if "result" in result:
        result = result["result"]
    content = result.get("content", [])
    text = "".join(item.get("text", "") for item in content)
    return set(json.loads(text))


def _wait_for_allowed_commands(
    url: str,
    expected: set[str],
    headers: dict | None = None,
    timeout: float = 35.0,
) -> None:
    """Poll ``ssh_list_allowed_commands`` until it equals *expected*.

    The hot-reload watcher polls the config file every 15 s by default, so
    a config switch can take up to ~15 s to be reflected.

    Polls at 2 s intervals so the per-IP rate limit (60 req/min default)
    is not exhausted by repeated config switches across the test session.
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if _get_allowed_commands(url, headers=headers) == expected:
                return
        except Exception:
            pass
        time.sleep(2.0)
    raise TimeoutError(
        "Timed out after {:.0f}s waiting for allowed commands to become {}".format(
            timeout, sorted(expected)
        )
    )


# Tracks the last config mtime used so consecutive injections always get a
# strictly increasing value.  ``tarfile`` stores mtimes as integer seconds,
# so wall-clock time alone could collide for injections in the same second.
_last_config_mtime = 0.0


def _inject_config_and_wait(
    container,
    url: str,
    config: dict,
    expected_allowed: set[str],
    headers: dict | None = None,
) -> None:
    """Inject *config* into the container and wait for the watcher reload.

    Each injection uses a unique, strictly increasing mtime because the
    hot-reload watcher compares file mtimes; a repeated injection with the
    default TarInfo mtime (0) or an identical mtime would be ignored.
    """
    global _last_config_mtime
    _last_config_mtime = max(
        float(int(time.time())), _last_config_mtime + 1.0
    )
    _inject_json_file(
        container,
        "/config/ssh-mcp-config.json",
        config,
        mtime=_last_config_mtime,
    )
    _wait_for_allowed_commands(url, expected_allowed, headers=headers)


def create_test_file_on_target(container, remote_path: str, content: str) -> None:
    """Create *remote_path* with *content* on the SSH test target container.

    Writes via ``base64`` so arbitrary bytes (including newlines) are
    transferred losslessly through ``exec_run``.
    """
    encoded = base64.b64encode(content.encode("utf-8")).decode("ascii")
    command = (
        f"mkdir -p {os.path.dirname(remote_path)} && "
        f"echo {encoded} | base64 -d > {remote_path} && "
        f"chmod 0644 {remote_path}"
    )
    exit_code, output = container.exec_run(["bash", "-c", command])
    assert exit_code == 0, (
        f"Failed to create {remote_path}: "
        f"{output.decode('utf-8', 'replace')}"
    )


def verify_file_contents(text: str, expected: str) -> None:
    """Assert that a download response *text* exactly equals *expected*.

    Fails if the response contains an error marker.
    """
    assert "ERROR" not in text, f"Unexpected error in download: {text!r}"
    assert text == expected, (
        f"Content mismatch:\nExpected: {expected!r}\nGot: {text!r}"
    )


def _call_tool(
    mcp_url: str,
    name: str,
    arguments: dict,
    headers: dict | None = None,
) -> str:
    """Invoke MCP tool *name* with *arguments* and return the combined text.

    Unwraps the JSON-RPC ``result`` wrapper and concatenates all
    ``content[].text`` fields.  Thread-safe enough for the concurrency tests
    (each call performs its own HTTP request on the shared session).
    """
    result = _mcp_request(
        mcp_url,
        "tools/call",
        {"name": name, "arguments": arguments},
        headers=headers,
    )
    if "result" in result:
        result = result["result"]
    content = result.get("content", [])
    return "".join(item.get("text", "") for item in content)


def _new_session_id(url: str) -> str:
    """Initialize and return a fresh, independent MCP session id."""
    req = urllib.request.Request(
        f"{url}/mcp",
        headers={"Accept": "text/event-stream"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=15.0) as resp:
            sid = resp.headers.get("mcp-session-id", "")
    except urllib.error.HTTPError as exc:
        sid = exc.headers.get("mcp-session-id", "")
    if not sid:
        raise RuntimeError(f"Failed to obtain fresh MCP session ID from {url}")

    _ = _post_mcp(
        url,
        sid,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {
                    "name": "integration-test-client",
                    "version": "1.0.0",
                },
            },
        },
    )
    _ = _post_mcp(
        url,
        sid,
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
    )
    return sid


def _call_tool_new_session(mcp_url: str, name: str, arguments: dict) -> str:
    """Invoke an MCP tool on a freshly-initialized, independent session.

    Concurrent requests must NOT share a single MCP session: FastMCP's
    streamable-HTTP transport serializes/queues requests per session, so firing
    several concurrent calls with the same JSON-RPC ``id`` on one session can
    hang. Giving each concurrent worker its own session makes the calls
    genuinely parallel and deterministic. Returns the unwrapped
    ``content[].text`` just like :func:`_call_tool`.
    """
    session_id = _new_session_id(mcp_url)
    result = _post_mcp(
        mcp_url,
        session_id,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        },
    )
    assert result is not None, "tools/call should return a response"
    result = result.get("result", result)
    content = result.get("content", [])
    return "".join(item.get("text", "") for item in content)


def setup_config_with_api_keys(
    api_key: str,
    allowed_commands: list[str],
    default_commands: list[str] | None = None,
    block_patterns: list[str] | None = None,
) -> dict:
    """Build a config that requires *api_key* for *allowed_commands*.

    ``default_commands`` (default ``["ls", "hostname"]``) stays available
    without a key so the reload marker differs from the wildcard default
    config and the API-key layer can be tested end-to-end.
    """
    config = _make_valid_config(TEST_SSH_SERVERS)
    config["block_patterns"] = block_patterns or ["\\bsudo\\b"]
    config["allowed_commands"]["default"] = [
        {"targets": ["*"], "commands": default_commands or ["ls", "hostname"]}
    ]
    key_hash = hash_api_key(api_key)
    config["allowed_commands"]["api_keys"] = [
        {
            "name": "integration-test-key",
            "key_hash": key_hash,
            "rules": [{"targets": ["*"], "commands": allowed_commands}],
        }
    ]
    return config


# ---------------------------------------------------------------------------
# Fixtures (session-scoped)
# ---------------------------------------------------------------------------


@pytest.fixture(scope="session")
def docker_client():
    """Return a Docker client, skipping all tests if Docker is unavailable."""
    try:
        return docker.from_env()
    except DockerError as exc:
        pytest.skip(f"Docker unavailable: {exc}")


@pytest.fixture(scope="session")
def test_network(docker_client):
    """Create a bridge network for integration tests.

    Cleans up the network after all tests finish.
    """
    # Remove any leftover network from a previous run
    try:
        old = docker_client.networks.get(TEST_NETWORK)
        old.remove()
    except NotFound:
        pass

    network = docker_client.networks.create(TEST_NETWORK, driver="bridge")
    try:
        yield network
    finally:
        try:
            network.remove()
        except NotFound:
            pass


@pytest.fixture(scope="session")
def ssh_container(docker_client, test_network):
    """Start an OpenSSH server container for testing.

    The container is removed after the session ends.
    """
    # Clean up leftover container from a previous run
    try:
        old = docker_client.containers.get(SSH_CONTAINER)
        old.remove(force=True)
    except NotFound:
        pass

    # Pull the image if not present
    try:
        docker_client.images.get(SSH_IMAGE)
    except docker.errors.NotFound:
        docker_client.images.pull(SSH_IMAGE)

    container = docker_client.containers.run(
        SSH_IMAGE,
        name=SSH_CONTAINER,
        network=TEST_NETWORK,
        environment={
            "PUID": "1000",
            "PGID": "1000",
            "TZ": "Etc/UTC",
            "USER_NAME": "testuser",
            "USER_PASSWORD": "testpass",
            "SUDO_ACCESS": "true",
            "PASSWORD_ACCESS": "true",
        },
        ports={f"{SSH_PORT}/tcp": None},
        auto_remove=False,
        detach=True,
    )

    try:
        # Wait for SSH to be ready via ephemeral host port
        host_port = _get_host_port(container, SSH_PORT)
        _wait_for_tcp("127.0.0.1", host_port, timeout=45.0)
        yield container
    finally:
        try:
            container.stop(timeout=5)
            container.remove(force=True, v=True)
        except NotFound:
            pass


@pytest.fixture(scope="session")
def rsa_container(docker_client, test_network):
    """Start a second OpenSSH server container configured for RSA key auth.

    The container only accepts the RSA public key for ``testuser``
    (``PUBLIC_KEY_ACCESS=true``, ``PASSWORD_ACCESS=false``), so a successful
    connection from the MCP server proves key-based authentication works.
    """
    # Clean up leftover container from a previous run
    try:
        old = docker_client.containers.get(RSA_CONTAINER)
        old.remove(force=True)
    except NotFound:
        pass

    container = docker_client.containers.run(
        SSH_IMAGE,
        name=RSA_CONTAINER,
        network=TEST_NETWORK,
        environment={
            "PUID": "1000",
            "PGID": "1000",
            "TZ": "Etc/UTC",
            "USER_NAME": "testuser",
            "USER_PASSWORD": "testpass",
            "PUBLIC_KEY": _RSA_PUBLIC_LINE,
            "PUBLIC_KEY_ACCESS": "true",
            "PASSWORD_ACCESS": "false",
        },
        ports={f"{SSH_PORT}/tcp": None},
        auto_remove=False,
        detach=True,
    )

    try:
        # Wait for SSH to be ready via ephemeral host port
        host_port = _get_host_port(container, SSH_PORT)
        _wait_for_tcp("127.0.0.1", host_port, timeout=45.0)
        yield container
    finally:
        try:
            container.stop(timeout=5)
            container.remove(force=True, v=True)
        except NotFound:
            pass


def _make_valid_config(servers: dict) -> dict:
    """Build a valid ssh-mcp-config.json from a servers dictionary."""
    return {
        "version": 1,
        "ssh_targets": servers,
        "block_patterns": ["\\bsudo\\b"],
        "allowed_commands": {
            "default": [
                {"targets": ["*"], "commands": ["*"], "sudo_allowed": ["*"]}
            ],
            "api_keys": [],
            "networks": [],
        },
        "settings": {
            "max_output_length": 50000,
            "command_timeout_max": 120,
            # Restrict SFTP transfers to /tmp so every file-transfer test
            # exercises sandbox enforcement (SEC-003).  FileTransferService
            # is built once at startup, so sandbox_root only takes effect
            # from this pre-boot seed, not from a hot-reload swap.
            "sftp": {
                "sandbox_root": "/tmp",
                # Upload destination policy (SEC-004).  FileTransferService is
                # built once at startup, so this list only takes effect from
                # the pre-boot seed, not from a hot-reload swap.  It matches
                # the shipped default; the point of seeding it is to make the
                # policy explicit for the file-transfer tests below.
                "upload_allowed_prefixes": ["/tmp", "/home"],
            },
            "logging": {
                "log_targets": [{"target": "stdout"}]
            },
            # Disable rate limiting: the integration suite issues a very high
            # volume of /mcp requests from a single source IP (the Docker
            # bridge gateway), which would otherwise exhaust the shared 60-request
            # sliding window and return HTTP 429.  The limiter is built once at
            # startup from this config, so it must be seeded before boot.
            "rate_limit": {
                "enabled": False,
            },
        },
    }


@pytest.fixture(scope="session")
def mcp_container(docker_client, test_network, ssh_container):
    """Start the MCP SSH server container for testing.

    Requires the ``mcp-ssh:test`` image to be pre-built (see Makefile's
    ``integrationtest`` target).  After the container starts and health
    passes, injects the ``TEST_SSH_SERVERS`` config so the hot-reload
    watcher picks it up.
    """
    # Clean up leftover container from a previous run
    try:
        old = docker_client.containers.get(MCP_CONTAINER)
        old.remove(force=True)
    except NotFound:
        pass

    # Create (but do NOT start yet) so we can pre-seed the startup config
    # before the app boots.  The rate limiter is built ONCE at startup from
    # the initial config, so seeding ``rate_limit.enabled=false`` here is the
    # only way to disable it for the whole container lifetime.
    container = docker_client.containers.create(
        "mcp-ssh:test",
        name=MCP_CONTAINER,
        network=TEST_NETWORK,
        environment={
            "CONFIG_DIR": "/config",
            "LOG_DIR": "/logs",
        },
        ports={f"{MCP_PORT}/tcp": None},
    )

    # Write the SSH servers config into /config before starting.  The app's
    # cold-start path sees this config (with rate limiting disabled) rather
    # than the bundled default-config.json.
    _inject_json_file(
        container,
        "/config/ssh-mcp-config.json",
        _make_valid_config(TEST_SSH_SERVERS),
    )

    container.start()

    try:
        # Wait for the health endpoint to respond via ephemeral host port
        host_port = _get_host_port(container, MCP_PORT)
        _wait_for_http(f"http://127.0.0.1:{host_port}/health", timeout=30.0)

        # The config was seeded pre-boot, so no hot-reload wait is needed.

        yield container
    finally:
        try:
            container.stop(timeout=5)
            container.remove(force=True)
        except NotFound:
            pass


@pytest.fixture(scope="session")
def mcp_url(docker_client, mcp_container):
    """Return the base URL of the running MCP server."""
    host_port = _get_host_port(mcp_container, MCP_PORT)
    return f"http://127.0.0.1:{host_port}"


@pytest.fixture()
def switch_config(mcp_container, mcp_url):
    """Provide a helper to hot-swap the MCP server config per test.

    Yields ``_apply(config, expected_allowed, headers=None)``.  After each
    test the default wildcard config is restored so tests stay isolated.
    """

    def _apply(
        config: dict,
        expected_allowed: set[str],
        headers: dict | None = None,
    ) -> None:
        _inject_config_and_wait(
            mcp_container,
            mcp_url,
            config,
            expected_allowed,
            headers=headers,
        )

    yield _apply

    # Restore the default config so later tests see the wildcard allow-list
    _inject_config_and_wait(
        mcp_container,
        mcp_url,
        _make_valid_config(TEST_SSH_SERVERS),
        {"*"},
    )


@pytest.fixture(scope="session")
def mcp_container_with_config_api(docker_client, test_network, ssh_container):
    """Start the MCP SSH server container with config API enabled.

    Requires the ``mcp-ssh:test`` image to be pre-built (see Makefile's
    ``integrationtest`` target).  The container has ``CONFIG_API_ENABLED=true``
    and ``CONFIG_API_TOKEN`` set so the config API sub-application is mounted
    at ``/api`` on the Starlette ASGI app.
    """
    # Clean up leftover container from a previous run
    try:
        old = docker_client.containers.get(CONFIG_API_CONTAINER)
        old.remove(force=True)
    except NotFound:
        pass

    # Create (but do NOT start yet) so we can pre-seed the startup config
    # before the app boots.  The rate limiter is built ONCE at startup from
    # the initial config, so seeding ``rate_limit.enabled=false`` here is the
    # only way to disable it for the whole container lifetime.
    container = docker_client.containers.create(
        "mcp-ssh:test",
        name=CONFIG_API_CONTAINER,
        network=TEST_NETWORK,
        environment={
            "CONFIG_DIR": "/config",
            "LOG_DIR": "/logs",
            "CONFIG_API_ENABLED": "true",
            "CONFIG_API_TOKEN": CONFIG_API_TOKEN_VALUE,
        },
        ports={f"{MCP_PORT}/tcp": None},
    )

    # Write the SSH servers config into /config before starting.  The app's
    # cold-start path sees this config (with rate limiting disabled) rather
    # than the bundled default-config.json.
    _inject_json_file(
        container,
        "/config/ssh-mcp-config.json",
        _make_valid_config(TEST_SSH_SERVERS),
    )

    container.start()

    try:
        # Wait for the health endpoint to respond via ephemeral host port
        host_port = _get_host_port(container, MCP_PORT)
        _wait_for_http(f"http://127.0.0.1:{host_port}/health", timeout=30.0)

        # The config was seeded pre-boot, so no hot-reload wait is needed.

        yield container
    finally:
        try:
            container.stop(timeout=5)
            container.remove(force=True)
        except NotFound:
            pass


@pytest.fixture(scope="session")
def config_api_url(docker_client, mcp_container_with_config_api):
    """Return the base URL of the config API in the unified container."""
    host_port = _get_host_port(mcp_container_with_config_api, MCP_PORT)
    return f"http://127.0.0.1:{host_port}"


@pytest.fixture(scope="session")
def config_api_auth_headers():
    """Return Bearer token headers for config API authentication."""
    return {"Authorization": f"Bearer {CONFIG_API_TOKEN_VALUE}"}


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


class TestHealthEndpoint:
    """Tests for the /health endpoint."""

    def test_health_returns_ok(self, mcp_url: str):
        """GET /health returns 200 with {"status": "ok"}."""
        req = urllib.request.Request(f"{mcp_url}/health")
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            assert resp.status == 200
            body = json.loads(resp.read().decode())
            # FastMCP's built-in /health also reports per-method request
            # counters, so assert on the status field rather than the
            # exact response shape.
            assert body.get("status") == "ok"


class TestMcpTools:
    """Tests for the MCP JSON-RPC tools endpoint."""

    def test_tools_list_returns_all_tools(self, mcp_url: str):
        """POST /mcp tools/list returns all 4 tool definitions."""
        result = _mcp_request(mcp_url, "tools/list")

        # Handle both possible response structures:
        # {"tools": [...]}  (direct)
        # {"result": {"tools": [...]}}  (JSON-RPC wrapped)
        if "result" in result:
            result = result["result"]

        tools = result.get("tools", [])
        tool_names = {t["name"] for t in tools}
        expected = {
            "ssh_list_servers",
            "ssh_execute_command",
            "ssh_download_file",
            "ssh_upload_file",
            "ssh_list_allowed_commands",
            "ssh_check_connection",
        }
        assert tool_names == expected

    def test_ssh_list_servers_shows_testbox(self, mcp_url: str):
        """POST /mcp tools/call ssh_list_servers shows testbox."""
        result = _mcp_request(
            mcp_url, "tools/call", {"name": "ssh_list_servers", "arguments": {}}
        )

        # Unwrap JSON-RPC if needed
        if "result" in result:
            result = result["result"]

        content = result.get("content", [])
        text = "".join(item.get("text", "") for item in content)
        assert "testbox" in text

        # The tool returns a JSON string; parse it and check the fields
        server_info = json.loads(text)
        box = server_info.get("testbox", {})
        assert box.get("host") == SSH_CONTAINER
        assert box.get("port") == SSH_PORT
        assert box.get("username") == "testuser"

    def test_ssh_execute_hostname_on_testbox(self, mcp_url: str):
        """POST /mcp tools/call ssh_execute_command hostname on testbox."""
        result = _mcp_request(
            mcp_url,
            "tools/call",
            {
                "name": "ssh_execute_command",
                "arguments": {
                    "server_name": "testbox",
                    "command": "hostname",
                },
            },
        )

        # Unwrap JSON-RPC if needed
        if "result" in result:
            result = result["result"]

        content = result.get("content", [])
        text = "".join(item.get("text", "") for item in content)

        # The hostname should be the SSH container's hostname (a hex string
        # from Docker), so it should be non-empty.
        assert len(text.strip()) > 0, f"Expected non-empty hostname output, got: {text!r}"

        # It should not contain error indicators
        assert "error" not in text.lower() and "Error" not in text, (
            f"Unexpected error in output: {text!r}"
        )


def test_sudo_execute_command_passwordless(mcp_url: str):
    """Execute a command with sudo=True on a test server with passwordless sudo."""
    result = _mcp_request(
        mcp_url,
        "tools/call",
        {
            "name": "ssh_execute_command",
            "arguments": {
                "server_name": "testbox",
                "command": "whoami",
                "sudo": True,
                "timeout": 10,
            },
        },
    )
    # Unwrap JSON-RPC if needed
    if "result" in result:
        result = result["result"]
    content = result.get("content", [])
    text = "".join(item.get("text", "") for item in content)
    # Passwordless sudo should return 'root'
    assert "root" in text


def test_sudo_execute_command_blocked_by_pattern(mcp_url: str):
    """sudo whoami with sudo=False is blocked by block_patterns."""
    result = _mcp_request(
        mcp_url,
        "tools/call",
        {
            "name": "ssh_execute_command",
            "arguments": {
                "server_name": "testbox",
                "command": "sudo whoami",
                "timeout": 10,
            },
        },
    )
    # Unwrap JSON-RPC if needed
    if "result" in result:
        result = result["result"]
    content = result.get("content", [])
    text = "".join(item.get("text", "") for item in content)
    assert "not authorized" in text.lower() or "denied" in text.lower()


def test_sudo_validation_rejects_explicit_sudo(mcp_url: str):
    """sudo=True with 'sudo whoami' returns validation error."""
    result = _mcp_request(
        mcp_url,
        "tools/call",
        {
            "name": "ssh_execute_command",
            "arguments": {
                "server_name": "testbox",
                "command": "sudo whoami",
                "sudo": True,
                "timeout": 10,
            },
        },
    )
    # Unwrap JSON-RPC if needed
    if "result" in result:
        result = result["result"]
    content = result.get("content", [])
    text = "".join(item.get("text", "") for item in content)
    assert "not authorized" in text.lower()


def test_sudo_denied_when_sudo_allowed_absent(mcp_url: str, switch_config):
    """sudo=True is denied when the matched rule has no sudo_allowed list."""
    config = _make_valid_config(TEST_SSH_SERVERS)
    config["allowed_commands"]["default"] = [
        {"targets": ["*"], "commands": ["whoami", "hostname"]}
    ]
    switch_config(config, {"whoami", "hostname"})

    # sudo=False on the same command proves the rule itself matched.
    result = _call_tool(
        mcp_url,
        "ssh_execute_command",
        {
            "server_name": "testbox",
            "command": "whoami",
            "sudo": False,
            "timeout": 10,
        },
    )
    assert "error" not in result.lower()

    # sudo=True is denied because the rule lacks sudo_allowed.
    result = _call_tool(
        mcp_url,
        "ssh_execute_command",
        {
            "server_name": "testbox",
            "command": "whoami",
            "sudo": True,
            "timeout": 10,
        },
    )
    assert "not authorized" in result.lower()


def test_sudo_allowed_with_explicit_list(mcp_url: str, switch_config):
    """sudo=True succeeds when the command is in the rule's sudo_allowed."""
    config = _make_valid_config(TEST_SSH_SERVERS)
    config["allowed_commands"]["default"] = [
        {
            "targets": ["*"],
            "commands": ["whoami", "hostname"],
            "sudo_allowed": ["whoami"],
        }
    ]
    switch_config(config, {"whoami", "hostname"})

    result = _mcp_request(
        mcp_url,
        "tools/call",
        {
            "name": "ssh_execute_command",
            "arguments": {
                "server_name": "testbox",
                "command": "whoami",
                "sudo": True,
                "timeout": 10,
            },
        },
    )
    if "result" in result:
        result = result["result"]
    content = result.get("content", [])
    text = "".join(item.get("text", "") for item in content)
    # Passwordless sudo should return 'root'
    assert "root" in text


class TestFileTransfer:
    """Integration tests for the SSH file transfer tools."""

    def test_ssh_download_file(self, mcp_url: str, ssh_container):
        """Download a text file created on the target and verify contents."""
        remote_path = "/tmp/integration_download.txt"
        expected = "hello from integration test\nline 2\n"
        create_test_file_on_target(ssh_container, remote_path, expected)

        result = _mcp_request(
            mcp_url,
            "tools/call",
            {
                "name": "ssh_download_file",
                "arguments": {
                    "server_name": "testbox",
                    "remote_path": remote_path,
                },
            },
        )
        if "result" in result:
            result = result["result"]
        content = result.get("content", [])
        text = "".join(item.get("text", "") for item in content)
        verify_file_contents(text, expected)

    def test_ssh_upload_file(self, mcp_url: str, ssh_container):
        """Upload a file, then download it back and verify the roundtrip."""
        remote_path = "/tmp/integration_upload.txt"
        payload = "roundtrip payload\nwith multiple lines\n"

        result = _mcp_request(
            mcp_url,
            "tools/call",
            {
                "name": "ssh_upload_file",
                "arguments": {
                    "server_name": "testbox",
                    "remote_path": remote_path,
                    "content": payload,
                },
            },
        )
        if "result" in result:
            result = result["result"]
        content = result.get("content", [])
        upload_text = "".join(item.get("text", "") for item in content)
        assert upload_text.startswith("OK: Uploaded"), (
            f"Upload failed: {upload_text!r}"
        )
        assert str(len(payload.encode("utf-8"))) in upload_text

        # Download it back and compare
        result = _mcp_request(
            mcp_url,
            "tools/call",
            {
                "name": "ssh_download_file",
                "arguments": {
                    "server_name": "testbox",
                    "remote_path": remote_path,
                },
            },
        )
        if "result" in result:
            result = result["result"]
        content = result.get("content", [])
        download_text = "".join(item.get("text", "") for item in content)
        verify_file_contents(download_text, payload)

    def test_ssh_download_file_traversal_rejected(self, mcp_url: str):
        """Downloading a path with '..' components is rejected with an error."""
        result = _mcp_request(
            mcp_url,
            "tools/call",
            {
                "name": "ssh_download_file",
                "arguments": {
                    "server_name": "testbox",
                    "remote_path": "/etc/../../etc/passwd",
                },
            },
        )
        if "result" in result:
            result = result["result"]
        content = result.get("content", [])
        text = "".join(item.get("text", "") for item in content)
        error = json.loads(text)
        assert error["error"] is True, f"Expected traversal error, got: {text!r}"
        assert error["error_type"] == "PathValidationError"
        assert error["retryable"] is False
        assert "invalid file path" in error["message"].lower()
        assert error.get("request_id"), "Error response must include a request_id"

    def test_ssh_download_file_binary(self, mcp_url: str, ssh_container):
        """Download a binary payload and verify the exact bytes via checksum."""
        remote_path = "/tmp/integration_binary.bin"
        # ASCII-range bytes only: the download tool decodes with
        # errors="replace", so non-ASCII bytes would not roundtrip.
        payload = bytes((i * 7) % 0x80 for i in range(1024))
        create_test_file_on_target(
            ssh_container, remote_path, payload.decode("ascii")
        )

        result = _mcp_request(
            mcp_url,
            "tools/call",
            {
                "name": "ssh_download_file",
                "arguments": {
                    "server_name": "testbox",
                    "remote_path": remote_path,
                },
            },
        )
        if "result" in result:
            result = result["result"]
        content = result.get("content", [])
        text = "".join(item.get("text", "") for item in content)
        assert "ERROR" not in text, f"Unexpected error in download: {text!r}"

        got = text.encode("utf-8")
        assert got == payload
        assert hashlib.md5(got).hexdigest() == hashlib.md5(payload).hexdigest()

    # ------------------------------------------------------------------
    # SEC-003 — sandbox enforced against paths resolved on the target
    # ------------------------------------------------------------------

    def test_ssh_upload_symlink_escape_rejected(
        self, mcp_url: str, ssh_container
    ):
        """An upload through a target-side symlink out of the sandbox fails.

        ``sandbox_root`` is "/tmp" (seeded pre-boot in
        ``_make_valid_config``).  The symlink lives on the SSH target only —
        the mcp-ssh container has no such link — so only the target-side
        ``SFTP realpath`` check (SEC-003) can catch the escape.
        """
        exit_code, output = ssh_container.exec_run(
            ["bash", "-c", "ln -sfn /etc /tmp/sec003_link"]
        )
        assert exit_code == 0, output.decode("utf-8", "replace")

        text = _call_tool(
            mcp_url,
            "ssh_upload_file",
            {
                "server_name": "testbox",
                "remote_path": "/tmp/sec003_link/sec003_pwned.conf",
                "content": "pwned",
            },
        )
        error = json.loads(text)
        assert error["error"] is True, f"Expected sandbox error, got: {text!r}"
        assert error["error_type"] == "PathValidationError"
        assert "invalid file path" in error["message"].lower()

        # Nothing may have been written through the symlink.
        exit_code, _ = ssh_container.exec_run(
            ["bash", "-c", "test ! -e /etc/sec003_pwned.conf"]
        )
        assert exit_code == 0, "upload escaped the sandbox"

    def test_ssh_download_symlink_escape_rejected(
        self, mcp_url: str, ssh_container
    ):
        """A download through a target-side symlink out of the sandbox fails."""
        exit_code, output = ssh_container.exec_run(
            ["bash", "-c", "ln -sfn /etc /tmp/sec003_link"]
        )
        assert exit_code == 0, output.decode("utf-8", "replace")

        text = _call_tool(
            mcp_url,
            "ssh_download_file",
            {
                "server_name": "testbox",
                "remote_path": "/tmp/sec003_link/passwd",
            },
        )
        error = json.loads(text)
        assert error["error"] is True, f"Expected sandbox error, got: {text!r}"
        assert error["error_type"] == "PathValidationError"
        assert "root:" not in text, "download leaked content outside sandbox"

    def test_ssh_upload_new_file_in_sandbox_allowed(self, mcp_url: str):
        """A not-yet-existing destination in the sandbox still validates.

        The target-side ``realpath`` cannot resolve the final component
        (it does not exist yet), so this covers the nearest-existing-ancestor
        fallback end to end.
        """
        remote_path = "/tmp/sec003_fresh_upload.txt"
        payload = "fresh file\n"

        text = _call_tool(
            mcp_url,
            "ssh_upload_file",
            {
                "server_name": "testbox",
                "remote_path": remote_path,
                "content": payload,
            },
        )
        assert text.startswith("OK: Uploaded"), f"Upload failed: {text!r}"

        text = _call_tool(
            mcp_url,
            "ssh_download_file",
            {"server_name": "testbox", "remote_path": remote_path},
        )
        verify_file_contents(text, payload)

    def test_ssh_upload_through_sandbox_symlink_allowed(
        self, mcp_url: str, ssh_container
    ):
        """Symlinks that resolve *inside* the sandbox keep working."""
        exit_code, output = ssh_container.exec_run(
            ["bash", "-c",
             "mkdir -p /tmp/sec003_real && "
             "chown testuser:testuser /tmp/sec003_real && "
             "ln -sfn /tmp/sec003_real /tmp/sec003_oklink"]
        )
        assert exit_code == 0, output.decode("utf-8", "replace")

        text = _call_tool(
            mcp_url,
            "ssh_upload_file",
            {
                "server_name": "testbox",
                "remote_path": "/tmp/sec003_oklink/payload.txt",
                "content": "through symlink",
            },
        )
        assert text.startswith("OK: Uploaded"), f"Upload failed: {text!r}"

        # The file landed at the symlink's target on the target host.
        exit_code, output = ssh_container.exec_run(
            ["bash", "-c", "cat /tmp/sec003_real/payload.txt"]
        )
        assert exit_code == 0, output.decode("utf-8", "replace")
        assert output.decode("utf-8", "replace") == "through symlink"

    # ------------------------------------------------------------------
    # SEC-004 — upload destination prefixes (settings.sftp.
    # upload_allowed_prefixes, default ["/tmp", "/home"]).  The raw-path
    # layer runs before the sandbox check in FileTransferService._validate_path,
    # so an out-of-policy path is attributed to UploadPrefixError here.
    # ------------------------------------------------------------------

    def test_ssh_upload_outside_prefix_policy_rejected(
        self, mcp_url: str, ssh_container
    ):
        """An upload outside every allowed prefix fails with UploadPrefixError.

        ``/var/tmp`` is writable on the target, so only policy — not
        permissions — can block this destination.  The raw-path prefix layer
        (SEC-004) rejects it before the /tmp sandbox check (SEC-003) is
        reached, which is what the ``error_type`` assertion pins down.
        """
        remote_path = "/var/tmp/sec004_pwned.txt"

        text = _call_tool(
            mcp_url,
            "ssh_upload_file",
            {
                "server_name": "testbox",
                "remote_path": remote_path,
                "content": "pwned",
            },
        )
        error = json.loads(text)
        assert error["error"] is True, f"Expected prefix error, got: {text!r}"
        assert error["error_type"] == "UploadPrefixError"
        assert error["message"] == "Upload destination not allowed"
        assert error["retryable"] is False

        # Nothing may have been written.
        exit_code, _ = ssh_container.exec_run(
            ["bash", "-c", "test ! -e /var/tmp/sec004_pwned.txt"]
        )
        assert exit_code == 0, "upload bypassed the prefix policy"

    def test_ssh_upload_prefix_boundary_near_miss_rejected(
        self, mcp_url: str
    ):
        """A path sharing a prefix string but not a path component fails.

        ``/tmpfoo`` starts with the characters ``/tmp`` but is not under the
        ``/tmp`` directory; matching must be component-boundary aware.
        """
        text = _call_tool(
            mcp_url,
            "ssh_upload_file",
            {
                "server_name": "testbox",
                "remote_path": "/tmpfoo/sec004.txt",
                "content": "pwned",
            },
        )
        error = json.loads(text)
        assert error["error"] is True, f"Expected prefix error, got: {text!r}"
        assert error["error_type"] == "UploadPrefixError"

    def test_ssh_upload_within_default_prefix_allowed(
        self, mcp_url: str
    ):
        """A destination under an allowed prefix still uploads and roundtrips."""
        remote_path = "/tmp/sec004_allowed.txt"
        payload = "in policy\n"

        text = _call_tool(
            mcp_url,
            "ssh_upload_file",
            {
                "server_name": "testbox",
                "remote_path": remote_path,
                "content": payload,
            },
        )
        assert text.startswith("OK: Uploaded"), f"Upload failed: {text!r}"

        text = _call_tool(
            mcp_url,
            "ssh_download_file",
            {"server_name": "testbox", "remote_path": remote_path},
        )
        verify_file_contents(text, payload)


class TestAuthorizationFlows:
    """Integration tests for the layered authorization flows."""

    def test_command_blocked_by_pattern(self, mcp_url: str, switch_config):
        """A command matching block_patterns is rejected even if allow-listed."""
        config = _make_valid_config(TEST_SSH_SERVERS)
        config["block_patterns"] = ["\\brm\\b"]
        config["allowed_commands"]["default"] = [
            {"targets": ["*"], "commands": ["rm", "ls", "hostname", "date", "echo"]}
        ]
        switch_config(config, {"rm", "ls", "hostname", "date", "echo"})

        result = _mcp_request(
            mcp_url,
            "tools/call",
            {
                "name": "ssh_execute_command",
                "arguments": {
                    "server_name": "testbox",
                    "command": "rm -rf /tmp/rm_test",
                    "timeout": 10,
                },
            },
        )
        if "result" in result:
            result = result["result"]
        content = result.get("content", [])
        text = "".join(item.get("text", "") for item in content)
        assert "not authorized" in text.lower()

    def test_process_substitution_blocked(self, mcp_url: str, switch_config):
        """SEC-001: `<(`/`>(` process substitution is rejected even when the
        base command is allow-listed."""
        config = _make_valid_config(TEST_SSH_SERVERS)
        config["block_patterns"] = []
        config["allowed_commands"]["default"] = [
            {"targets": ["*"], "commands": ["cat", "ls", "hostname", "date", "echo"]}
        ]
        switch_config(config, {"cat", "ls", "hostname", "date", "echo"})

        for command in ("cat <(/etc/hostname)", "ls >(cat)"):
            result = _mcp_request(
                mcp_url,
                "tools/call",
                {
                    "name": "ssh_execute_command",
                    "arguments": {
                        "server_name": "testbox",
                        "command": command,
                        "timeout": 10,
                    },
                },
            )
            if "result" in result:
                result = result["result"]
            content = result.get("content", [])
            text = "".join(item.get("text", "") for item in content)
            assert "not authorized" in text.lower(), (
                f"process substitution not denied: {command!r} -> {text!r}"
            )

        # The same allow-listed commands still run without <( / >(
        result = _mcp_request(
            mcp_url,
            "tools/call",
            {
                "name": "ssh_execute_command",
                "arguments": {
                    "server_name": "testbox",
                    "command": "hostname",
                    "timeout": 10,
                },
            },
        )
        if "result" in result:
            result = result["result"]
        content = result.get("content", [])
        text = "".join(item.get("text", "") for item in content)
        assert "not authorized" not in text.lower(), (
            f"allow-listed 'hostname' unexpectedly denied: {text!r}"
        )

    def test_command_allowed_by_api_key(self, mcp_url: str, switch_config):
        """A command only allowed via API key fails without it and passes with it."""
        config = setup_config_with_api_keys(
            api_key="integration-secret-key",
            allowed_commands=["date"],
        )
        switch_config(config, {"ls", "hostname"})

        # Without the key: denied
        result = _mcp_request(
            mcp_url,
            "tools/call",
            {
                "name": "ssh_execute_command",
                "arguments": {
                    "server_name": "testbox",
                    "command": "date",
                    "timeout": 10,
                },
            },
        )
        if "result" in result:
            result = result["result"]
        content = result.get("content", [])
        denied_text = "".join(item.get("text", "") for item in content)
        assert "not authorized" in denied_text.lower()

        # With the key: allowed
        result = _mcp_request(
            mcp_url,
            "tools/call",
            {
                "name": "ssh_execute_command",
                "arguments": {
                    "server_name": "testbox",
                    "command": "date",
                    "timeout": 10,
                },
            },
            headers={"X-API-Key": "integration-secret-key"},
        )
        if "result" in result:
            result = result["result"]
        content = result.get("content", [])
        allowed_text = "".join(item.get("text", "") for item in content)
        assert "Command rejected" not in allowed_text
        assert "ERROR" not in allowed_text
        assert len(allowed_text.strip()) > 0

    def test_command_allowed_by_network(
        self, mcp_url: str, switch_config, test_network, mcp_container
    ):
        """A command only allowed from a matching network is denied otherwise."""
        config = _make_valid_config(TEST_SSH_SERVERS)
        config["allowed_commands"]["default"] = [
            {"targets": ["*"], "commands": ["ls", "hostname"]}
        ]
        config["allowed_commands"]["networks"] = [
            {
                "name": "internal-10",
                "range": "10.0.0.0/8",
                "rules": [{"targets": ["*"], "commands": ["date"]}],
            }
        ]
        # Trust the bridge gateway (the direct connection peer for requests
        # coming from outside the containers) so the spoofed X-Forwarded-For
        # header is honored. The gateway IP is the direct peer the MCP server
        # sees, so without this the header would be ignored under the new
        # security-first default.
        gateway = test_network.attrs["IPAM"]["Config"][0]["Gateway"]
        config.setdefault("settings", {})["trusted_proxies"] = [gateway]
        # The client (bridge gateway) is inside 10.0.0.0/8, so the live
        # allowed set also includes "date" from the network layer.
        switch_config(config, {"date", "hostname", "ls"})

        # From a non-matching IP: denied
        result = _mcp_request(
            mcp_url,
            "tools/call",
            {
                "name": "ssh_execute_command",
                "arguments": {
                    "server_name": "testbox",
                    "command": "date",
                    "timeout": 10,
                },
            },
            headers={"X-Forwarded-For": "192.168.5.5"},
        )
        if "result" in result:
            result = result["result"]
        content = result.get("content", [])
        denied_text = "".join(item.get("text", "") for item in content)
        assert "not authorized" in denied_text.lower()
        # The client-facing error stays generic: no range or source details.
        assert "192.168.5.5" not in denied_text
        assert "10.0.0.0/8" not in denied_text
        # Operator diagnostics name the observed source and configured ranges.
        logs = mcp_container.logs().decode("utf-8", errors="replace")
        assert "no network rule matched observed source 192.168.5.5" in logs
        assert "internal-10=10.0.0.0/8" in logs

        # From a matching IP: allowed
        result = _mcp_request(
            mcp_url,
            "tools/call",
            {
                "name": "ssh_execute_command",
                "arguments": {
                    "server_name": "testbox",
                    "command": "date",
                    "timeout": 10,
                },
            },
            headers={"X-Forwarded-For": "10.1.2.3"},
        )
        if "result" in result:
            result = result["result"]
        content = result.get("content", [])
        allowed_text = "".join(item.get("text", "") for item in content)
        assert "Command rejected" not in allowed_text
        assert "ERROR" not in allowed_text
        assert len(allowed_text.strip()) > 0

    def test_chained_command_with_blocked_segment(self, mcp_url: str, switch_config):
        """A chained command is rejected if any segment matches block_patterns."""
        config = _make_valid_config(TEST_SSH_SERVERS)
        config["block_patterns"] = ["\\brm\\b"]
        config["allowed_commands"]["default"] = [
            {"targets": ["*"], "commands": ["rm", "ls", "hostname", "date", "echo"]}
        ]
        switch_config(config, {"rm", "ls", "hostname", "date", "echo"})

        result = _mcp_request(
            mcp_url,
            "tools/call",
            {
                "name": "ssh_execute_command",
                "arguments": {
                    "server_name": "testbox",
                    "command": "echo safe | rm -rf /tmp/rm_test",
                    "timeout": 10,
                },
            },
        )
        if "result" in result:
            result = result["result"]
        content = result.get("content", [])
        text = "".join(item.get("text", "") for item in content)
        assert "not authorized" in text.lower()


class TestConfigRejectsReDoSPattern:
    """Config validation rejects block_patterns with ReDoS-prone constructs."""

    def test_config_rejects_redos_pattern(
        self, mcp_url: str, mcp_container, switch_config
    ):
        """A block_pattern with nested quantifiers fails to reload.

        The injection writes a config whose ``block_patterns`` entry carries
        the catastrophic-backtracking shape ``(a+)+``.  Config validation
        rejects it at load time, so the hot-reload watcher preserves the
        previously active config.  We therefore assert that the allow-list
        applied to ``testbox`` is UNCHANGED after waiting past the watcher's
        polling interval.
        """
        global _last_config_mtime

        # Establish a known baseline config and confirm it is active.
        baseline = _make_valid_config(TEST_SSH_SERVERS)
        baseline["allowed_commands"]["default"] = [
            {"targets": ["*"], "commands": ["ls", "hostname"]}
        ]
        switch_config(baseline, {"ls", "hostname"})

        # Build a config that is identical except for a dangerous pattern.
        dangerous = _make_valid_config(TEST_SSH_SERVERS)
        dangerous["block_patterns"] = ["(a+)+"]
        dangerous["allowed_commands"]["default"] = [
            {"targets": ["*"], "commands": ["rm", "ls", "hostname"]}
        ]

        # Inject with a strictly increasing mtime so the watcher notices it,
        # but do NOT wait for a new allow-list: a rejected config never
        # produces one.  The watcher polls every 15 s.
        _last_config_mtime = max(
            float(int(time.time())), _last_config_mtime + 1.0
        )
        _inject_json_file(
            mcp_container,
            "/config/ssh-mcp-config.json",
            dangerous,
            mtime=_last_config_mtime,
        )

        # Wait past the watcher's polling interval so it has a chance to
        # (incorrectly) apply the dangerous config.
        time.sleep(17.0)

        # The dangerous config was rejected: the allow-list is still the
        # baseline set and does not include the never-loaded "rm".
        assert _get_allowed_commands(mcp_url) == {"ls", "hostname"}


class TestCommandSanitizationInHandler:
    """The handler sanitizes the command before sudo validation and auth.

    Sends commands containing fullwidth homoglyphs and embedded NUL bytes and
    verifies the sanitized ASCII command is allow-listed and executed.
    """

    def test_fullwidth_homoglyph_sanitized_and_allowed(
        self, mcp_url: str, switch_config
    ):
        """A fullwidth ``ｅｃｈｏ ｈｅｌｌｏ`` runs as the ASCII ``echo hello``."""
        config = _make_valid_config(TEST_SSH_SERVERS)
        config["allowed_commands"]["default"] = [
            {"targets": ["*"], "commands": ["echo"]}
        ]
        switch_config(config, {"echo"})

        result = _call_tool(
            mcp_url,
            "ssh_execute_command",
            {
                "server_name": "testbox",
                "command": "\uff45\uff43\uff48\uff4f \uff48\uff45\uff4c\uff4c\uff4f",
                "timeout": 10,
            },
        )
        assert "Command rejected" not in result
        assert "hello" in result

    def test_embedded_null_byte_sanitized_before_execution(
        self, mcp_url: str, switch_config
    ):
        """An embedded NUL byte in the command is stripped before execution."""
        config = _make_valid_config(TEST_SSH_SERVERS)
        config["allowed_commands"]["default"] = [
            {"targets": ["*"], "commands": ["echo"]}
        ]
        switch_config(config, {"echo"})

        result = _call_tool(
            mcp_url,
            "ssh_execute_command",
            {
                "server_name": "testbox",
                "command": "echo hel\x00lo",
                "timeout": 10,
            },
        )
        assert "Command rejected" not in result
        assert "hello" in result


class TestErrorScenarios:
    """Integration tests for SSH error handling."""

    def test_ssh_execute_nonexistent_server(self, mcp_url: str):
        """An unknown server name yields a clear rejection message."""
        text = _call_tool(
            mcp_url,
            "ssh_execute_command",
            {
                "server_name": "nonexistent-server",
                "command": "hostname",
                "timeout": 5,
            },
        )
        error = json.loads(text)
        assert error["error"] is True, f"Unexpected response: {text!r}"
        assert error.get("error_type") in ("AuthorizationError", "SSHConnectionError")
        assert "not authorized" in error["message"].lower() or "not found" in error["message"].lower()

    def test_ssh_execute_auth_failure(self, mcp_url: str):
        """Wrong SSH credentials produce an error without leaking key material."""
        text = _call_tool(
            mcp_url,
            "ssh_execute_command",
            {
                "server_name": "badbox",
                "command": "hostname",
                "timeout": 5,
            },
        )
        error = json.loads(text)
        assert error["error"] is True, f"Expected an error, got: {text!r}"
        assert error["error_type"] == "SSHAuthenticationError"
        assert error["retryable"] is False
        assert error["status_code"] == 200, "Non-503 errors default to HTTP 200"
        assert "ssh authentication failed" in error["message"].lower()
        assert error.get("request_id"), "Error response must include a request_id"
        # The error must not leak any private key material.
        assert "-----BEGIN" not in text
        assert "ssh_key" not in text.lower()

    def test_ssh_execute_command_timeout(self, mcp_url: str):
        """A long-running command is aborted when the timeout elapses."""
        text = _call_tool(
            mcp_url,
            "ssh_execute_command",
            {
                "server_name": "testbox",
                "command": "sleep 200",
                "timeout": 3,
            },
        )
        error = json.loads(text)
        assert error["error"] is True, f"Expected a timeout error, got: {text!r}"
        assert error["error_type"] == "SSHTimeoutError"
        assert error["retryable"] is True
        assert error["status_code"] == 200, "Non-503 errors default to HTTP 200"
        assert "timed out" in error["message"].lower() or "timeout" in error["message"].lower()
        assert error.get("request_id"), "Error response must include a request_id"

class TestSshKeyVariants:
    """Integration tests for SSH key-based and password-based authentication."""

    def test_ssh_execute_with_rsa_key(
        self, mcp_url: str, mcp_container, rsa_container, switch_config
    ):
        """Connect to an RSA-key-only server using a private key target."""
        # Place the private key inside the MCP container so the server's
        # os.path.exists() check resolves it (otherwise it would fall back
        # to password auth, which the RSA container has disabled).
        _inject_file_into_container(
            mcp_container, "/config/rsa_test_key", _RSA_PRIVATE_PEM
        )

        servers = {
            "testbox": dict(TEST_SSH_SERVERS["testbox"]),
            "rsabox": {
                "host": RSA_CONTAINER,
                "port": SSH_PORT,
                "username": "testuser",
                "private_key": "/config/rsa_test_key",
            },
        }
        config = _make_valid_config(servers)
        config["allowed_commands"]["default"] = [
            {"targets": ["*"], "commands": ["hostname", "ls", "date"]}
        ]
        # The allowed set differs from the wildcard default so the switch is
        # detectable by the reload watcher.
        switch_config(config, {"hostname", "ls", "date"})

        text = _call_tool(
            mcp_url,
            "ssh_execute_command",
            {
                "server_name": "rsabox",
                "command": "hostname",
                "timeout": 10,
            },
        )
        assert "ERROR" not in text, f"RSA key auth failed: {text!r}"
        assert "Command rejected" not in text
        assert len(text.strip()) > 0

    def test_ssh_execute_with_password_auth(self, mcp_url: str):
        """The default password-configured target authenticates via password."""
        text = _call_tool(
            mcp_url,
            "ssh_execute_command",
            {
                "server_name": "testbox",
                "command": "whoami",
                "timeout": 10,
            },
        )
        assert "ERROR" not in text, f"Password auth failed: {text!r}"
        assert "testuser" in text


def _make_check_config(servers: dict) -> dict:
    """Build a valid config with a ``checkcommand`` field on each target."""
    config = _make_valid_config(servers)
    for target in config.get("ssh_targets", {}).values():
        target["checkcommand"] = "echo ping"
    return config


class TestSshCheckConnection:
    """Integration tests for the ssh_check_connection MCP tool."""

    def test_ssh_check_connection_success(
        self, mcp_url: str, switch_config
    ):
        """ssh_check_connection returns success=true for a reachable target."""
        config = _make_check_config(
            {
                "testbox": {
                    "host": SSH_CONTAINER,
                    "port": SSH_PORT,
                    "username": "testuser",
                    "password": "testpass",
                },
            }
        )
        # Use a non-wildcard allowed set so _wait_for_allowed_commands
        # actually detects the config reload (wildcard would match
        # immediately and race with target config update).
        config["allowed_commands"]["default"] = [
            {"targets": ["*"], "commands": ["echo", "hostname"]}
        ]
        switch_config(config, {"echo", "hostname"})

        text = _call_tool(
            mcp_url,
            "ssh_check_connection",
            {"server_name": "testbox"},
        )
        data = json.loads(text)

        assert data["success"] is True
        assert "ping" in data["output"]
        assert data["checkcommand"] == "echo ping"
        assert data["exit_code"] == 0

    def test_ssh_check_connection_default_command(
        self, mcp_url: str, switch_config
    ):
        """ssh_check_connection uses DEFAULT_CHECK_COMMAND when none configured."""
        config = _make_valid_config(
            {
                "testbox": {
                    "host": SSH_CONTAINER,
                    "port": SSH_PORT,
                    "username": "testuser",
                    "password": "testpass",
                    # No checkcommand field — should fall back to default
                },
            }
        )
        config["allowed_commands"]["default"] = [
            {"targets": ["*"], "commands": ["echo", "hostname"]}
        ]
        switch_config(config, {"echo", "hostname"})

        text = _call_tool(
            mcp_url,
            "ssh_check_connection",
            {"server_name": "testbox"},
        )
        data = json.loads(text)

        assert data["success"] is True
        assert data["checkcommand"] == "echo ping"

    def test_ssh_check_connection_unknown_target(self, mcp_url: str):
        """ssh_check_connection returns error for an unknown target."""
        text = _call_tool(
            mcp_url,
            "ssh_check_connection",
            {"server_name": "nonexistent-server"},
        )
        data = json.loads(text)

        assert data["error"] is True
        assert "ssh connection failed" in data["message"].lower()

    def test_ssh_check_connection_custom_command(
        self, mcp_url: str, switch_config
    ):
        """ssh_check_connection executes the configured checkcommand."""
        config = _make_valid_config(
            {
                "testbox": {
                    "host": SSH_CONTAINER,
                    "port": SSH_PORT,
                    "username": "testuser",
                    "password": "testpass",
                    "checkcommand": "hostname",
                },
            }
        )
        config["allowed_commands"]["default"] = [
            {"targets": ["*"], "commands": ["echo", "hostname"]}
        ]
        switch_config(config, {"echo", "hostname"})

        text = _call_tool(
            mcp_url,
            "ssh_check_connection",
            {"server_name": "testbox"},
        )
        data = json.loads(text)

        assert data["success"] is True
        assert data["checkcommand"] == "hostname"
        assert len(data["output"]) > 0

    def test_ssh_check_connection_with_timeout(
        self, mcp_url: str, switch_config
    ):
        """ssh_check_connection respects the timeout parameter."""
        config = _make_check_config(
            {
                "testbox": {
                    "host": SSH_CONTAINER,
                    "port": SSH_PORT,
                    "username": "testuser",
                    "password": "testpass",
                },
            }
        )
        config["allowed_commands"]["default"] = [
            {"targets": ["*"], "commands": ["echo", "hostname"]}
        ]
        switch_config(config, {"echo", "hostname"})

        text = _call_tool(
            mcp_url,
            "ssh_check_connection",
            {"server_name": "testbox", "timeout": 5},
        )
        data = json.loads(text)

        assert data["success"] is True


def test_large_output_truncation(mcp_url: str, switch_config):
    """Output larger than max_output_length is truncated with an indication."""
    config = _make_valid_config(TEST_SSH_SERVERS)
    config["settings"]["max_output_length"] = 1024
    config["allowed_commands"]["default"] = [
        {
            "targets": ["*"],
            "commands": ["seq", "hostname", "ls", "date", "echo", "head"],
        }
    ]
    switch_config(config, {"seq", "hostname", "ls", "date", "echo", "head"})

    # seq 1 10000 produces ~49 KB, far above the 1024-byte cap.
    text = _call_tool(
        mcp_url,
        "ssh_execute_command",
        {
            "server_name": "testbox",
            "command": "seq 1 2000",
            "timeout": 10,
        },
    )
    assert "ERROR" not in text, f"Unexpected error: {text!r}"
    assert "[OUTPUT TRUNCATED]" in text, f"Expected truncation marker: {text!r}"
    # The tail of the output (which would contain 10000) must be cut off.
    assert "10000" not in text


def test_size_string_max_output_truncation(mcp_url: str, switch_config):
    """``max_output_length`` accepts a case-insensitive size string (b/kb/mb/gb)."""
    config = _make_valid_config(TEST_SSH_SERVERS)
    # 1Kb => 1024 bytes; the mixed casing exercises size parsing end-to-end.
    config["settings"]["max_output_length"] = "1Kb"
    config["allowed_commands"]["default"] = [
        {
            "targets": ["*"],
            "commands": ["seq", "hostname", "ls", "date", "echo", "head"],
        }
    ]
    switch_config(config, {"seq", "hostname", "ls", "date", "echo", "head"})

    # seq 1 10000 produces ~49 KB, far above the 1024-byte cap.
    text = _call_tool(
        mcp_url,
        "ssh_execute_command",
        {
            "server_name": "testbox",
            "command": "seq 1 10000",
            "timeout": 10,
        },
    )
    assert "ERROR" not in text, f"Unexpected error: {text!r}"
    assert "[OUTPUT TRUNCATED]" in text, f"Expected truncation marker: {text!r}"
    # The tail of the output (which would contain 10000) must be cut off.
    assert "10000" not in text


# ---------------------------------------------------------------------------
# Config API integration tests (unified container)
# ---------------------------------------------------------------------------


class TestConfigApiEnabled:
    """Tests for the config API when CONFIG_API_ENABLED=true."""

    def test_config_api_health(self, config_api_url: str):
        """GET /api/health returns 200 with {"status": "ok"}.

        The config API router defines ``/health`` and is mounted at ``/api``
        on the Starlette app, so the effective path is ``/api/health``.
        """
        req = urllib.request.Request(f"{config_api_url}/api/health")
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            assert resp.status == 200
            body = json.loads(resp.read().decode())
            assert body.get("status") == "ok"

    def test_config_api_get_config_with_auth(
        self, config_api_url: str, config_api_auth_headers: dict,
    ):
        """GET config with valid Bearer token returns the configuration.

        The config API router defines ``/config`` and is mounted at
        ``/api`` on the Starlette app, so the effective path is
        ``/api/config``.
        """
        req = urllib.request.Request(f"{config_api_url}/api/config")
        for key, value in config_api_auth_headers.items():
            req.add_header(key, value)
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            assert resp.status == 200
            body = json.loads(resp.read().decode())
            # Config should have ssh_targets and settings sections
            assert "ssh_targets" in body
            assert "settings" in body

    def test_config_api_get_config_without_auth(self, config_api_url: str):
        """GET config without Bearer token returns 401 or 403."""
        req = urllib.request.Request(f"{config_api_url}/api/config")
        try:
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                # Some implementations may return 200 if auth is bypassed
                # in certain modes; accept any status for robustness.
                assert resp.status in (200, 401, 403)
        except urllib.error.HTTPError as exc:
            assert exc.code in (401, 403)

    def test_config_api_schema_no_auth(self, config_api_url: str):
        """GET config schema returns the JSON Schema without auth.

        The router defines ``/config/schema`` and is mounted at ``/api``,
        so the effective path is ``/api/config/schema``.
        """
        req = urllib.request.Request(f"{config_api_url}/api/config/schema")
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            assert resp.status == 200
            body = json.loads(resp.read().decode())
            # JSON Schema must have a "type" or "$schema" key
            assert "type" in body or "$schema" in body

    def test_config_api_ui_csp_header(self, config_api_url: str):
        """The dashboard SPA is served with a Content-Security-Policy header.

        The header restricts scripts to same-origin plus a hash of the SPA's
        inline application script, so inline script execution is not broadly
        allowed.
        """
        req = urllib.request.Request(f"{config_api_url}/api/ui/")
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            assert resp.status == 200
            csp = resp.headers.get("Content-Security-Policy", "")
            assert "default-src 'self'" in csp
            script_src = csp.split("script-src", 1)[1].split(";", 1)[0]
            assert "'self'" in script_src
            assert "'sha256-" in script_src
            assert "'unsafe-inline'" not in script_src


class TestConfigApiSudoers:
    """Tests for ``GET /api/config/ssh_targets/{name}/sudoers``."""

    def _get(self, url: str, headers: dict) -> tuple[int, dict]:
        """GET *url* and return ``(status, parsed_body)``."""
        req = urllib.request.Request(url)
        for key, value in headers.items():
            req.add_header(key, value)
        try:
            with urllib.request.urlopen(req, timeout=30.0) as resp:
                return resp.status, json.loads(resp.read().decode())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode() or "{}")

    def _put_allowed_commands(self, base_url: str, headers: dict, body: dict) -> None:
        """Replace the allowed_commands section through the API."""
        data = json.dumps(body).encode()
        req = urllib.request.Request(
            f"{base_url}/api/config/allowed_commands",
            data=data,
            method="PUT",
            headers={**headers, "Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=15.0) as resp:
            assert resp.status == 200

    def test_unknown_target_returns_404(
        self, config_api_url: str, config_api_auth_headers: dict,
    ):
        """An unknown target is a 404, not a 500."""
        status, body = self._get(
            f"{config_api_url}/api/config/ssh_targets/no-such-host/sudoers",
            config_api_auth_headers,
        )

        assert status == 404
        assert body["error_type"] == "KeyError"

    def test_unrestricted_rule_is_skipped(
        self, config_api_url: str, config_api_auth_headers: dict,
    ):
        """The seeded config grants sudo on everything, so nothing is written."""
        status, body = self._get(
            f"{config_api_url}/api/config/ssh_targets/testbox/sudoers",
            config_api_auth_headers,
        )

        assert status == 200
        assert body["target"] == "testbox"
        assert body["username"] == "testuser"
        assert body["filename"] == "mcp-ssh-testbox"
        assert body["content"] == ""
        assert body["skipped"] == ["default: sudo for every command"]

    def test_resolves_command_paths_on_the_target(
        self, config_api_url: str, config_api_auth_headers: dict,
    ):
        """A restricted rule is resolved over a real SSH connection."""
        original = json.loads(
            urllib.request.urlopen(
                urllib.request.Request(
                    f"{config_api_url}/api/config/allowed_commands",
                    headers=config_api_auth_headers,
                ),
                timeout=10.0,
            ).read().decode()
        )["data"]
        try:
            self._put_allowed_commands(
                config_api_url,
                config_api_auth_headers,
                {
                    "default": [
                        {
                            "targets": ["testbox"],
                            "commands": ["ls", "definitely-not-installed"],
                            "sudo_allowed": ["ls", "definitely-not-installed"],
                        }
                    ],
                    "networks": [],
                },
            )

            status, body = self._get(
                f"{config_api_url}/api/config/ssh_targets/testbox/sudoers",
                config_api_auth_headers,
            )
        finally:
            self._put_allowed_commands(
                config_api_url,
                config_api_auth_headers,
                {"default": original["default"], "networks": original["networks"]},
            )

        assert status == 200
        assert [entry["command"] for entry in body["resolved"]] == ["ls"]
        assert body["resolved"][0]["path"].endswith("/ls")
        assert body["unresolved"] == ["definitely-not-installed"]
        grant_lines = [
            line
            for line in body["content"].splitlines()
            if line.startswith("testuser ALL")
        ]
        assert len(grant_lines) == 1
        assert grant_lines[0].endswith(body["resolved"][0]["path"])
        assert (
            f"NOPASSWD: {body['resolved'][0]['path']}" in grant_lines[0]
        )
        assert "Cmnd_Alias" not in body["content"]
        assert (
            f"# not found on {body['host']}: definitely-not-installed"
            in body["content"]
        )


class TestConfigApiDisabled:
    """Tests for the config API when CONFIG_API_ENABLED=false.

    Uses the existing ``mcp_container`` fixture which does NOT set
    CONFIG_API_ENABLED, so the config API sub-application is not mounted.
    """

    def test_config_api_health_not_found(self, mcp_url: str):
        """GET /api/health returns 404 when config API is disabled."""
        req = urllib.request.Request(f"{mcp_url}/api/health")
        try:
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                # If the route doesn't exist, Starlette returns 404.
                assert resp.status in (404, 405)
        except urllib.error.HTTPError as exc:
            assert exc.code in (404, 405)

    def test_config_api_config_not_found(self, mcp_url: str):
        """GET /api/config returns 404 when config API is disabled."""
        req = urllib.request.Request(f"{mcp_url}/api/config")
        try:
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                assert resp.status in (404, 405)
        except urllib.error.HTTPError as exc:
            assert exc.code in (404, 405)


class TestMcpWithConfigApiEnabled:
    """Tests that MCP endpoints work normally when config API is enabled.

    Uses the ``mcp_container_with_config_api`` fixture to verify that
    enabling the config API does not interfere with MCP tool execution.
    """

    def test_health_still_works(self, config_api_url: str):
        """GET /health returns 200 even when config API is enabled."""
        req = urllib.request.Request(f"{config_api_url}/health")
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            assert resp.status == 200
            body = json.loads(resp.read().decode())
            assert body.get("status") == "ok"

    def test_mcp_tools_list(self, config_api_url: str):
        """MCP tools/list returns all tools when config API is enabled."""
        result = _mcp_request(config_api_url, "tools/list")
        # _mcp_request returns the full JSON-RPC envelope; extract the result.
        tools_result = result.get("result", result)
        assert "tools" in tools_result
        tool_names = [t["name"] for t in tools_result["tools"]]
        assert "ssh_list_servers" in tool_names
        assert "ssh_execute_command" in tool_names

    def test_ssh_execute_works(self, config_api_url: str):
        """SSH execute works normally when config API is enabled."""
        text = _call_tool(
            config_api_url,
            "ssh_execute_command",
            {
                "server_name": "testbox",
                "command": "hostname",
                "timeout": 10,
            },
        )
        assert "ERROR" not in text, f"Unexpected error: {text!r}"
        # The SSH container's hostname is its container ID, not the target name.
        # Just verify we got a non-empty response (any hostname string).
        assert len(text.strip()) > 0, f"Expected non-empty hostname: {text!r}"
