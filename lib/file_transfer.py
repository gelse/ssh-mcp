"""SFTP file transfer service for upload and download operations."""

import errno
import logging
import os
import re
import urllib.parse
from typing import Optional, Sequence, Tuple

logger = logging.getLogger(__name__)

import paramiko

from lib.constants import (
    DEFAULT_MAX_FILE_SIZE_BYTES,
    DEFAULT_MAX_SFTP_PATH_LENGTH,
    DEFAULT_SFTP_SANDBOX_ROOT,
    DEFAULT_UPLOAD_ALLOWED_PREFIXES,
    DANGEROUS_UNICODE_PATH_CHARS,
)
from lib.exceptions import (
    FileTransferError,
    PathValidationError,
    UploadPrefixError,
)


# ---------------------------------------------------------------------------
# Compiled regex patterns for path-traversal detection
# ---------------------------------------------------------------------------

# Match percent-encoded dots/slashes used to bypass basic `..` filters.
# Examples: %2e%2e%2f → ../, %2e%2e/ → ../
_URL_ENCODED_TRAVERSAL_RE = re.compile(
    r"%[0-9a-fA-F]{2}",
)

# Match any character from the dangerous Unicode set.
_DANGEROUS_UNICODE_RE = re.compile(
    "[" + re.escape(DANGEROUS_UNICODE_PATH_CHARS) + "]",
)


class FileTransferService:
    """Handles SFTP file upload and download operations.

    Consolidates path validation and SFTP operations that were previously
    duplicated in ssh_download_file and ssh_upload_file tool handlers.
    """

    MAX_FILE_SIZE_BYTES: int = DEFAULT_MAX_FILE_SIZE_BYTES

    def __init__(
        self,
        max_file_size_bytes: int = DEFAULT_MAX_FILE_SIZE_BYTES,
        sandbox_root: str = DEFAULT_SFTP_SANDBOX_ROOT,
        max_path_length: int = DEFAULT_MAX_SFTP_PATH_LENGTH,
        upload_allowed_prefixes: Sequence[str] = DEFAULT_UPLOAD_ALLOWED_PREFIXES,
    ):
        """Initialize the file transfer service.

        Args:
            max_file_size_bytes: Maximum file size for transfers (default 10 MiB).
            sandbox_root: Allowed root directory for SFTP paths.  Resolved
                with :func:`os.path.realpath` for the local first-pass
                check; the authoritative enforcement resolves symlinks on
                the SSH target (see :meth:`_validate_remote_path`).
                Defaults to ``"/"`` (full access, no containment).
            max_path_length: Maximum allowed length for SFTP remote paths
                in bytes.  Set to 0 to disable the length check.  Defaults
                to 4096.
            upload_allowed_prefixes: Destination prefixes that **uploads**
                must stay under (downloads are never subject to this
                policy).  Matched on path-component boundaries both
                textually (local first pass) and against target-resolved
                paths (authoritative).  An empty sequence disables the
                policy; ``("/",)`` allows every absolute path.  Defaults
                to ``("/tmp", "/home")``.
        """
        self.max_file_size_bytes = max_file_size_bytes
        self.max_path_length = max_path_length
        # Resolve the sandbox root once so that symlinks in the sandbox
        # directory itself don't affect enforcement.
        self._sandbox_root = os.path.realpath(sandbox_root)
        # Normalized once here; the config validator normalizes as well,
        # but the service can be constructed directly (tests, embedding).
        self._upload_allowed_prefixes: Tuple[str, ...] = tuple(
            os.path.normpath(prefix) for prefix in upload_allowed_prefixes
        )

    # ------------------------------------------------------------------
    # Path validation helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _has_url_encoded_traversal(remote_path: str) -> bool:
        """Check whether *remote_path* contains percent-encoded traversal.

        Decoding each ``%XX`` sequence and checking for ``..`` catches
        double-encoded attacks such as ``%2e%2e%2f`` or ``%2e%2e/``,
        which would bypass a plain ``".." in path`` check.
        """
        # Quick rejection: if there are no percent signs, bail early.
        if "%" not in remote_path:
            return False

        try:
            decoded = urllib.parse.unquote(remote_path)
        except (ValueError, UnicodeDecodeError):
            # Malformed percent sequences → suspicious; reject.
            return True

        return ".." in decoded or "\x00" in decoded

    @staticmethod
    def _contains_dangerous_unicode(remote_path: str) -> bool:
        """Return ``True`` if *remote_path* contains dangerous Unicode chars."""
        return bool(_DANGEROUS_UNICODE_RE.search(remote_path))

    @staticmethod
    def _matches_prefix(path: str, prefix: str) -> bool:
        """Component-boundary prefix match.

        ``/tmp`` matches ``/tmp`` and ``/tmp/x`` but never ``/tmpfoo``.
        A prefix of ``"/"`` matches every absolute path.

        Args:
            path: Absolute path to test.
            prefix: Normalized absolute prefix (no trailing separator
                except for the filesystem root).

        Returns:
            ``True`` when *path* lies under *prefix* on component boundary.
        """
        if prefix == os.sep:
            return True
        return path == prefix or path.startswith(prefix + os.sep)

    def _upload_policy_enabled(self) -> bool:
        """Return whether the upload destination prefix policy is active.

        The policy is inactive when no prefixes are configured (explicitly
        disabled) or when ``"/"`` is among them (allows everything).
        """
        return bool(self._upload_allowed_prefixes) and (
            os.sep not in self._upload_allowed_prefixes
        )

    def _enforce_upload_prefix_local(self, remote_path: str) -> None:
        """Cheap textual prefix check for upload destinations (local pass).

        Runs on the normalized path inside :meth:`_validate_path` so a
        destination outside the policy is rejected before any SFTP
        connection is opened.  The authoritative check resolves the path
        and the prefixes on the SSH target in
        :meth:`_enforce_upload_prefix_remote`.

        Args:
            remote_path: The normalized absolute upload path.

        Raises:
            UploadPrefixError: If the path lies outside every allowed
                prefix.
        """
        for prefix in self._upload_allowed_prefixes:
            if self._matches_prefix(remote_path, prefix):
                return
        raise UploadPrefixError(
            f"Upload path '{remote_path}' is outside the allowed upload "
            f"prefixes {list(self._upload_allowed_prefixes)}"
        )

    def _enforce_upload_prefix_remote(
        self, sftp: paramiko.SFTPClient, remote_path: str, transfer_path: str
    ) -> str:
        """Enforce the upload prefix policy against target-resolved paths.

        Symlinks on the SSH target can move a path that is textually under
        ``/tmp`` (or a prefix) elsewhere, so the authoritative check
        resolves both the destination and every configured prefix **on the
        target** with SFTP ``realpath`` and repeats the component-boundary
        match there.  Resolving the prefixes on the target keeps a
        symlinked ``/tmp`` or ``/home`` from causing false rejections.

        Args:
            sftp: An open SFTP session on the target host.
            remote_path: The locally validated, normalized upload path.
            transfer_path: The path the transfer would otherwise operate
                on (the sandbox-resolved path from
                :meth:`_validate_remote_path`).

        Returns:
            The target-resolved path to transfer to when the policy is
            active, otherwise *transfer_path* unchanged.  The transfer
            then operates on the resolved path, never re-walking a
            symlink swapped in after validation.

        Raises:
            UploadPrefixError: If the target-resolved path lies outside
                every target-resolved prefix, or if a resolution result is
                not an absolute path.
        """
        if not self._upload_policy_enabled():
            return transfer_path

        real_path = self._normalize_remote_path(sftp, remote_path)
        if not os.path.isabs(real_path):
            raise UploadPrefixError(
                f"Upload path '{remote_path}' did not resolve to an "
                f"absolute path on the target host"
            )

        resolved_prefixes: list[str] = []
        for prefix in self._upload_allowed_prefixes:
            real_prefix = self._normalize_remote_path(sftp, prefix)
            if not os.path.isabs(real_prefix):
                raise UploadPrefixError(
                    f"Upload prefix '{prefix}' did not resolve to an "
                    f"absolute path on the target host"
                )
            resolved_prefixes.append(real_prefix)
            if self._matches_prefix(real_path, real_prefix):
                return real_path

        raise UploadPrefixError(
            f"Upload path '{remote_path}' resolves to '{real_path}' on the "
            f"target host, outside the allowed upload prefixes "
            f"{resolved_prefixes}"
        )

    # ------------------------------------------------------------------
    # Core validation
    # ------------------------------------------------------------------

    def _validate_path(self, remote_path: str, upload: bool = False) -> str:
        """Validate and normalize a remote file path.

        Checks (in order):

        1. Path is not empty.
        2. Path does **not** contain null bytes.
        3. Path does **not** contain dangerous Unicode homoglyphs
           (e.g. ``\\u2215`` division slash used as ``/``).
        4. Percent-decoded form does **not** contain ``..`` or null bytes
           (catches double-encoding such as ``%2e%2e%2f``).
        5. Each raw path component is validated: no component may be
           exactly ``.``, ``..``, or start with ``~``.
        6. After :func:`os.path.normpath`, the result must be absolute
           (start with ``/``).
        6a. **Uploads only:** the normalized path must lie under one of
           ``settings.sftp.upload_allowed_prefixes`` (component-boundary
           match; see :meth:`_enforce_upload_prefix_local`).  The
           authoritative target-resolved repeat runs in
           :meth:`_enforce_upload_prefix_remote`.
        7. The :func:`os.path.realpath`-resolved path must start with the
           configured sandbox root.  This is only a cheap **local** first
           pass: symlinks are resolved in the mcp-ssh process, which has no
           relationship to the target filesystem.  The authoritative
           sandbox check resolves symlinks on the SSH target via SFTP
           ``realpath`` in :meth:`_validate_remote_path`.
        8. Path length is within the configured maximum.

        Args:
            remote_path: The remote file path to validate.
            upload: Whether the path is an **upload destination**; enables
                the upload prefix policy (step 6a).  Downloads pass
                ``False`` (the default) and are never prefix-restricted.

        Returns:
            The validated, normalized path string (post-``normpath``).

        Raises:
            PathValidationError: If the path fails any validation check.
            UploadPrefixError: If *upload* is ``True`` and the path lies
                outside the configured upload prefixes.
        """
        # --- 1. Non-empty ---
        if not remote_path:
            raise PathValidationError("Remote path must not be empty")

        # --- 2. Null bytes ---
        if "\x00" in remote_path:
            raise PathValidationError("Remote path contains null byte")

        # --- 3. Dangerous Unicode homoglyphs ---
        if self._contains_dangerous_unicode(remote_path):
            raise PathValidationError(
                "Remote path contains dangerous Unicode characters"
            )

        # --- 4. URL-encoded traversal ---
        if self._has_url_encoded_traversal(remote_path):
            raise PathValidationError(
                "Remote path contains percent-encoded traversal sequences"
            )

        # --- 5. Validate raw components (before normpath collapses them) ---
        for part in remote_path.split(os.sep):
            if part == "." or part == "..":
                raise PathValidationError(
                    f"Remote path component must not be '{part}'"
                )
            if part.startswith("~"):
                raise PathValidationError(
                    "Remote path component must not start with '~'"
                )

        # --- 6. Normalize (collapse // and ./) then verify absolute ---
        normalized = os.path.normpath(remote_path)

        if not os.path.isabs(normalized):
            raise PathValidationError(
                f"Remote path must be absolute: {remote_path}"
            )

        # --- 6a. Upload destination prefix policy (uploads only) ---
        if upload and self._upload_policy_enabled():
            self._enforce_upload_prefix_local(normalized)

        # --- 7. Resolve symlinks and enforce sandbox ---
        real_path = os.path.realpath(normalized)

        # Prefix check: the resolved real path must start with the sandbox
        # root.  Use os.path.commonpath for a proper path-prefix check that
        # won't pass e.g. "/etcX/passwd" when sandbox is "/etc".
        if os.path.commonpath([real_path, self._sandbox_root]) != self._sandbox_root:
            raise PathValidationError(
                f"Resolved path '{real_path}' is outside the allowed "
                f"sandbox '{self._sandbox_root}'"
            )

        # --- 8. Path length limit ---
        if self.max_path_length > 0 and len(remote_path) > self.max_path_length:
            raise PathValidationError(
                f"Remote path length ({len(remote_path)} bytes) exceeds "
                f"limit ({self.max_path_length} bytes)"
            )

        return normalized

    def _normalize_remote_path(
        self, sftp: paramiko.SFTPClient, path: str
    ) -> str:
        """Resolve *path* on the SSH target host via SFTP ``realpath``.

        Symlinks must be resolved where the SFTP operations actually
        happen — on the target — because the MCP server's own filesystem
        has no relationship to the target's.
        ``paramiko.SFTPClient.normalize()`` issues an ``FXP_REALPATH``
        request that the target's SFTP server evaluates against its own
        filesystem.

        A path whose final components do not exist yet makes the server
        report ``ENOENT``; resolution then falls back to the nearest
        existing ancestor and re-appends the unresolved suffix verbatim.
        Such a suffix cannot traverse (layers 1-5 already rejected ``.``,
        ``..``, ``~``, null bytes and encoded traversal in every
        component), so re-appending it cannot escape the resolved prefix.

        Args:
            sftp: An open SFTP session on the target host.
            path: Absolute path, already validated by :meth:`_validate_path`.

        Returns:
            The target-resolved path (with any unresolved suffix
            re-appended).

        Raises:
            PathValidationError: If the server fails to resolve the path
                with an error other than ``ENOENT`` (e.g. permission
                denied, a generic SFTP failure), or if ``ENOENT``
                persists up to the filesystem root.  Resolution errors
                are wrapped (with the cause chained) so a path problem is
                reported as one — ``connect()`` would otherwise rewrite
                a bare ``OSError`` escaping this method into a misleading
                ``SSHConnectionError``.  Either way the transfer is
                aborted (fail closed).
            paramiko.SFTPError: On an unexpected SFTP protocol response.
        """
        suffix: list[str] = []
        current = path
        while True:
            try:
                resolved = sftp.normalize(current)
            except OSError as exc:
                # Only "path does not exist" may fall back to the parent
                # component; anything else (permission denied, generic
                # SFTP failure with errno=None, ...) aborts resolution.
                if exc.errno != errno.ENOENT:
                    raise PathValidationError(
                        f"Could not resolve '{path}' on the target host: {exc}"
                    ) from exc
                parent = os.path.dirname(current)
                if parent == current:
                    raise PathValidationError(
                        f"Could not resolve '{path}' on the target host: "
                        f"no existing ancestor up to the filesystem root"
                    ) from exc
                suffix.insert(0, os.path.basename(current))
                current = parent
                continue
            break
        if suffix:
            resolved = os.path.join(resolved, *suffix)
        return resolved

    def _validate_remote_path(
        self, sftp: paramiko.SFTPClient, remote_path: str
    ) -> str:
        """Enforce the sandbox against target-resolved paths (layer 7).

        :meth:`_validate_path` resolves symlinks only in the mcp-ssh
        process, so it cannot see symlinks that exist on the SSH target.
        This method performs the authoritative check: both *remote_path*
        and the configured sandbox root are resolved **on the target**
        with SFTP ``realpath`` before any bytes are transferred, and the
        resulting prefix check rejects paths that escape the sandbox
        through target-side symlinks.

        The default sandbox root ``"/"`` grants access to the entire
        target filesystem, so the check is a no-op there and the extra
        SFTP round trips are skipped.

        Args:
            sftp: An open SFTP session on the target host.
            remote_path: The locally validated, normalized path.

        Returns:
            The target-resolved path that the transfer should operate on.

        Raises:
            PathValidationError: If the target-resolved path lies outside
                the target-resolved sandbox root, or if the server's
                ``realpath`` response is not an absolute path.
        """
        if self._sandbox_root == os.sep:
            # "/" contains everything: containment is a no-op, so keep the
            # default configuration free of the extra SFTP round trips.
            return remote_path

        real_sandbox = self._normalize_remote_path(sftp, self._sandbox_root)
        real_path = self._normalize_remote_path(sftp, remote_path)

        if not os.path.isabs(real_sandbox) or not os.path.isabs(real_path):
            raise PathValidationError(
                f"Remote path '{remote_path}' did not resolve to an "
                f"absolute path on the target host"
            )

        # Prefix check: the target-resolved path must start with the
        # target-resolved sandbox root.  os.path.commonpath is a proper
        # path-prefix check that won't pass e.g. "/etcX/passwd" when the
        # sandbox is "/etc".
        if os.path.commonpath([real_path, real_sandbox]) != real_sandbox:
            raise PathValidationError(
                f"Resolved path '{real_path}' is outside the allowed "
                f"sandbox '{real_sandbox}'"
            )

        logger.debug(
            "target-resolved path: %s -> %s (sandbox %s)",
            remote_path, real_path, real_sandbox,
        )
        return real_path

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def download_file(
        self, ssh_client: paramiko.SSHClient, remote_path: str
    ) -> Tuple[str, bytes]:
        """Download a file from the remote server via SFTP.

        Args:
            ssh_client: A connected paramiko SSHClient instance.
            remote_path: Absolute path to the file on the remote server.

        Returns:
            A tuple of (filename, file_content_bytes).

        Raises:
            FileTransferError: If path validation fails, file not found,
                               or file exceeds size limit.
            paramiko.SSHException: On SFTP/connection errors.
        """
        logger.debug("download_file entry: remote_path=%s", remote_path)
        remote_path = self._validate_path(remote_path)

        sftp = ssh_client.open_sftp()
        try:
            # Authoritative sandbox enforcement resolves symlinks on the
            # target; the transfer then uses the resolved path so it never
            # re-walks a symlink swapped in after validation.
            transfer_path = self._validate_remote_path(sftp, remote_path)

            # Check file size before downloading
            stat = sftp.stat(transfer_path)
            file_size = stat.st_size
            if file_size is None:
                raise FileTransferError(f"Could not stat file: {transfer_path}")
            elif file_size > self.max_file_size_bytes:
                raise FileTransferError(
                    f"File size ({file_size} bytes) exceeds limit "
                    f"({self.max_file_size_bytes} bytes)"
                )

            with sftp.file(transfer_path, "rb") as f:
                content = f.read()
        finally:
            sftp.close()

        filename = os.path.basename(remote_path)
        logger.debug(
            "download_file exit: filename=%s, content_length=%d",
            filename, len(content),
        )
        return filename, content

    def upload_file(
        self, ssh_client: paramiko.SSHClient, remote_path: str, content: bytes
    ) -> None:
        """Upload a file to the remote server via SFTP.

        Args:
            ssh_client: A connected paramiko SSHClient instance.
            remote_path: Absolute destination path on the remote server.
            content: File content as bytes.

        Raises:
            FileTransferError: If path validation fails or content exceeds limit.
            UploadPrefixError: If the destination lies outside the configured
                ``upload_allowed_prefixes`` — locally (textual) or after
                target-resolved symlink resolution (authoritative).
            paramiko.SSHException: On SFTP/connection errors.
        """
        logger.debug("upload_file entry: remote_path=%s, content_length=%d", remote_path, len(content))
        # upload=True runs the local pass of the upload prefix policy
        # (step 6a in _validate_path) before any SFTP connection is opened.
        remote_path = self._validate_path(remote_path, upload=True)

        if len(content) > self.max_file_size_bytes:
            raise FileTransferError(
                f"Content size ({len(content)} bytes) exceeds limit "
                f"({self.max_file_size_bytes} bytes)"
            )

        sftp = ssh_client.open_sftp()
        try:
            # Authoritative sandbox enforcement resolves symlinks on the
            # target; the transfer then uses the resolved path so it never
            # re-walks a symlink swapped in after validation.
            transfer_path = self._validate_remote_path(sftp, remote_path)
            # Authoritative pass of the upload prefix policy: resolve the
            # destination and the configured prefixes on the target and
            # transfer to the resolved path when the policy is active.
            transfer_path = self._enforce_upload_prefix_remote(
                sftp, remote_path, transfer_path
            )
            with sftp.file(transfer_path, "wb") as f:
                f.write(content)
        finally:
            sftp.close()
        logger.debug("upload_file exit: remote_path=%s, success", remote_path)
