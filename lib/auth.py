"""AuthorizationManager: layered command authorization for SSH MCP.

Provides a thread-safe authorization engine that evaluates whether a
command is allowed for a given client context (source IP, API key) and
SSH target.  Uses the chain:

    block_patterns -> default -> api_key -> network -> deny

At each layer only rules matching the requested target are evaluated.
Does **not** own config — receives a ConfigManager reference for live data.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import threading
from collections.abc import Sequence
from dataclasses import dataclass

from lib.command_security import (
    check_dangerous_patterns,
    segment_command,
    split_command_segments,
    strip_redirects,
    tokenize_command,
)
from lib.constants import PROTECTED_REDIRECT_TARGET_RE, SUDO_ALLOWED_WILDCARD
from lib.crypto import hash_api_key, verify_api_key
from lib.exceptions import RegexTimeoutError
from lib.redos_protection import compile_safe_pattern, safe_regex_search

logger = logging.getLogger(__name__)

# Defense-in-depth: redirection targets into protected pseudofilesystem paths.
_PROTECTED_REDIRECT_TARGET_RE = re.compile(PROTECTED_REDIRECT_TARGET_RE)

# Upper bound on distinct observed sources remembered for the one-time
# non-matching-network-rule WARNING (keeps memory bounded).
_MAX_WARNED_NETWORK_SOURCES = 1024


# ---------------------------------------------------------------------------
# Dataclass
# ---------------------------------------------------------------------------


@dataclass
class AuthResult:
    """Result of an authorization check."""

    allowed: bool
    reason: str  # human-readable, e.g. "allowed by default"
    # "default" | "api_key:<name>" | "network:<name> (<range>)" |
    # "blocked:<pattern>" | "denied" | "<layer> (sudo)"
    matched_via: str
    target_name: str  # SSH target identifier this check was for
    api_key_name: str | None = None  # Matched API key name, or None
    # True when a sudo=True check was permitted by the matched rule.
    sudo_allowed: bool = False
    # True when sudo was requested but the matched rule does not list the
    # matched command entry in sudo_allowed (matched_via gains a " (sudo)"
    # suffix).
    sudo_denied: bool = False
    # Bounded, low-cardinality denial category suitable for metric labels.
    # None on allowed results.  Values: "unknown_target", "blocked",
    # "sudo_denied", "network_no_match" (network rules configured but none
    # matched the observed source), "network_no_rule" (a network rule
    # matched the observed source but has no allow entry for this target and
    # command), "not_allowed" (no rule matched; no network rules configured).
    denial_code: str | None = None


@dataclass(frozen=True)
class RulesSnapshot:
    """Immutable snapshot of all authorization rules.

    All regex compilation and allow-entry tokenization happens once at
    construction; readers only ever observe a fully-built,
    atomically-swapped snapshot.
    """

    block_patterns: tuple[tuple[str, re.Pattern[str]], ...]
    default_rules: tuple[dict[str, object], ...]
    api_keys: tuple[dict[str, object], ...]
    networks: tuple[dict[str, object], ...]


# ---------------------------------------------------------------------------
# Static helpers (module-level, testable without a ConfigManager)
# ---------------------------------------------------------------------------


def _extract_base_command(command: str) -> str:
    """Extract and validate the base command from a command string.

    Delegates to :func:`lib.command_security.segment_command` which uses
    :func:`shlex.split` for POSIX shell tokenization, strips leading path
    components, and validates the command name against a safe character set.
    """
    return segment_command(command)


def _split_command_segments(command: str) -> list[str]:
    """Split command by pipes, ampersands, and semicolons for individual validation.

    Delegates to :func:`lib.command_security.split_command_segments`.
    """
    return split_command_segments(command)


def _strip_redirects(command: str) -> str:
    """Strip shell redirection operators before command segmentation.

    Delegates to :func:`lib.command_security.strip_redirects` so ``2>&1``,
    ``>file``, etc. are removed before :func:`_split_command_segments` runs,
    preventing phantom segments (e.g. the ``"1"`` in ``2>&1``).
    """
    return strip_redirects(command)


# ---------------------------------------------------------------------------
# Rule matching (module level: one matcher for the engine, tests and tools)
# ---------------------------------------------------------------------------

#: Key under which a rule's pre-tokenized ``commands`` entries live on a
#: :class:`RulesSnapshot` rule.  Internal to this module — config validation
#: rebuilds rules from only ``targets``/``commands``/``sudo_allowed``, so the
#: key can never appear in the config file itself.
_RULE_COMMAND_TOKENS = "_cmd_tokens"


def tokenize_rule_entries(commands: object) -> list[tuple[str, list[str]]]:
    """Tokenize a rule's ``commands`` list for token-prefix matching.

    Args:
        commands: The configured ``commands`` value of a rule.

    Returns:
        ``(entry, tokens)`` pairs in configuration order.  Non-string
        entries are dropped; entries that cannot be shlex-tokenized
        (e.g. unbalanced quotes) carry an empty token list and therefore
        never match — fail closed.
    """
    if not isinstance(commands, (list, tuple)):
        return []
    entries: list[tuple[str, list[str]]] = []
    for entry in commands:
        if isinstance(entry, str):
            entries.append((entry, tokenize_command(entry)))
    return entries


def normalize_rules(rules: object) -> tuple[dict[str, object], ...]:
    """Copy each rule and cache its tokenized commands on the copy.

    Runs once per config load inside
    :meth:`AuthorizationManager._build_snapshot`.  :func:`match_rule_tokens`
    then reads the cache instead of re-running ``shlex`` for every allow
    entry of every rule on every request.

    Args:
        rules: A rule list from the config.

    Returns:
        Shallow copies of the dict rules (with
        :data:`_RULE_COMMAND_TOKENS` attached) as a tuple.  Non-dict
        entries are dropped: validation rejects them, and the sudoers
        collector ignores malformed rules the same way.
    """
    if not isinstance(rules, (list, tuple)):
        return ()
    normalized: list[dict[str, object]] = []
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        copy = dict(rule)
        copy[_RULE_COMMAND_TOKENS] = tokenize_rule_entries(rule.get("commands"))
        normalized.append(copy)
    return tuple(normalized)


def normalize_rule_layers(entries: object) -> tuple[dict[str, object], ...]:
    """Pre-tokenize the ``rules`` of an ``api_keys`` or ``networks`` list.

    Shallow-copies each entry and replaces its ``rules`` with
    :func:`normalize_rules` output so every layer of the authorization
    chain hits the token cache, not only the default layer.

    Args:
        entries: The configured ``api_keys`` or ``networks`` list.

    Returns:
        Copies of the dict entries with normalized rules; malformed
        entries are dropped as in :func:`normalize_rules`.
    """
    if not isinstance(entries, (list, tuple)):
        return ()
    normalized: list[dict[str, object]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        copy = dict(entry)
        if isinstance(entry.get("rules"), (list, tuple)):
            copy["rules"] = normalize_rules(entry["rules"])
        normalized.append(copy)
    return tuple(normalized)


def match_rule_tokens(
    command: str, rules: Sequence[dict], target: str
) -> tuple[frozenset[str], str] | None:
    """Return ``(sudo_set, matched_command)`` when a rule allows *command*.

    Allowed commands are matched as a **token prefix** of the actual
    command: an entry of ``"btrfs filesystem show"`` allows
    ``btrfs filesystem show /mnt/sdc1`` but not ``btrfs filesystem usage``.
    The command's first token is reduced to its base name so
    ``/usr/bin/ls -la`` matches an allowed ``"ls"``.  Both sides are
    compared as shlex token lists, so quoting is respected consistently.

    Args:
        command: The raw command string.
        rules: Rule dicts — normally a :class:`RulesSnapshot` layer, whose
            entries carry the pre-tokenized cache from
            :func:`normalize_rules`.  Raw config rules are tokenized on
            the fly: correct, but slower — build rules with
            ``normalize_rules`` on hot paths.
        target: The SSH target identifier the command runs against.

    Returns:
        ``(sudo_set, matched_command)`` where ``sudo_set`` is the matched
        rule's resolved ``sudo_allowed`` (``{"*"}`` for the wildcard) and
        ``matched_command`` is the configured entry that matched — or
        ``None`` when no applicable rule allows the command.  Callers must
        treat ``None`` as "no match — fall through to the next layer" and
        any frozenset, including an empty one, as "rule matched".
    """
    actual_tokens = tokenize_command(command)
    if not actual_tokens:
        return None
    # Strip leading path components from the first token so that
    # "/usr/bin/ls -la" matches an allowed command of "ls".
    actual_tokens = [os.path.basename(actual_tokens[0])] + actual_tokens[1:]

    base_cmd = _extract_base_command(command)
    if not base_cmd:
        return None

    for rule in rules:
        targets = rule.get("targets", [])

        # Rule must apply to the requested target
        if "*" not in targets and target not in targets:
            continue

        # Pre-tokenized at snapshot build; raw rules tokenize here instead.
        entries = rule.get(_RULE_COMMAND_TOKENS)
        if entries is None:
            entries = tokenize_rule_entries(rule.get("commands", []))

        # Find a configured command that matches as a token prefix.
        matched = None
        for allowed, allowed_tokens in entries:
            if allowed == SUDO_ALLOWED_WILDCARD:
                matched = SUDO_ALLOWED_WILDCARD
                break
            if (
                allowed_tokens
                and actual_tokens[: len(allowed_tokens)] == allowed_tokens
            ):
                matched = allowed
                break

        if matched is None:
            continue

        sudo_allowed = rule.get("sudo_allowed", [])
        if SUDO_ALLOWED_WILDCARD in sudo_allowed:
            sudo_set = frozenset({SUDO_ALLOWED_WILDCARD})
        else:
            sudo_set = frozenset(sudo_allowed)
        return sudo_set, matched

    return None


# ---------------------------------------------------------------------------
# Network host-bits validation helpers
# ---------------------------------------------------------------------------


def _has_host_bits(range_str: str) -> tuple[bool, str | None]:
    """Check whether a CIDR range has non-zero host bits that will be silently ignored.

    When a user writes ``192.168.1.100/24`` the host octet ``.100`` is
    silently dropped and the network collapses to ``192.168.1.0/24``.
    This helper detects that situation so a warning can be emitted.

    Args:
        range_str: CIDR notation string like "192.168.1.100/24".

    Returns:
        Tuple of (has_host_bits, host_bits_ip) where host_bits_ip is the
        human-readable host-part IP string if host bits are set, else None.
    """
    try:
        # Parse the host portion from the *original* address before
        # ``ip_network(strict=False)`` zeroes out the host bits.
        addr = ipaddress.ip_address(range_str.split("/")[0])
        net = ipaddress.ip_network(range_str, strict=False)
    except (ValueError, IndexError):
        return False, None
    host_bits = int(addr) & ((1 << (net.max_prefixlen - net.prefixlen)) - 1)
    if host_bits == 0:
        return False, None
    # Convert the host-part bits to a human-readable IP string
    if isinstance(net, ipaddress.IPv6Network):
        return True, str(ipaddress.IPv6Address(host_bits))
    return True, str(ipaddress.IPv4Address(host_bits))


def _check_network_host_bits(networks: tuple[dict, ...]) -> None:
    """Log a warning for any network range with host bits set.

    Called once per config load in _build_snapshot() so the warning fires
    exactly once per problematic entry per config revision.

    Args:
        networks: Tuple of network rule dicts from config, each with a "range" key.
    """
    for entry in networks:
        range_str = entry.get("range", "")
        has_bits, host_bits_ip = _has_host_bits(range_str)
        if has_bits:
            try:
                net = ipaddress.ip_network(range_str, strict=False)
                logger.warning(
                    "Network range '%s' has host bits set — %s will be ignored. "
                    "Use '%s' for exact network matching.",
                    range_str,
                    host_bits_ip,
                    str(net),
                )
            except ValueError:
                pass


# ---------------------------------------------------------------------------
# AuthorizationManager
# ---------------------------------------------------------------------------


class AuthorizationManager:
    """Evaluates whether a command is allowed for a given client context and target.

    Uses the layered chain: block_patterns -> default -> api_key -> network -> deny.
    At each layer, only rules matching the requested target are evaluated.

    Does **not** own config — receives a ConfigManager reference for current data.

    Thread safety
    -------------
    This manager is lock-free.  All authorization state lives in
    ``self._rules``, a frozen (immutable) :class:`RulesSnapshot`.  Updates
    happen only in :meth:`update_rules`, which builds a fresh snapshot and
    swaps the single ``self._rules`` reference atomically (single-reference-read
    pattern); concurrent readers therefore observe a complete, consistent rule
    set and never a partial update.  ``check_command`` and
    ``list_allowed_commands`` additionally read live config via
    ``config_manager.data`` for target-existence checks — that read is
    protected by :class:`~lib.config.ConfigManager`'s own ``_lock`` (a shallow
    copy is returned) and is independent of the frozen snapshot.
    """

    def __init__(self, config_manager):
        """Args:
        config_manager: Instance of ``lib.config.ConfigManager``.
                        The manager reads live config via ``config_manager.data``.
        """
        self._config_manager = config_manager
        self._rules: RulesSnapshot = self._build_snapshot(
            self._config_manager.data
        )
        self._config_manager.on_config_change(self.refresh)
        # Observed sources already explained in a WARNING (bounded set) so a
        # non-matching network rule is reported once per source, not per call.
        self._warned_network_sources: set[str] = set()
        self._network_warn_lock = threading.Lock()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def check_command(
        self,
        command: str,
        target: str,
        source_ip: str | None = None,
        api_key: str | None = None,
        sudo: bool = False,
    ) -> AuthResult:
        """Evaluate *command* through the full authorization chain.

        Args:
            command: The raw command string to validate.
            target: SSH target ID (e.g. ``"knubbel"``).
            source_ip: Client IP address (from request).  ``None`` means
                       "no source IP available".
            api_key: Raw API key from the ``Authorization`` header.
                     ``None`` means "no API key provided".
            sudo: When ``True``, the command runs under ``sudo``: the first
                  matching rule's ``sudo_allowed`` list must contain the
                  matched entry — the configured token sequence that allowed
                  the command (or the ``"*"`` wildcard) for the command to be
                  permitted.  Chained segments inherit this flag.

        Returns:
            :class:`AuthResult` with ``allowed``, ``reason``, and ``matched_via``.
            When *sudo* is ``True`` and the matched rule does not permit the
            command under sudo, ``sudo_denied`` is set and ``matched_via``
            carries a ``" (sudo)"`` suffix; when sudo is permitted,
            ``sudo_allowed`` is set and no suffix is added.
        """
        # 1. Validate target exists
        if target not in self._config_manager.data.get("ssh_targets", {}):
            logger.debug("Unknown target '%s' — denying", target)
            return AuthResult(
                False,
                f"Unknown target '{target}'",
                "denied",
                target,
                None,
                denial_code="unknown_target",
            )

        # 2. Check block_patterns
        block_result = self._check_block_patterns(command)
        if block_result is not None:
            return block_result

        # 2b. Check dangerous shell patterns ($(), backticks, <(/>( process substitution, newlines)
        dangerous = self._check_dangerous_patterns(command)
        if dangerous is not None:
            return dangerous

        # 3. Check redirection targets into protected paths (defense-in-depth)
        redirect_target = self._check_redirection_targets(command)
        if redirect_target is not None:
            return redirect_target

        # 3b. Check piped/chained commands — each segment runs the FULL chain
        segments = _split_command_segments(_strip_redirects(command))
        if len(segments) > 1:
            logger.debug("Command contains %d segments — validating each", len(segments))
            for seg in segments:
                segment_result = self.check_command(
                    seg, target, source_ip, api_key, sudo=sudo
                )
                if not segment_result.allowed:
                    logger.debug(
                        "Segment '%s' denied: %s — failing whole command",
                        seg,
                        segment_result.reason,
                    )
                    return segment_result
            logger.debug("All %d segments passed — continuing with original command", len(segments))

        # 4. Check DEFAULT rules
        base_cmd = _extract_base_command(command)
        default_rules = self._rules.default_rules
        logger.debug("Checking default rules for target '%s'", target)
        if (
            _match := self._match_rule(
                command, default_rules, target
            )
        ) is not None:
            sudo_match, matched_cmd = _match
            if (
                sudo
                and matched_cmd not in sudo_match
                and SUDO_ALLOWED_WILDCARD not in sudo_match
            ):
                logger.info(
                    "Command '%s' denied sudo by default for target '%s'",
                    command,
                    target,
                )
                return AuthResult(
                    False,
                    f"sudo not allowed for '{base_cmd}' by this rule",
                    "default (sudo)",
                    target,
                    None,
                    sudo_denied=True,
                    denial_code="sudo_denied",
                )
            logger.info(
                "Command '%s' allowed by default for target '%s'", command, target
            )
            return AuthResult(
                True, "allowed by default", "default", target, None, sudo_allowed=sudo
            )

        # 5. Check API key
        api_entry = self._match_api_key(api_key)
        if api_entry is not None:
            logger.debug("API key matched: %s", api_entry["name"])
            if (
                _match := self._match_rule(
                    command, api_entry["rules"], target
                )
            ) is not None:
                sudo_match, matched_cmd = _match
                if (
                    sudo
                    and matched_cmd not in sudo_match
                    and SUDO_ALLOWED_WILDCARD not in sudo_match
                ):
                    logger.info(
                        "Command '%s' denied sudo by API key '%s' for target '%s'",
                        command,
                        api_entry["name"],
                        target,
                    )
                    return AuthResult(
                        False,
                        f"sudo not allowed for '{base_cmd}' by this rule",
                        f"api_key:{api_entry['name']} (sudo)",
                        target,
                        api_entry["name"],
                        sudo_denied=True,
                        denial_code="sudo_denied",
                    )
                logger.info(
                    "Command '%s' allowed by API key '%s' for target '%s'",
                    command,
                    api_entry["name"],
                    target,
                )
                return AuthResult(
                    True,
                    f"allowed by API key {api_entry['name']}",
                    f"api_key:{api_entry['name']}",
                    target,
                    api_entry["name"],
                    sudo_allowed=sudo,
                )

        # 6. Check network
        net_entry = self._match_network(source_ip)
        if net_entry is not None:
            logger.debug("Network matched: %s (%s)", net_entry["name"], net_entry["range"])
            if (
                _match := self._match_rule(
                    command, net_entry["rules"], target
                )
            ) is not None:
                sudo_match, matched_cmd = _match
                if (
                    sudo
                    and matched_cmd not in sudo_match
                    and SUDO_ALLOWED_WILDCARD not in sudo_match
                ):
                    logger.info(
                        "Command '%s' denied sudo by network '%s' for target '%s'",
                        command,
                        net_entry["name"],
                        target,
                    )
                    return AuthResult(
                        False,
                        f"sudo not allowed for '{base_cmd}' by this rule",
                        f"network:{net_entry['name']} ({net_entry['range']}) (sudo)",
                        target,
                        None,
                        sudo_denied=True,
                        denial_code="sudo_denied",
                    )
                logger.info(
                    "Command '%s' allowed by network '%s' (%s) for target '%s'",
                    command,
                    net_entry["name"],
                    net_entry["range"],
                    target,
                )
                return AuthResult(
                    True,
                    f"allowed by network {net_entry['name']} ({net_entry['range']})",
                    f"network:{net_entry['name']} ({net_entry['range']})",
                    target,
                    None,
                    sudo_allowed=sudo,
                )

        # 7. Deny
        reason, denial_code = self._build_deny_reason(target, source_ip, net_entry)
        logger.info(
            "Command '%s' denied for target '%s': %s", command, target, reason
        )
        if denial_code == "network_no_match":
            self._warn_unmatched_network(source_ip, target)
        return AuthResult(
            False,
            reason,
            "denied",
            target,
            None,
            denial_code=denial_code,
        )

    def list_allowed_commands(
        self,
        target: str,
        source_ip: str | None = None,
        api_key: str | None = None,
    ) -> list[str]:
        """Collect all command entries allowed for this client context and target.

        Args:
            target: SSH target ID (mandatory).
            source_ip: Client IP address.  ``None`` means not available.
            api_key: Raw API key.  ``None`` means not provided.

        Returns:
            Deduplicated, sorted list of configured command entries (single
            or multi-token strings; or ``["*"]`` if full access).  Returns
            ``[]`` if the target does not exist or nothing is allowed.

        Note:
            Block patterns are **not** considered — the caller is responsible
            for communicating that block patterns may further restrict commands.
        """
        # 1. Target must exist
        if target not in self._config_manager.data.get("ssh_targets", {}):
            return []

        commands: set[str] = set()

        # 2. Default layer
        default_rules = self._rules.default_rules
        collected = self._collect_commands_for_target(default_rules, target)
        if "*" in collected:
            return ["*"]
        commands.update(collected)

        # 3. API key layer
        api_entry = self._match_api_key(api_key)
        if api_entry is not None:
            collected = self._collect_commands_for_target(api_entry["rules"], target)
            if "*" in collected:
                return ["*"]
            commands.update(collected)

        # 4. Network layer
        net_entry = self._match_network(source_ip)
        if net_entry is not None:
            collected = self._collect_commands_for_target(net_entry["rules"], target)
            if "*" in collected:
                return ["*"]
            commands.update(collected)
        elif self._rules.networks:
            self._warn_unmatched_network(source_ip, target)

        return sorted(commands)

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _check_redirection_targets(self, command: str) -> AuthResult | None:
        """Deny redirections whose target is a protected pseudofilesystem path.

        Defense-in-depth check run on the **raw** command (all ``>`` intact),
        independent of the operator-supplied ``block_patterns`` list.  Matches
        redirections into ``/dev/``, ``/proc/``, or ``/sys/`` (e.g. ``>/dev/sda``,
        ``> /proc/self/fd/0``) so the invariant is preserved even if an operator
        removes the corresponding block pattern.

        Returns a denied :class:`AuthResult` if a protected target is detected,
        or ``None`` if the command is clean.
        """
        if _PROTECTED_REDIRECT_TARGET_RE.search(command):
            logger.debug("Command '%s' redirects into a protected path", command)
            return AuthResult(
                False,
                "redirection target is a protected path",
                "blocked:redirection-target",
                "",
                None,
                denial_code="blocked",
            )
        return None

    def _check_dangerous_patterns(self, command: str) -> AuthResult | None:
        """Scan *command* for injection metacharacters.

        Calls :func:`lib.command_security.check_dangerous_patterns` and
        returns a denied :class:`AuthResult` for each dangerous pattern
        found.

        Returns ``None`` if the command is clean.
        """
        found = check_dangerous_patterns(command)
        if found:
            reason = f"blocked: dangerous shell pattern(s) — {', '.join(found)}"
            logger.debug("Command '%s' %s", command, reason)
            return AuthResult(
                False,
                reason,
                "blocked:dangerous-patterns",
                "",
                None,
                denial_code="blocked",
            )
        return None

    def update_rules(self, config_data: dict | None = None) -> None:
        """Rebuild an immutable RulesSnapshot and atomically swap ``self._rules``.

        Args:
            config_data: Optional complete config dict. If omitted, falls back
                to ``self._config_manager.data``.
        """
        data = self._config_manager.data if config_data is None else config_data
        self._rules = self._build_snapshot(data)  # single atomic reference swap
        # A config change may fix the ranges; allow the warning to fire again.
        with self._network_warn_lock:
            self._warned_network_sources.clear()

    def refresh(self) -> None:
        """Callback-compatible wrapper around ``update_rules``."""
        self.update_rules()

    def _build_snapshot(self, data: dict) -> RulesSnapshot:
        """Construct a :class:`RulesSnapshot` from a complete config dict.

        Args:
            data: A complete post-validation config dict (e.g.
                ``config_manager.data``).

        Returns:
            A frozen :class:`RulesSnapshot` with block patterns compiled once.
        """
        allowed_commands = data.get("allowed_commands", {})
        snapshot = RulesSnapshot(
            block_patterns=tuple(
                (p, compile_safe_pattern(p, re.IGNORECASE))
                for p in data.get("block_patterns", [])
            ),
            default_rules=normalize_rules(allowed_commands.get("default", [])),
            api_keys=normalize_rule_layers(allowed_commands.get("api_keys", [])),
            networks=normalize_rule_layers(allowed_commands.get("networks", [])),
        )
        _check_network_host_bits(snapshot.networks)
        return snapshot

    def _check_block_patterns(self, command: str) -> AuthResult | None:
        """Check *command* against all configured block patterns.

        A matching pattern denies the command.  A match that cannot be
        evaluated within the ReDoS window (timeout, or a saturated shared
        match pool) is *indeterminate* and therefore denies it as well --
        skipping the pattern there would let an attacker occupy every
        match worker and bypass this layer for all clients (fail closed).

        Returns an :class:`AuthResult` with ``allowed=False`` if a pattern
        matched or the check was indeterminate, or ``None`` if the command
        passes all patterns.
        """
        for pattern, compiled in self._rules.block_patterns:
            try:
                match = safe_regex_search(compiled, command)
            except RegexTimeoutError:
                # Fail closed; safe_regex_search already logged the
                # pattern and timeout at WARNING.
                logger.debug(
                    "Command '%s' denied: block pattern '%s' timed out",
                    command,
                    pattern,
                )
                return AuthResult(
                    False,
                    f"block pattern '{pattern}' match timed out; "
                    "denying (fail-closed)",
                    f"blocked:{pattern} (timeout)",
                    "",
                    None,
                    denial_code="blocked",
                )
            if match:
                logger.debug(
                    "Command '%s' blocked by pattern '%s'", command, pattern
                )
                return AuthResult(
                    False,
                    f"blocked by pattern '{pattern}'",
                    f"blocked:{pattern}",
                    "",
                    None,
                    denial_code="blocked",
                )
        return None

    def _match_api_key(self, api_key: str | None) -> dict | None:
        """Verify *api_key* against stored hashes and return matching entry.

        Uses :func:`~lib.crypto.verify_api_key`, which accepts only the
        PBKDF2 hash format.

        Returns the entry dict (``name``, ``key_hash``, ``rules``) or
        ``None`` if *api_key* is falsy or does not match any entry.
        """
        if not api_key:
            return None

        for entry in self._rules.api_keys:
            if verify_api_key(api_key, entry["key_hash"]):
                return entry
        return None

    def _build_deny_reason(
        self,
        target: str,
        source_ip: str | None,
        net_entry: dict | None,
    ) -> tuple[str, str]:
        """Build the fall-through denial reason and its bounded denial code.

        Distinguishes the implicit deny of a config with no network rules
        from a network rule that was configured but did not match the
        observed source ("network_no_match") and from a matched network rule
        that has no allow entry for this target/command ("network_no_rule").

        Args:
            target: SSH target ID the check ran for.
            source_ip: Observed client IP, or ``None`` when unavailable.
            net_entry: The matched network entry, or ``None`` when no rule
                matched *source_ip*.

        Returns:
            ``(reason, denial_code)``.
        """
        networks = self._rules.networks
        if not networks:
            return f"denied: not in any allow list for target {target}", "not_allowed"

        if net_entry is not None:
            return (
                f"denied: not in any allow list for target {target}; "
                f"network rule '{net_entry.get('name')}' "
                f"({net_entry.get('range')}) matched observed source "
                f"{source_ip or 'no source IP'}, but allows no matching "
                "command for this target",
                "network_no_rule",
            )

        configured = ", ".join(
            f"{entry.get('name')}={entry.get('range')}" for entry in networks
        )
        return (
            f"denied: not in any allow list for target {target}; "
            f"no network rule matched observed source "
            f"{source_ip or 'no source IP'} "
            f"(configured ranges: {configured})",
            "network_no_match",
        )

    def _warn_unmatched_network(
        self, source_ip: str | None, target: str
    ) -> None:
        """Log a WARNING once per observed source that matched no network rule.

        Explains the most common cause: in containerized deployments behind
        Docker's bridge network / published port, the observed source is the
        bridge gateway address (e.g. ``172.18.0.1``), not the client's LAN
        address, so LAN-bound network rules never match.

        Args:
            source_ip: Observed client IP, or ``None`` when unavailable.
            target: SSH target ID currently being evaluated.
        """
        key = source_ip or "<no source IP>"
        with self._network_warn_lock:
            if key in self._warned_network_sources:
                return
            # Bound the set so arbitrary source IPs cannot grow it without
            # limit in long-running deployments.
            if len(self._warned_network_sources) < _MAX_WARNED_NETWORK_SOURCES:
                self._warned_network_sources.add(key)

        configured = ", ".join(
            f"{entry.get('name')}={entry.get('range')}"
            for entry in self._rules.networks
        )
        logger.warning(
            "No network rule matched observed source %s for target '%s' "
            "(configured ranges: %s). If the server runs in Docker with a "
            "published port, the observed source is the bridge/gateway "
            "address, not the client's LAN address: use host networking, or "
            "add the proxy/gateway address to settings.trusted_proxies so "
            "X-Forwarded-For is honoured. See docs/SECURITY.md -> Network "
            "Authorization.",
            key,
            target,
            configured,
        )

    def _match_network(self, source_ip: str | None) -> dict | None:
        """Parse *source_ip* and find a matching network entry.

        Returns the entry dict (``name``, ``range``, ``rules``) or ``None``
        if *source_ip* is falsy, invalid, or does not match any configured
        network range.
        """
        if not source_ip:
            return None

        try:
            ip = ipaddress.ip_address(source_ip)
        except ValueError:
            return None

        for entry in self._rules.networks:
            try:
                net = ipaddress.ip_network(entry["range"], strict=False)
            except ValueError:
                continue
            if ip in net:
                return entry
        return None

    def _match_rule(
        self, command: str, rules: Sequence[dict], target: str
    ) -> tuple[frozenset[str], str] | None:
        """Return ``(sudo_set, matched_command)`` when a rule allows *command*.

        Thin delegation to :func:`match_rule_tokens`; kept as a method so
        existing callers and tests stay unchanged.
        """
        return match_rule_tokens(command, rules, target)

    def _is_command_allowed_by_rules(
        self, command: str, rules: Sequence[dict], target: str
    ) -> frozenset[str] | None:
        """Check if any *rule* matching *target* allows *command*.

        Delegates to :func:`match_rule_tokens` — token-prefix matching,
        including the ``"*"`` wildcard and base-command extraction.

        Returns:
            The matched rule's resolved ``sudo_allowed`` set, or ``None`` when
            no rule matched.  Resolution: if
            :data:`~lib.constants.SUDO_ALLOWED_WILDCARD` is present in the
            rule's raw ``sudo_allowed`` list, the set is ``{"*"}``; otherwise
            it is the literal list (possibly empty).  Callers must treat
            ``None`` as "no match — fall through to the next layer" and any
            frozenset, including an empty one, as "rule matched".
        """
        result = self._match_rule(command, rules, target)
        if result is None:
            return None
        return result[0]

    def _collect_commands_for_target(
        self, rules: Sequence[dict], target: str
    ) -> set[str]:
        """Collect all command entries that apply to *target* from a rule list.

        Returns a ``set`` of the configured entry strings (multi-token
        entries stay intact).  If any matching rule has
        ``commands=["*"]``, returns ``{"*"}`` immediately.
        """
        result: set[str] = set()
        for rule in rules:
            targets = rule.get("targets", [])
            commands = rule.get("commands", [])

            # Rule must apply to the requested target
            if "*" not in targets and target not in targets:
                continue

            if "*" in commands:
                return {"*"}

            result.update(commands)
        return result
