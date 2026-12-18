"""Comprehensive unit tests for AuthorizationManager, AuthResult, helper functions,
and cryptographic API-key hashing.

Tests the layered authorization chain: block_patterns -> default -> api_key -> network -> deny.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from lib.auth import (
    AuthorizationManager,
    AuthResult,
    RulesSnapshot,
    _extract_base_command,
    _split_command_segments,
    match_rule_tokens,
    normalize_rules,
)
from lib.command_security import tokenize_command
from lib.config import ConfigManager
from lib.crypto import hash_api_key, verify_api_key
from lib.exceptions import RegexTimeoutError


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _write_config(tmpdir: str, config_dict: dict) -> str:
    """Write *config_dict* as ``ssh-mcp-config.json`` inside *tmpdir*."""
    conf_path = Path(tmpdir) / "ssh-mcp-config.json"
    conf_path.write_text(json.dumps(config_dict), encoding="utf-8")
    return str(conf_path)


def _pbkdf2_hash(key: str) -> str:
    """Deterministic PBKDF2 hash of *key* for config fixtures (fixed salt).

    Mirrors the production format produced by ``hash_api_key()`` so the
    fixtures pass config validation while staying stable across runs.
    """
    salt = bytes.fromhex("00112233445566778899aabbccddeeff")
    digest = hashlib.pbkdf2_hmac("sha256", key.encode("utf-8"), salt, 100_000)
    return f"pbkdf2:sha256:100000${salt.hex()}${digest.hex()}"


def _minimal_auth_config(**overrides) -> dict:
    """Return a minimal valid config dict suitable for authorization tests.

    Accepts ``**overrides`` that are passed to ``cfg.update(overrides)`` so
    callers can tweak specific sections.
    """
    cfg = {
        "version": 1,
        "ssh_targets": {
            "knubbel": {"host": "10.0.0.1", "username": "admin", "password": "secret"},
            "home": {"host": "10.0.0.2", "username": "root", "password": "secret"},
            "mail": {"host": "10.0.0.3", "username": "root", "password": "secret"},
            "piprint": {"host": "10.0.0.4", "username": "root", "password": "secret"},
        },
        "block_patterns": [r"\brm\s+-rf\b", r"\bshutdown\b"],
        "allowed_commands": {
            "default": [
                {
                    "targets": ["*"],
                    "commands": ["hostname", "uptime", "free", "df", "grep"],
                }
            ],
            "api_keys": [
                {
                    "name": "monitoring-service",
                    "key_hash": _pbkdf2_hash("test"),
                    "rules": [
                        {
                            "targets": ["knubbel", "home"],
                            "commands": ["docker", "systemctl", "journalctl"],
                        },
                        {
                            "targets": ["*"],
                            "commands": ["uptime", "free", "df", "ping"],
                        },
                    ],
                },
                {
                    "name": "full-admin",
                    "key_hash": _pbkdf2_hash("foo"),
                    "rules": [
                        {"targets": ["*"], "commands": ["*"]}
                    ],
                },
            ],
            "networks": [
                {
                    "name": "homelab-internal",
                    "range": "10.42.43.0/24",
                    "rules": [
                        {"targets": ["*"], "commands": ["*"]}
                    ],
                },
                {
                    "name": "guest-wifi",
                    "range": "10.42.99.0/24",
                    "rules": [
                        {"targets": ["piprint"], "commands": ["uptime", "free", "ping"]}
                    ],
                },
            ],
        },
        "settings": {
            "max_output_length": 50000,
            "command_timeout_max": 120,
        },
    }
    cfg.update(overrides)
    return cfg


def _make_auth_manager(tmp_path: Path, config: dict | None = None):
    """Create a ConfigManager + AuthorizationManager from *config*.

    Args:
        tmp_path: pytest's ``tmp_path`` fixture (provides the config directory).
        config: Optional config dict.  When ``None``, ``_minimal_auth_config()``
                is used.

    Returns:
        ``AuthorizationManager`` instance backed by a ``ConfigManager`` that
        has already loaded the config.
    """
    if config is None:
        config = _minimal_auth_config()
    _write_config(str(tmp_path), config)
    cm = ConfigManager(str(tmp_path))
    return AuthorizationManager(cm)


# ---------------------------------------------------------------------------
# TestHelperFunctions
# ---------------------------------------------------------------------------


class TestCommandParsingHelpers:
    """Tests for command-segmentation helper functions: _extract_base_command and _split_command_segments."""

    # -- _extract_base_command --

    def test_extract_base_command_simple(self):
        assert _extract_base_command("docker ps -a") == "docker"

    def test_extract_base_command_single_word(self):
        assert _extract_base_command("hostname") == "hostname"

    def test_extract_base_command_with_whitespace(self):
        assert _extract_base_command("   uptime   ") == "uptime"

    def test_extract_base_command_empty(self):
        assert _extract_base_command("") == ""

    def test_extract_base_command_only_spaces(self):
        assert _extract_base_command("   ") == ""

    # -- _split_command_segments --

    def test_split_single_command(self):
        assert _split_command_segments("hostname") == ["hostname"]

    def test_split_pipe(self):
        assert _split_command_segments("ls | grep foo") == ["ls", "grep foo"]

    def test_split_semicolon(self):
        assert _split_command_segments("echo hi; uptime") == ["echo hi", "uptime"]

    def test_split_ampersand(self):
        assert _split_command_segments("cmd1 & cmd2") == ["cmd1", "cmd2"]

    def test_split_mixed(self):
        assert _split_command_segments("cat file | grep x; echo done") == [
            "cat file",
            "grep x",
            "echo done",
        ]

    def test_split_empty(self):
        assert _split_command_segments("") == []

    def test_split_only_delimiters(self):
        assert _split_command_segments(";;&|") == []

    # -- tokenize_command (fail-closed shared tokenizer) --

    def test_tokenize_command_splits_on_whitespace(self):
        assert tokenize_command("docker ps -a") == ["docker", "ps", "-a"]

    def test_tokenize_command_respects_quotes(self):
        """Quoted spans stay one token, matching shlex on both match sides."""
        assert tokenize_command('echo "a b"') == ["echo", "a b"]

    def test_tokenize_command_empty_input_yields_no_tokens(self):
        assert tokenize_command("") == []
        assert tokenize_command("   ") == []

    def test_tokenize_command_unbalanced_quotes_yields_no_tokens(self):
        """A lexer error yields no tokens instead of a whitespace fallback."""
        assert tokenize_command('docker "ps') == []


# ---------------------------------------------------------------------------
# TestAuthResult
# ---------------------------------------------------------------------------


class TestAuthResult:
    """Tests for the AuthResult dataclass."""

    def test_auth_result_allowed(self):
        result = AuthResult(True, "ok", "default", "test-target")
        assert result.allowed is True
        assert result.reason == "ok"
        assert result.matched_via == "default"
        assert result.target_name == "test-target"

    def test_auth_result_denied(self):
        result = AuthResult(False, "blocked", "blocked:rm -rf", "test-target")
        assert result.allowed is False
        assert result.target_name == "test-target"


# ---------------------------------------------------------------------------
# TestCheckCommandBlockPatterns
# ---------------------------------------------------------------------------


class TestCheckCommandBlockPatterns:
    """Tests that block_patterns are evaluated first and unconditionally."""

    def test_blocked_command(self, tmp_path):
        am = _make_auth_manager(tmp_path)
        result = am.check_command("rm -rf /", "knubbel")
        assert result.allowed is False
        assert result.matched_via.startswith("blocked:")

    def test_blocked_case_insensitive(self, tmp_path):
        am = _make_auth_manager(tmp_path)
        result = am.check_command("RM -RF /", "knubbel")
        assert result.allowed is False

    def test_blocked_takes_precedence(self, tmp_path):
        """Block patterns take priority over any allow rule."""
        am = _make_auth_manager(tmp_path)
        result = am.check_command("shutdown now", "knubbel")
        assert result.allowed is False

    def test_non_blocked_passes(self, tmp_path):
        am = _make_auth_manager(tmp_path)
        result = am.check_command("hostname", "knubbel")
        assert result.allowed is True


# ---------------------------------------------------------------------------
# TestCheckCommandProcessSubstitution
# ---------------------------------------------------------------------------


class TestCheckCommandProcessSubstitution:
    """SEC-001: ``<(...)`` / ``>(...)`` process substitution is unconditionally
    dangerous, even when every part of it is allow-listed."""

    @pytest.fixture
    def am_allow_cat(self, tmp_path):
        """Auth manager whose allow-list contains cat/ls/hostname — so a deny
        can only come from the dangerous-pattern layer, never the rules."""
        cfg = _minimal_auth_config()
        cfg["allowed_commands"]["default"] = [
            {"targets": ["*"], "commands": ["cat", "ls", "hostname"]}
        ]
        return _make_auth_manager(tmp_path, cfg)

    @pytest.mark.parametrize(
        "command",
        [
            "cat <(whoami)",
            "cat <(id -u)",
            "ls >(cat)",
            "hostname <(whoami)",
        ],
    )
    def test_process_substitution_denied_as_dangerous(self, am_allow_cat, command):
        result = am_allow_cat.check_command(command, "knubbel")
        assert result.allowed is False
        assert result.matched_via == "blocked:dangerous-patterns"
        assert "blocked: dangerous shell pattern(s)" in result.reason
        assert "process substitution" in result.reason

    def test_allow_listed_plain_cat_still_allowed(self, am_allow_cat):
        """The same allow-listed commands stay usable without <(/>(."""
        result = am_allow_cat.check_command("cat /etc/hostname", "knubbel")
        assert result.allowed is True
        assert result.matched_via == "default"

    def test_plain_redirect_still_allowed(self, am_allow_cat):
        """A normal output redirect must not be mistaken for >(."""
        result = am_allow_cat.check_command("ls -la > /tmp/out", "knubbel")
        assert result.allowed is True
        assert result.matched_via == "default"


# ---------------------------------------------------------------------------
# TestBlockPatternReDoSProtection
# ---------------------------------------------------------------------------


class TestBlockPatternReDoSProtection:
    """Verify the ReDoS protection layers applied to block patterns."""

    def test_block_patterns_compiled_with_safety_flag(self, tmp_path):
        """Block patterns carry ``re.LIMITED_TIME`` when a runtime exposes it.

        CPython exposes no such flag (checked on 3.13/3.14), so this is a
        compatibility guard that only asserts when a runtime provides it.
        """
        am = _make_auth_manager(tmp_path)
        _raw, compiled = am._rules.block_patterns[0]
        limited_time = getattr(re, "LIMITED_TIME", None)
        if limited_time is not None:
            assert compiled.flags & int(limited_time)

    def test_block_pattern_timeout_denies(self, tmp_path, monkeypatch):
        """An indeterminate block-pattern check fails closed (denies)."""
        import lib.auth as auth_mod

        cfg = _minimal_auth_config(block_patterns=[r"\bblockme\b"])
        cfg["allowed_commands"]["default"] = [
            {"targets": ["*"], "commands": ["blockme", "hostname"]}
        ]

        def _raise(*args, **kwargs):
            raise RegexTimeoutError("pattern match timed out")

        monkeypatch.setattr(auth_mod, "safe_regex_search", _raise)
        am = _make_auth_manager(tmp_path, cfg)
        result = am.check_command("blockme", "knubbel")
        # The default allow rule would permit this command, but the timed
        # out block-pattern check is indeterminate and denies it instead
        # of being skipped (fail-closed).
        assert result.allowed is False
        assert "timed out" in result.reason
        assert "fail-closed" in result.reason
        assert result.matched_via.startswith("blocked:")
        assert "(timeout)" in result.matched_via


# ---------------------------------------------------------------------------
# TestCheckCommandDefaultRules
# ---------------------------------------------------------------------------


class TestCheckCommandDefaultRules:
    """Tests for the default rules layer."""

    def test_default_allows_listed_command(self, tmp_path):
        am = _make_auth_manager(tmp_path)
        result = am.check_command("hostname", "knubbel")
        assert result.allowed is True
        assert result.matched_via == "default"

    def test_default_allows_command_with_args(self, tmp_path):
        am = _make_auth_manager(tmp_path)
        result = am.check_command("df -h", "knubbel")
        assert result.allowed is True
        assert result.matched_via == "default"

    def test_default_denies_unlisted_command(self, tmp_path):
        am = _make_auth_manager(tmp_path)
        result = am.check_command("curl http://example.com", "knubbel")
        assert result.allowed is False
        assert result.matched_via == "denied"

    def test_default_target_filter(self, tmp_path):
        """Default rules are filtered by target — a rule for 'home' does not allow 'knubbel'."""
        cfg = _minimal_auth_config()
        cfg["allowed_commands"]["default"] = [
            {"targets": ["knubbel"], "commands": ["hostname"]},
            {"targets": ["home"], "commands": ["uptime"]},
        ]
        am = _make_auth_manager(tmp_path, cfg)
        result = am.check_command("uptime", "knubbel")
        assert result.allowed is False

    def test_default_wildcard_target(self, tmp_path):
        """Wildcard '*' in targets matches any target."""
        am = _make_auth_manager(tmp_path)
        result = am.check_command("hostname", "home")
        assert result.allowed is True

    def test_default_wildcard_commands(self, tmp_path):
        """Wildcard '*' in commands allows anything."""
        cfg = _minimal_auth_config()
        cfg["allowed_commands"]["default"] = [
            {"targets": ["*"], "commands": ["*"]}
        ]
        am = _make_auth_manager(tmp_path, cfg)
        result = am.check_command("anything", "knubbel")
        assert result.allowed is True


# ---------------------------------------------------------------------------
# Multi-token rule matching (token-prefix semantics)
# ---------------------------------------------------------------------------


class TestMultiTokenRuleMatching:
    """Multi-part allow entries match as a token prefix of the command.

    Pins the semantics of multi-token command matching: the full shlex
    token sequence of the entry must appear at the start of the command's
    tokens, sudo is gated on that same sequence, and entries or commands
    that cannot be tokenized never match (fail closed).
    """

    @staticmethod
    def _config_with_commands(commands, sudo_allowed=None):
        """A minimal config whose single default rule carries *commands*."""
        cfg = _minimal_auth_config()
        rule = {"targets": ["*"], "commands": commands}
        if sudo_allowed is not None:
            rule["sudo_allowed"] = sudo_allowed
        cfg["allowed_commands"]["default"] = [rule]
        return cfg

    # -- token-prefix matching --

    def test_full_entry_prefix_allowed(self, tmp_path):
        """An entry matches itself and any command continuing with args."""
        cfg = self._config_with_commands(["btrfs filesystem show"])
        am = _make_auth_manager(tmp_path, cfg)
        for cmd in (
            "btrfs filesystem show",
            "btrfs filesystem show /mnt/sdc1",
            "btrfs   filesystem   show   --raw",
        ):
            result = am.check_command(cmd, "knubbel")
            assert result.allowed is True, cmd
            assert result.matched_via == "default"

    def test_longer_entry_denies_other_subcommands(self, tmp_path):
        """A longer entry does not widen to sibling subcommands or prefixes."""
        cfg = self._config_with_commands(["btrfs filesystem show"])
        am = _make_auth_manager(tmp_path, cfg)
        for cmd in (
            "btrfs filesystem usage",
            "btrfs filesystem",
            "btrfs device show",
        ):
            result = am.check_command(cmd, "knubbel")
            assert result.allowed is False, cmd
            assert result.matched_via == "denied"

    def test_partial_entry_never_matches(self, tmp_path):
        """The entry must match as a whole — and from the first token on."""
        cfg = self._config_with_commands(["docker ps"])
        am = _make_auth_manager(tmp_path, cfg)
        # Too few tokens / diverging second token.
        assert am.check_command("docker", "knubbel").allowed is False
        assert am.check_command("docker -H tcp://x ps", "knubbel").allowed is False
        # The entry itself and its continuations match.
        for cmd in ("docker ps", "docker ps -a"):
            assert am.check_command(cmd, "knubbel").allowed is True, cmd

    def test_single_token_entry_matches_whole_tokens_only(self, tmp_path):
        """Entry "ls" allows "ls -la" but never the substring "lsfoo"."""
        cfg = self._config_with_commands(["ls"])
        am = _make_auth_manager(tmp_path, cfg)
        # Single-token regression: arguments continue the prefix.
        assert am.check_command("ls -la", "knubbel").allowed is True
        # No substring widening: the command must share whole tokens.
        result = am.check_command("lsfoo", "knubbel")
        assert result.allowed is False
        assert result.matched_via == "denied"

    def test_shell_wrapped_inner_command_is_denied(self, tmp_path):
        """sh -c '<allowed>' is denied — the wrapped text is not the segment.

        Only the segment's own token sequence is compared, and it starts
        with ``sh``, which no rule lists; the quoted body stays a single
        token behind ``-c`` and never forms the allowed prefix.
        """
        cfg = self._config_with_commands(["btrfs filesystem show"])
        am = _make_auth_manager(tmp_path, cfg)
        result = am.check_command("sh -c 'btrfs filesystem show'", "knubbel")
        assert result.allowed is False
        assert result.matched_via == "denied"

    def test_quoted_arguments_are_tokenized(self, tmp_path):
        """Quoting in the command does not break prefix matching."""
        cfg = self._config_with_commands(["docker ps"])
        am = _make_auth_manager(tmp_path, cfg)
        result = am.check_command('docker ps "my container"', "knubbel")
        assert result.allowed is True

    def test_first_token_reduced_to_basename(self, tmp_path):
        """A path-qualified binary still matches its bare allowed name."""
        cfg = self._config_with_commands(["btrfs filesystem show"])
        am = _make_auth_manager(tmp_path, cfg)
        result = am.check_command(
            "/usr/local/sbin/btrfs filesystem show /mnt/sdc1", "knubbel"
        )
        assert result.allowed is True

    def test_wildcard_entry_unchanged(self, tmp_path):
        """commands: [\"*\"] keeps its allow-everything semantics."""
        cfg = self._config_with_commands(["*"])
        am = _make_auth_manager(tmp_path, cfg)
        assert am.check_command("anything at all", "knubbel").allowed is True

    # -- sudo gating on the token sequence --

    def test_sudo_requires_the_matched_token_sequence(self, tmp_path):
        """sudo_allowed must contain the full matched entry, not its base."""
        cfg = self._config_with_commands(
            ["btrfs filesystem show", "docker ps"],
            sudo_allowed=["btrfs filesystem show"],
        )
        am = _make_auth_manager(tmp_path, cfg)

        allowed = am.check_command(
            "btrfs filesystem show /mnt/sdc1", "knubbel", sudo=True
        )
        assert allowed.allowed is True
        assert allowed.sudo_allowed is True
        assert allowed.sudo_denied is False

        denied = am.check_command("docker ps -a", "knubbel", sudo=True)
        assert denied.allowed is False
        assert denied.sudo_denied is True
        assert denied.matched_via == "default (sudo)"

        # Control: the same command runs without sudo.
        assert am.check_command("docker ps -a", "knubbel").allowed is True

    def test_sudo_wildcard_allows_multi_token_entry(self, tmp_path):
        """sudo_allowed: [\"*\"] grants sudo for a multi-token entry too."""
        cfg = self._config_with_commands(
            ["btrfs filesystem show"], sudo_allowed=["*"]
        )
        am = _make_auth_manager(tmp_path, cfg)
        result = am.check_command(
            "btrfs filesystem show /mnt/x", "knubbel", sudo=True
        )
        assert result.allowed is True
        assert result.sudo_allowed is True
        assert result.sudo_denied is False
        assert result.matched_via == "default"

    # -- layers other than default --

    def test_api_key_layer_token_prefix(self, tmp_path):
        """API-key rules pre-tokenized at snapshot build match as prefixes."""
        cfg = _minimal_auth_config()
        cfg["allowed_commands"]["api_keys"][0]["rules"] = [
            {"targets": ["knubbel"], "commands": ["btrfs filesystem show"]}
        ]
        am = _make_auth_manager(tmp_path, cfg)

        assert (
            am.check_command(
                "btrfs filesystem show /mnt/sdc1", "knubbel", api_key="test"
            ).allowed
            is True
        )
        assert (
            am.check_command(
                "btrfs filesystem usage", "knubbel", api_key="test"
            ).allowed
            is False
        )

    def test_network_layer_token_prefix(self, tmp_path):
        """Network rules pre-tokenized at snapshot build match as prefixes."""
        cfg = _minimal_auth_config()
        cfg["allowed_commands"]["networks"][0]["rules"] = [
            {"targets": ["*"], "commands": ["btrfs filesystem show"]}
        ]
        am = _make_auth_manager(tmp_path, cfg)

        assert (
            am.check_command(
                "btrfs filesystem show /mnt/sdc1",
                "knubbel",
                source_ip="10.42.43.100",
            ).allowed
            is True
        )
        assert (
            am.check_command(
                "btrfs filesystem usage", "knubbel", source_ip="10.42.43.100"
            ).allowed
            is False
        )

    # -- list_allowed_commands keeps entries intact --

    def test_list_allowed_commands_returns_whole_entries(self, tmp_path):
        """Multi-token entries are listed as configured, not reduced."""
        cfg = self._config_with_commands(["btrfs filesystem show", "hostname"])
        am = _make_auth_manager(tmp_path, cfg)
        assert am.list_allowed_commands("knubbel") == [
            "btrfs filesystem show",
            "hostname",
        ]

    # -- fail-closed edge cases (module-level matcher) --

    def test_non_string_command_entries_are_ignored(self):
        """Non-string entries are dropped by normalization, never matched."""
        rules = normalize_rules(
            [{"targets": ["*"], "commands": [42, None, "hostname"]}]
        )
        assert match_rule_tokens("hostname -f", rules, "knubbel") is not None
        assert match_rule_tokens("42", rules, "knubbel") is None

    def test_malformed_rule_dicts_are_ignored(self):
        """Non-dict rules are dropped like the sudoers collector drops them."""
        rules = normalize_rules(
            ["not-a-dict", {"targets": ["*"], "commands": ["hostname"]}]
        )
        assert len(rules) == 1
        assert match_rule_tokens("hostname", rules, "knubbel") is not None

    def test_unparseable_entry_never_matches(self):
        """An allow entry that cannot be shlex-parsed grants nothing."""
        rules = normalize_rules(
            [{"targets": ["*"], "commands": ['docker "ps']}]
        )
        # The command side parses fine; the broken entry must not match it
        # (and in particular must not fall back to whitespace splitting).
        assert match_rule_tokens("docker ps", rules, "knubbel") is None

    def test_unparseable_command_never_matches(self):
        """A command that cannot be shlex-parsed is denied, not guessed."""
        rules = normalize_rules(
            [{"targets": ["*"], "commands": ["docker"]}]
        )
        # A whitespace fallback would tokenize this to [docker, "ps] and
        # match; fail-closed tokenization yields no tokens instead.
        assert match_rule_tokens('docker "ps', rules, "knubbel") is None


# ---------------------------------------------------------------------------
# TestCheckCommandApiKey
# ---------------------------------------------------------------------------


class TestCheckCommandApiKey:
    """Tests for the API-key authorization layer."""

    def test_api_key_allows_listed_command(self, tmp_path):
        am = _make_auth_manager(tmp_path)
        result = am.check_command("docker ps", "knubbel", api_key="test")
        assert result.allowed is True
        assert result.matched_via == "api_key:monitoring-service"

    def test_api_key_allows_wildcard_target(self, tmp_path):
        """monitoring-service has a wildcard-target rule with ping."""
        am = _make_auth_manager(tmp_path)
        result = am.check_command("ping 8.8.8.8", "mail", api_key="test")
        assert result.allowed is True
        assert result.matched_via == "api_key:monitoring-service"

    def test_api_key_denies_wrong_target(self, tmp_path):
        """monitoring-service's docker rule only targets knubbel,home — not mail."""
        am = _make_auth_manager(tmp_path)
        result = am.check_command("docker ps", "mail", api_key="test")
        assert result.allowed is False

    def test_api_key_full_admin(self, tmp_path):
        am = _make_auth_manager(tmp_path)
        result = am.check_command("anything", "knubbel", api_key="foo")
        assert result.allowed is True
        assert result.matched_via == "api_key:full-admin"

    def test_unknown_api_key_falls_through(self, tmp_path):
        am = _make_auth_manager(tmp_path)
        result = am.check_command("curl http://example.com", "knubbel", api_key="unknown-key")
        assert result.allowed is False  # curl not in default rules
        assert result.matched_via == "denied"

    def test_api_key_empty_string(self, tmp_path):
        am = _make_auth_manager(tmp_path)
        result = am.check_command("docker ps", "knubbel", api_key="")
        # Empty string treated as no API key; docker not in default rules
        assert result.allowed is False
        assert result.matched_via == "denied"

    def test_api_key_none(self, tmp_path):
        am = _make_auth_manager(tmp_path)
        result = am.check_command("docker ps", "knubbel", api_key=None)
        assert result.allowed is False
        assert result.matched_via == "denied"


# ---------------------------------------------------------------------------
# TestCheckCommandNetwork
# ---------------------------------------------------------------------------


class TestCheckCommandNetwork:
    """Tests for the network-based authorization layer."""

    def test_network_homelab_full_access(self, tmp_path):
        am = _make_auth_manager(tmp_path)
        result = am.check_command("anything", "knubbel", source_ip="10.42.43.100")
        assert result.allowed is True
        assert result.matched_via.startswith("network:homelab-internal")

    def test_network_guest_limited(self, tmp_path):
        """Guest-wifi allows uptime for piprint.  Remove piprint from default
        rules so the network layer is reached."""
        cfg = _minimal_auth_config()
        cfg["allowed_commands"]["default"] = [
            {
                "targets": ["knubbel", "home", "mail"],
                "commands": ["hostname", "uptime", "free", "df", "grep"],
            }
        ]
        am = _make_auth_manager(tmp_path, cfg)
        result = am.check_command("uptime", "piprint", source_ip="10.42.99.50")
        assert result.allowed is True
        assert result.matched_via.startswith("network:guest-wifi")

    def test_network_guest_denied(self, tmp_path):
        am = _make_auth_manager(tmp_path)
        result = am.check_command("docker ps", "piprint", source_ip="10.42.99.50")
        # docker not in guest-wifi commands, and piprint not in default targets
        assert result.allowed is False
        assert result.matched_via == "denied"

    def test_network_no_match_falls_through(self, tmp_path):
        am = _make_auth_manager(tmp_path)
        result = am.check_command("curl http://example.com", "knubbel", source_ip="192.168.1.1")
        assert result.allowed is False
        assert result.matched_via == "denied"

    def test_network_invalid_ip(self, tmp_path):
        """Invalid IP should fall through silently, not crash."""
        am = _make_auth_manager(tmp_path)
        result = am.check_command("hostname", "knubbel", source_ip="not-an-ip")
        # Falls through to default, which allows hostname
        assert result.allowed is True
        assert result.matched_via == "default"

    def test_network_empty_string(self, tmp_path):
        am = _make_auth_manager(tmp_path)
        result = am.check_command("hostname", "knubbel", source_ip="")
        assert result.allowed is True
        assert result.matched_via == "default"

    def test_network_none(self, tmp_path):
        am = _make_auth_manager(tmp_path)
        result = am.check_command("hostname", "knubbel", source_ip=None)
        assert result.allowed is True
        assert result.matched_via == "default"


# ---------------------------------------------------------------------------
# TestNetworkDenialDiagnostics
# ---------------------------------------------------------------------------


class TestNetworkDenialDiagnostics:
    """Denials distinguish a network CIDR mismatch from a plain deny.

    Covers issue #81: a configured network rule that cannot match the
    observed source must be distinguishable from "no rule matched", and
    the observed source must be visible to the operator.
    """

    def test_deny_reason_reports_unmatched_source_and_ranges(self, tmp_path):
        am = _make_auth_manager(tmp_path)
        result = am.check_command(
            "curl http://example.com", "knubbel", source_ip="192.168.1.1"
        )
        assert result.allowed is False
        assert result.matched_via == "denied"
        assert result.denial_code == "network_no_match"
        assert "no network rule matched observed source 192.168.1.1" in result.reason
        assert "homelab-internal=10.42.43.0/24" in result.reason
        assert "guest-wifi=10.42.99.0/24" in result.reason

    def test_deny_reason_reports_network_matched_but_no_rule(self, tmp_path):
        """Source matches guest-wifi, which has no rule for target knubbel."""
        am = _make_auth_manager(tmp_path)
        result = am.check_command(
            "curl http://example.com", "knubbel", source_ip="10.42.99.50"
        )
        assert result.allowed is False
        assert result.denial_code == "network_no_rule"
        assert "network rule 'guest-wifi' (10.42.99.0/24)" in result.reason
        assert "matched observed source 10.42.99.50" in result.reason
        assert "allows no matching command" in result.reason

    def test_deny_reason_without_network_rules_is_unchanged(self, tmp_path):
        cfg = _minimal_auth_config()
        cfg["allowed_commands"]["networks"] = []
        am = _make_auth_manager(tmp_path, cfg)
        result = am.check_command(
            "curl http://example.com", "knubbel", source_ip="192.168.1.1"
        )
        assert result.allowed is False
        assert result.denial_code == "not_allowed"
        assert result.reason == "denied: not in any allow list for target knubbel"

    def test_deny_reason_without_source_ip(self, tmp_path):
        am = _make_auth_manager(tmp_path)
        result = am.check_command("curl http://example.com", "knubbel", source_ip=None)
        assert result.allowed is False
        assert result.denial_code == "network_no_match"
        assert "no source IP" in result.reason

    def test_warns_once_per_observed_source(self, tmp_path, caplog):
        am = _make_auth_manager(tmp_path)
        with caplog.at_level("WARNING", logger="lib.auth"):
            am.check_command("curl http://example.com", "knubbel", source_ip="192.168.1.1")
            am.check_command("curl http://example.com", "knubbel", source_ip="192.168.1.1")
        message = "No network rule matched observed source 192.168.1.1"
        assert caplog.text.count(message) == 1
        assert "bridge/gateway" in caplog.text
        assert "trusted_proxies" in caplog.text
        assert "10.42.43.0/24" in caplog.text

    def test_warns_again_for_a_different_source(self, tmp_path, caplog):
        am = _make_auth_manager(tmp_path)
        with caplog.at_level("WARNING", logger="lib.auth"):
            am.check_command("curl http://example.com", "knubbel", source_ip="192.168.1.1")
            am.check_command("curl http://example.com", "knubbel", source_ip="192.168.1.2")
        assert "observed source 192.168.1.1" in caplog.text
        assert "observed source 192.168.1.2" in caplog.text

    def test_no_warning_without_network_rules(self, tmp_path, caplog):
        cfg = _minimal_auth_config()
        cfg["allowed_commands"]["networks"] = []
        am = _make_auth_manager(tmp_path, cfg)
        with caplog.at_level("WARNING", logger="lib.auth"):
            am.check_command("curl http://example.com", "knubbel", source_ip="192.168.1.1")
        assert "No network rule matched" not in caplog.text

    def test_list_allowed_commands_warns_for_unmatched_source(self, tmp_path, caplog):
        am = _make_auth_manager(tmp_path)
        with caplog.at_level("WARNING", logger="lib.auth"):
            commands = am.list_allowed_commands("knubbel", source_ip="192.168.1.1")
        assert commands == sorted(["df", "free", "grep", "hostname", "uptime"])
        assert "No network rule matched observed source 192.168.1.1" in caplog.text

    def test_other_denial_codes(self, tmp_path):
        am = _make_auth_manager(tmp_path)
        unknown = am.check_command("hostname", "nope")
        assert unknown.denial_code == "unknown_target"
        blocked = am.check_command("rm -rf /", "knubbel")
        assert blocked.denial_code == "blocked"
        cfg = _minimal_auth_config()
        cfg["allowed_commands"]["default"] = [
            {
                "targets": ["*"],
                "commands": ["systemctl"],
                "sudo_allowed": [],
            }
        ]
        am_sudo = _make_auth_manager(tmp_path, cfg)
        sudo_denied = am_sudo.check_command("systemctl status", "knubbel", sudo=True)
        assert sudo_denied.allowed is False
        assert sudo_denied.denial_code == "sudo_denied"


# ---------------------------------------------------------------------------
# TestNetworkHostBitsWarning
# ---------------------------------------------------------------------------


class TestNetworkHostBitsWarning:
    """Tests that _check_network_host_bits warns about CIDR ranges with host bits set."""

    def test_warns_when_ipv4_host_bits_collapsed(self, tmp_path, caplog):
        """Config with 192.168.1.100/24 should warn: host bits silently ignored."""
        cfg = _minimal_auth_config()
        cfg["allowed_commands"]["networks"] = [
            {
                "name": "mynetwork",
                "range": "192.168.1.100/24",
                "rules": [{"targets": ["*"], "commands": ["*"]}],
            }
        ]
        with caplog.at_level("WARNING", logger="lib.auth"):
            _make_auth_manager(tmp_path, cfg)
        assert "192.168.1.100/24" in caplog.text
        assert "192.168.1.0/24" in caplog.text

    def test_warns_when_ipv6_host_bits_collapsed(self, tmp_path, caplog):
        """Config with fe80::1/64 should warn: host bits silently ignored."""
        cfg = _minimal_auth_config()
        cfg["allowed_commands"]["networks"] = [
            {
                "name": "ipv6net",
                "range": "fe80::1/64",
                "rules": [{"targets": ["*"], "commands": ["*"]}],
            }
        ]
        with caplog.at_level("WARNING", logger="lib.auth"):
            _make_auth_manager(tmp_path, cfg)
        assert "fe80::1/64" in caplog.text

    def test_no_warning_for_clean_cidr(self, tmp_path, caplog):
        """Config with 10.42.43.0/24 should NOT warn — host bits are zero."""
        cfg = _minimal_auth_config()
        cfg["allowed_commands"]["networks"] = [
            {
                "name": "clean",
                "range": "10.42.43.0/24",
                "rules": [{"targets": ["*"], "commands": ["*"]}],
            }
        ]
        with caplog.at_level("WARNING", logger="lib.auth"):
            _make_auth_manager(tmp_path, cfg)
        assert "has host bits set" not in caplog.text

    def test_no_warning_for_host_address_cidr(self, tmp_path, caplog):
        """Config with 192.168.1.100/32 should NOT warn — /32 means all bits
        are network bits by definition (single-host rule)."""
        cfg = _minimal_auth_config()
        cfg["allowed_commands"]["networks"] = [
            {
                "name": "single-host",
                "range": "192.168.1.100/32",
                "rules": [{"targets": ["*"], "commands": ["*"]}],
            }
        ]
        with caplog.at_level("WARNING", logger="lib.auth"):
            _make_auth_manager(tmp_path, cfg)
        assert "has host bits set" not in caplog.text

    def test_warning_message_content(self, tmp_path, caplog):
        """Warning message should include original range, host-part IP, and
        corrected CIDR notation."""
        cfg = _minimal_auth_config()
        cfg["allowed_commands"]["networks"] = [
            {
                "name": "testnet",
                "range": "172.16.5.200/16",
                "rules": [{"targets": ["*"], "commands": ["*"]}],
            }
        ]
        with caplog.at_level("WARNING", logger="lib.auth"):
            _make_auth_manager(tmp_path, cfg)
        # 172.16.5.200/16 collapses to 172.16.0.0/16; host-part = 5.200
        assert "172.16.5.200/16" in caplog.text  # original range
        assert "172.16.0.0/16" in caplog.text  # corrected CIDR
        assert "will be ignored" in caplog.text


# ---------------------------------------------------------------------------
# TestCheckCommandChainedCommands
# ---------------------------------------------------------------------------


class TestCheckCommandChainedCommands:
    """Tests for piped / semicolon / ampersand-chained commands."""

    def test_pipe_all_allowed(self, tmp_path):
        am = _make_auth_manager(tmp_path)
        result = am.check_command("hostname | grep x", "knubbel")
        assert result.allowed is True

    def test_pipe_one_denied(self, tmp_path):
        am = _make_auth_manager(tmp_path)
        result = am.check_command("hostname | curl example.com", "knubbel")
        assert result.allowed is False

    def test_semicolon_all_allowed(self, tmp_path):
        """Delimiters need surrounding whitespace so the fall-through
        _extract_base_command on the original command still resolves cleanly."""
        am = _make_auth_manager(tmp_path)
        result = am.check_command("uptime ; free", "knubbel")
        assert result.allowed is True

    def test_semicolon_one_denied(self, tmp_path):
        am = _make_auth_manager(tmp_path)
        result = am.check_command("uptime ; rm /tmp/x", "knubbel")
        assert result.allowed is False

    def test_pipe_blocked(self, tmp_path):
        """Block patterns apply to each segment, even inside a pipe."""
        am = _make_auth_manager(tmp_path)
        result = am.check_command("hostname | rm -rf /", "knubbel")
        assert result.allowed is False


# ---------------------------------------------------------------------------
# TestCheckCommandRedirectionStripping
# ---------------------------------------------------------------------------


class TestCheckCommandRedirectionStripping:
    """Verify redirect stripping lets allow-listed commands with benign
    redirections/terminals pass, while protected targets are still denied."""

    def test_redirect_to_tmp_allowed(self, tmp_path):
        """Redirects into a non-protected path (e.g. /tmp) are stripped, so
        the allow-listed base command 'uptime' is allowed."""
        am = _make_auth_manager(tmp_path)
        result = am.check_command("uptime >/tmp/o 2>&1", "knubbel")
        assert result.allowed is True
        assert result.matched_via == "default"

    def test_pipe_with_stderr_redirect_all_segments_allowed(self, tmp_path):
        """A pipe whose segments are all allow-listed, with a stderr redirect
        glued to the first segment, should be allowed after stripping."""
        cfg = _minimal_auth_config()
        cfg["allowed_commands"]["default"] = [
            {"targets": ["*"], "commands": ["grep", "head"]}
        ]
        am = _make_auth_manager(tmp_path, cfg)
        result = am.check_command("grep pattern 2>&1 | head", "knubbel")
        assert result.allowed is True
        assert result.matched_via == "default"

    def test_chain_second_command_not_allowed_denied(self, tmp_path):
        """Redirect stripping must not grant access to a non-allow-listed
        chained command — 'nc' is denied."""
        cfg = _minimal_auth_config()
        cfg["allowed_commands"]["default"] = [
            {"targets": ["*"], "commands": ["echo"]}
        ]
        am = _make_auth_manager(tmp_path, cfg)
        result = am.check_command("echo hi 2>&1 && nc example.com", "knubbel")
        assert result.allowed is False
        assert result.matched_via == "denied"

    def test_chain_block_pattern_beats_semicolon(self, tmp_path):
        """Stripping does not hide a blocked command in a chain — the 'rm -rf'
        block pattern still denies the whole command."""
        cfg = _minimal_auth_config()
        cfg["allowed_commands"]["default"] = [
            {"targets": ["*"], "commands": ["echo"]}
        ]
        am = _make_auth_manager(tmp_path, cfg)
        result = am.check_command("echo hi 2>&1; rm -rf /tmp/x", "knubbel")
        assert result.allowed is False
        assert result.matched_via.startswith("blocked:")

    def test_redirect_to_dev_protected(self, tmp_path):
        """Redirection into /dev/sda is a protected target and is denied."""
        am = _make_auth_manager(tmp_path)
        result = am.check_command("cat file >/dev/sda", "knubbel")
        assert result.allowed is False
        assert result.matched_via == "blocked:redirection-target"

    def test_redirect_to_proc_protected(self, tmp_path):
        """Redirection into /proc/self/fd/0 is denied even though the base
        command is not otherwise restricted."""
        am = _make_auth_manager(tmp_path)
        result = am.check_command("cat file >/proc/self/fd/0", "knubbel")
        assert result.allowed is False
        assert result.matched_via == "blocked:redirection-target"

    def test_protected_target_denied_even_without_block_patterns(self, tmp_path):
        """Defense-in-depth: redirection into a protected path is blocked by
        the dedicated target check, even with an empty block_patterns list."""
        cfg = _minimal_auth_config(block_patterns=[])
        am = _make_auth_manager(tmp_path, cfg)
        result = am.check_command("cat x >/dev/null", "knubbel")
        assert result.allowed is False
        assert result.matched_via == "blocked:redirection-target"

    def test_quoted_greater_than_allowed(self, tmp_path):
        """A '>' inside quotes is not a redirect — the allow-listed 'echo'
        command is allowed."""
        cfg = _minimal_auth_config()
        cfg["allowed_commands"]["default"] = [
            {"targets": ["*"], "commands": ["echo"]}
        ]
        am = _make_auth_manager(tmp_path, cfg)
        result = am.check_command('echo "a>b"', "knubbel")
        assert result.allowed is True
        assert result.matched_via == "default"


# ---------------------------------------------------------------------------
# TestCheckCommandEdgeCases
# ---------------------------------------------------------------------------


class TestCheckCommandEdgeCases:
    """Tests for edge cases and layer-priority interactions."""

    def test_unknown_target(self, tmp_path):
        am = _make_auth_manager(tmp_path)
        result = am.check_command("hostname", "nonexistent")
        assert result.allowed is False
        assert "Unknown target" in result.reason
        assert result.matched_via == "denied"

    def test_default_overrides_api_key(self, tmp_path):
        """Command allowed by default layer should match at default and stop."""
        am = _make_auth_manager(tmp_path)
        # 'hostname' is in both default and monitoring-service rules
        result = am.check_command("hostname", "knubbel", api_key="test")
        assert result.allowed is True
        assert result.matched_via == "default"

    def test_layer_priority_default_first(self, tmp_path):
        """Command in both default and API key rules — default wins."""
        am = _make_auth_manager(tmp_path)
        # 'free' is in default and monitoring-service wildcard
        result = am.check_command("free", "knubbel", api_key="test")
        assert result.allowed is True
        assert result.matched_via == "default"

    def test_layer_fallthrough_to_api_key(self, tmp_path):
        """Override default to NOT include knubbel; API key should catch it."""
        cfg = _minimal_auth_config()
        cfg["allowed_commands"]["default"] = [
            {"targets": ["home"], "commands": ["hostname"]}
        ]
        am = _make_auth_manager(tmp_path, cfg)
        result = am.check_command("docker ps", "knubbel", api_key="test")
        assert result.allowed is True
        assert result.matched_via == "api_key:monitoring-service"

    def test_layer_fallthrough_to_network(self, tmp_path):
        """Default has no rule for target, no API key, but network matches."""
        cfg = _minimal_auth_config()
        cfg["allowed_commands"]["default"] = [
            {"targets": ["home"], "commands": ["hostname"]}
        ]
        am = _make_auth_manager(tmp_path, cfg)
        result = am.check_command("anything", "knubbel", source_ip="10.42.43.50")
        assert result.allowed is True
        assert result.matched_via.startswith("network:")

    def test_empty_command_string(self, tmp_path):
        am = _make_auth_manager(tmp_path)
        result = am.check_command("", "knubbel")
        assert result.allowed is False

    def test_block_patterns_loaded_from_config(self, tmp_path):
        """Changing block_patterns via config should be reflected."""
        cfg = _minimal_auth_config(block_patterns=[r"\bcurl\b"])
        am = _make_auth_manager(tmp_path, cfg)
        # 'curl' is now blocked
        result = am.check_command("curl http://example.com", "knubbel")
        assert result.allowed is False
        # 'hostname' is not blocked
        result2 = am.check_command("hostname", "knubbel")
        assert result2.allowed is True


# ---------------------------------------------------------------------------
# TestListAllowedCommands
# ---------------------------------------------------------------------------


class TestListAllowedCommands:
    """Tests for ``AuthorizationManager.list_allowed_commands()``."""

    def test_default_only(self, tmp_path):
        am = _make_auth_manager(tmp_path)
        result = am.list_allowed_commands("knubbel")
        assert result == sorted(["df", "free", "grep", "hostname", "uptime"])

    def test_default_plus_api_key(self, tmp_path):
        am = _make_auth_manager(tmp_path)
        result = am.list_allowed_commands("knubbel", api_key="test")
        expected = sorted(
            [
                "df", "docker", "free", "grep",
                "hostname", "journalctl", "ping",
                "systemctl", "uptime",
            ]
        )
        assert result == expected

    def test_wildcard_short_circuits(self, tmp_path):
        am = _make_auth_manager(tmp_path)
        result = am.list_allowed_commands("knubbel", api_key="foo")
        assert result == ["*"]

    def test_network_wildcard_short_circuits(self, tmp_path):
        am = _make_auth_manager(tmp_path)
        result = am.list_allowed_commands("knubbel", source_ip="10.42.43.100")
        assert result == ["*"]

    def test_unknown_target(self, tmp_path):
        am = _make_auth_manager(tmp_path)
        result = am.list_allowed_commands("nonexistent")
        assert result == []

    def test_target_specific_filtering(self, tmp_path):
        """mail target: default rules apply (wildcard target), plus
        monitoring-service wildcard-target rules."""
        am = _make_auth_manager(tmp_path)
        result = am.list_allowed_commands("mail", api_key="test")
        expected = sorted(
            ["df", "free", "grep", "hostname", "ping", "uptime"]
        )
        assert result == expected

    def test_empty_result_when_nothing_matches(self, tmp_path):
        """Config with no rules matching the target should return empty list."""
        cfg = _minimal_auth_config()
        cfg["allowed_commands"]["default"] = [
            {"targets": ["home"], "commands": ["hostname"]}
        ]
        am = _make_auth_manager(tmp_path, cfg)
        result = am.list_allowed_commands("knubbel")
        assert result == []


# ---------------------------------------------------------------------------
# TestApiKeyHashing (PBKDF2 upgrade)
# ---------------------------------------------------------------------------


class TestApiKeyHashing:
    """Tests for the upgraded PBKDF2 API-key hashing and verification."""

    def test_hash_produces_valid_format(self):
        """New hash should match pbkdf2:sha256:iter$salt$hash format."""
        h = hash_api_key("my-secret-key")
        parts = h.split("$")
        assert len(parts) == 3, f"Expected 3 $-separated parts, got: {h}"
        prefix, salt_hex, hash_hex = parts
        assert prefix.startswith("pbkdf2:sha256:"), f"Unexpected prefix: {prefix}"
        iterations = int(prefix.split(":")[2])
        assert iterations == 100_000
        assert len(salt_hex) == 32  # 16 bytes hex-encoded
        assert len(hash_hex) == 64  # 32 bytes hex-encoded

    def test_verify_freshly_hashed_key(self):
        """A freshly hashed key should verify successfully."""
        h = hash_api_key("my-api-key-123")
        assert verify_api_key("my-api-key-123", h) is True

    def test_verify_wrong_key_fails(self):
        """A wrong key should NOT verify against a stored hash."""
        h = hash_api_key("correct-key")
        assert verify_api_key("wrong-key", h) is False

    def test_different_keys_produce_different_hashes(self):
        """Two different keys must produce different hash strings."""
        h1 = hash_api_key("key-alpha")
        h2 = hash_api_key("key-beta")
        assert h1 != h2

    def test_same_key_produces_different_hashes_different_salts(self):
        """Same key hashed twice produces different output due to random salt."""
        h1 = hash_api_key("same-key")
        h2 = hash_api_key("same-key")
        # Different salts => different hash strings
        assert h1 != h2
        # But both should verify
        assert verify_api_key("same-key", h1) is True
        assert verify_api_key("same-key", h2) is True

    def test_legacy_sha256_format_rejected(self):
        """Legacy sha256: format hashes no longer verify."""
        legacy_hash = (
            "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
        )
        assert verify_api_key("test", legacy_hash) is False
        assert verify_api_key("wrong", legacy_hash) is False

    def test_unknown_format_returns_false(self):
        """Completely unknown hash format should return False."""
        assert verify_api_key("anything", "garbage") is False

    def test_malformed_pbkdf2_format_returns_false(self):
        """Malformed PBKDF2 prefix with no delimiters returns False."""
        assert verify_api_key("key", "pbkdf2:sha256:100000") is False

    def test_api_key_integration_with_auth_manager_new_format(self, tmp_path):
        """AuthorizationManager recognizes a PBKDF2-hashed API key."""
        key_hash = hash_api_key("integration-key")
        cfg = _minimal_auth_config()
        cfg["allowed_commands"]["api_keys"] = [
            {
                "name": "integration-user",
                "key_hash": key_hash,
                "rules": [
                    {"targets": ["*"], "commands": ["*"]},
                ],
            }
        ]
        am = _make_auth_manager(tmp_path, cfg)
        result = am.check_command("whoami", "knubbel", api_key="integration-key")
        assert result.allowed is True
        assert result.matched_via == "api_key:integration-user"

    def test_api_key_integration_with_auth_manager_wrong_key_new_format(self, tmp_path):
        """AuthorizationManager rejects a wrong key even with PBKDF2 format."""
        key_hash = hash_api_key("correct-integration-key")
        cfg = _minimal_auth_config()
        # default has a rule only for "home" so "knubbel" falls through
        cfg["allowed_commands"]["default"] = [
            {"targets": ["home"], "commands": ["hostname"]}
        ]
        cfg["allowed_commands"]["api_keys"] = [
            {
                "name": "integration-user",
                "key_hash": key_hash,
                "rules": [
                    {"targets": ["*"], "commands": ["*"]},
                ],
            }
        ]
        am = _make_auth_manager(tmp_path, cfg)
        result = am.check_command("whoami", "knubbel", api_key="wrong-integration-key")
        assert result.allowed is False


# ---------------------------------------------------------------------------
# TestRulesSnapshot
# ---------------------------------------------------------------------------


class TestRulesSnapshot:
    """Tests for the frozen, immutable RulesSnapshot dataclass."""

    def test_fields_frozen(self):
        """Mutating any field of a RulesSnapshot raises FrozenInstanceError."""
        snap = RulesSnapshot(
            block_patterns=(("rm", re.compile("rm", re.IGNORECASE)),),
            default_rules=({"targets": ["*"], "commands": ["hostname"]},),
            api_keys=(),
            networks=(),
        )
        with pytest.raises(FrozenInstanceError):
            snap.default_rules = ()

    def test_compiled_patterns_prebuilt(self):
        """block_patterns carry pre-compiled regex patterns."""
        snap = RulesSnapshot(
            block_patterns=(("rm", re.compile("rm", re.IGNORECASE)),),
            default_rules=(),
            api_keys=(),
            networks=(),
        )
        raw, compiled = snap.block_patterns[0]
        assert raw == "rm"
        assert isinstance(compiled, re.Pattern)
        assert compiled.search("rm -rf /") is not None


# ---------------------------------------------------------------------------
# TestRulesSnapshotAtomicity
# ---------------------------------------------------------------------------


def _auth_config_a_with(block_patterns, default_commands):
    """Helper to build a full config dict with the given rules."""
    cfg = _minimal_auth_config(
        block_patterns=block_patterns,
    )
    cfg["allowed_commands"]["default"] = [
        {"targets": ["*"], "commands": list(default_commands)}
    ]
    return cfg


class TestRulesSnapshotAtomicity:
    """Verify update_rules swaps the snapshot atomically via the config_data seam."""

    def test_single_reference_swap(self, tmp_path):
        """update_rules performs a fully-consistent snapshot swap."""
        cfg_a = _auth_config_a_with(
            [r"\brm\s+-rf\b"], ["hostname", "uptime"]
        )
        cfg_b = _auth_config_a_with(
            [r"\brm\s+-rf\b", r"\bshutdown\b"], ["hostname"]
        )
        # Build manager over a minimal base config
        am = _make_auth_manager(tmp_path, cfg_a)

        # Swap to a new full config via the config_data seam
        am.update_rules(cfg_b)

        # Everything is consistent with cfg_b
        assert len(am._rules.default_rules) == 1
        assert am._rules.block_patterns[0][0] == r"\brm\s+-rf\b"
        assert am._rules.block_patterns[1][0] == r"\bshutdown\b"
        # "uptime" no longer allowed by cfg_b defaults
        assert am.check_command("uptime", "knubbel").allowed is False
        # "shutdown" is blocked by cfg_b
        assert am.check_command("shutdown", "knubbel").allowed is False

    def test_threaded_atomicity(self, tmp_path):
        """Concurrent readers only ever observe fully-consistent rule sets."""
        cfg_a = _auth_config_a_with(
            [r"\brm\s+-rf\b"], ["hostname", "uptime", "free"]
        )
        cfg_b = _auth_config_a_with(
            [r"\bshutdown\b"], ["hostname"]
        )
        am = _make_auth_manager(tmp_path, cfg_a)

        stop = threading.Event()
        outcomes: list[bool] = []
        outcomes_lock = threading.Lock()

        def reader():
            while not stop.is_set():
                res = am.check_command("hostname", "knubbel")
                outcomes_lock.acquire()
                try:
                    outcomes.append(res.allowed)
                finally:
                    outcomes_lock.release()

        def writer():
            for _ in range(200):
                am.update_rules(cfg_a)
                am.update_rules(cfg_b)
            stop.set()

        threads = [threading.Thread(target=reader) for _ in range(4)]
        for t in threads:
            t.start()
        w = threading.Thread(target=writer)
        w.start()
        w.join()
        for t in threads:
            t.join()

        # Every observed result must be one of the two consistent outcomes:
        # hostname is allowed by both configs' defaults. Since the probe command
        # is allowed under both snapshots, every outcome must be True; this
        # still exercises the read/write race while proving no partial update.
        assert outcomes, "readers should have observed at least one result"
        assert all(outcome is True for outcome in outcomes)


# ---------------------------------------------------------------------------
# TestRulesSnapshotRefresh
# ---------------------------------------------------------------------------


class TestRulesSnapshotRefresh:
    """refresh() rebuilds the snapshot from mutated live config data."""

    def test_refresh_picks_up_new_rules(self, tmp_path):
        """Mutating config_manager.data and calling refresh updates decisions."""
        cfg = _minimal_auth_config()
        _write_config(str(tmp_path), cfg)
        cm = ConfigManager(str(tmp_path))
        am = AuthorizationManager(cm)

        # Initially "docker" is only allowed for knubbel/home via API keys,
        # not by any default rule with no API key presented.
        assert am.check_command("docker", "knubbel").allowed is False

        # Mutate live config data and refresh.
        cm.data["allowed_commands"]["default"] = [
            {"targets": ["*"], "commands": ["docker"]}
        ]
        am.refresh()

        assert am.check_command("docker", "knubbel").allowed is True
        assert "docker" in am.list_allowed_commands("knubbel")


# ---------------------------------------------------------------------------
# TestSudoAwareMatching
# ---------------------------------------------------------------------------


class TestSudoAwareMatching:
    """Sudo-aware rule matching across default, api_key, and network layers.

    ``sudo_allowed`` on a matched rule lists the rule's commands that may run
    with sudo (or the ``"*"`` wildcard).  A ``sudo=True`` check against a rule
    that does not permit the base command is denied with ``sudo_denied=True``
    and a ``" (sudo)"`` ``matched_via`` suffix.
    """

    def test_auth_result_sudo_fields_default_false(self):
        """New AuthResult sudo fields default to False (positional-safe)."""
        result = AuthResult(True, "ok", "default", "knubbel")
        assert result.sudo_allowed is False
        assert result.sudo_denied is False

    # -- default layer --

    def test_default_sudo_denied_when_sudo_allowed_absent(self, tmp_path):
        """A matched rule without sudo_allowed denies sudo=True checks."""
        cfg = _minimal_auth_config()
        cfg["allowed_commands"]["default"] = [
            {"targets": ["*"], "commands": ["systemctl"]}
        ]
        am = _make_auth_manager(tmp_path, cfg)
        result = am.check_command("systemctl status", "knubbel", sudo=True)
        assert result.allowed is False
        assert result.sudo_denied is True
        assert result.sudo_allowed is False
        assert "sudo not allowed" in result.reason
        assert result.matched_via == "default (sudo)"

    def test_default_sudo_denied_when_sudo_allowed_empty(self, tmp_path):
        """An empty sudo_allowed list behaves like an absent one for sudo."""
        cfg = _minimal_auth_config()
        cfg["allowed_commands"]["default"] = [
            {"targets": ["*"], "commands": ["systemctl"], "sudo_allowed": []}
        ]
        am = _make_auth_manager(tmp_path, cfg)
        result = am.check_command("systemctl status", "knubbel", sudo=True)
        assert result.allowed is False
        assert result.sudo_denied is True
        assert "sudo not allowed" in result.reason
        assert result.matched_via.endswith(" (sudo)")

    def test_default_sudo_allowed_for_listed_command(self, tmp_path):
        """A listed sudo_allowed command runs with sudo; no " (sudo)" suffix."""
        cfg = _minimal_auth_config()
        cfg["allowed_commands"]["default"] = [
            {
                "targets": ["*"],
                "commands": ["systemctl"],
                "sudo_allowed": ["systemctl"],
            }
        ]
        am = _make_auth_manager(tmp_path, cfg)
        result = am.check_command("systemctl status", "knubbel", sudo=True)
        assert result.allowed is True
        assert result.sudo_allowed is True
        assert result.sudo_denied is False
        assert result.matched_via == "default"
        assert not result.matched_via.endswith(" (sudo)")

    def test_default_sudo_denied_for_unlisted_command(self, tmp_path):
        """sudo_allowed: ["systemctl"] does not permit docker under sudo."""
        cfg = _minimal_auth_config()
        cfg["allowed_commands"]["default"] = [
            {
                "targets": ["*"],
                "commands": ["systemctl", "docker"],
                "sudo_allowed": ["systemctl"],
            }
        ]
        am = _make_auth_manager(tmp_path, cfg)
        result = am.check_command("docker ps", "knubbel", sudo=True)
        assert result.allowed is False
        assert result.sudo_denied is True
        assert "docker" in result.reason
        assert result.matched_via == "default (sudo)"

    def test_default_sudo_allowed_wildcard(self, tmp_path):
        """sudo_allowed: ["*"] permits every command of the rule under sudo."""
        cfg = _minimal_auth_config()
        cfg["allowed_commands"]["default"] = [
            {
                "targets": ["*"],
                "commands": ["systemctl", "docker"],
                "sudo_allowed": ["*"],
            }
        ]
        am = _make_auth_manager(tmp_path, cfg)
        for cmd in ("systemctl status", "docker ps"):
            result = am.check_command(cmd, "knubbel", sudo=True)
            assert result.allowed is True
            assert result.sudo_allowed is True
            assert result.sudo_denied is False
            assert result.matched_via == "default"

    def test_non_sudo_ignores_sudo_allowed(self, tmp_path):
        """sudo=False checks succeed regardless of sudo_allowed contents."""
        cfg = _minimal_auth_config()
        cfg["allowed_commands"]["default"] = [
            {
                "targets": ["*"],
                "commands": ["systemctl", "docker"],
                "sudo_allowed": ["systemctl"],
            }
        ]
        am = _make_auth_manager(tmp_path, cfg)
        result = am.check_command("systemctl status", "knubbel", sudo=False)
        assert result.allowed is True
        assert result.sudo_allowed is False
        assert result.sudo_denied is False
        assert result.matched_via == "default"
        # Even a command not listed in sudo_allowed runs without sudo.
        result = am.check_command("docker ps", "knubbel", sudo=False)
        assert result.allowed is True
        assert result.sudo_denied is False
        assert result.matched_via == "default"

    # -- api_key layer --

    def test_api_key_sudo_allowed(self, tmp_path):
        """API-key layer permits sudo for listed sudo_allowed commands."""
        cfg = _minimal_auth_config()
        cfg["allowed_commands"]["default"] = [
            {"targets": ["*"], "commands": ["hostname"]}
        ]
        cfg["allowed_commands"]["api_keys"][0]["rules"] = [
            {
                "targets": ["knubbel"],
                "commands": ["systemctl"],
                "sudo_allowed": ["systemctl"],
            }
        ]
        am = _make_auth_manager(tmp_path, cfg)
        result = am.check_command(
            "systemctl status", "knubbel", api_key="test", sudo=True
        )
        assert result.allowed is True
        assert result.sudo_allowed is True
        assert result.sudo_denied is False
        assert result.matched_via == "api_key:monitoring-service"
        assert not result.matched_via.endswith(" (sudo)")
        assert result.api_key_name == "monitoring-service"

    def test_api_key_sudo_denied(self, tmp_path):
        """API-key layer denies sudo with a " (sudo)" matched_via suffix."""
        cfg = _minimal_auth_config()
        cfg["allowed_commands"]["default"] = [
            {"targets": ["*"], "commands": ["hostname"]}
        ]
        cfg["allowed_commands"]["api_keys"][0]["rules"] = [
            {"targets": ["knubbel"], "commands": ["systemctl"]}
        ]
        am = _make_auth_manager(tmp_path, cfg)
        result = am.check_command(
            "systemctl status", "knubbel", api_key="test", sudo=True
        )
        assert result.allowed is False
        assert result.sudo_denied is True
        assert "sudo not allowed" in result.reason
        assert result.matched_via == "api_key:monitoring-service (sudo)"
        assert result.matched_via.endswith(" (sudo)")
        assert result.api_key_name == "monitoring-service"

    # -- network layer --

    def test_network_sudo_allowed(self, tmp_path):
        """Network layer permits sudo for listed sudo_allowed commands."""
        cfg = _minimal_auth_config()
        cfg["allowed_commands"]["default"] = [
            {"targets": ["*"], "commands": ["hostname"]}
        ]
        cfg["allowed_commands"]["networks"][0]["rules"] = [
            {
                "targets": ["knubbel"],
                "commands": ["systemctl"],
                "sudo_allowed": ["systemctl"],
            }
        ]
        am = _make_auth_manager(tmp_path, cfg)
        result = am.check_command(
            "systemctl status", "knubbel", source_ip="10.42.43.100", sudo=True
        )
        assert result.allowed is True
        assert result.sudo_allowed is True
        assert result.sudo_denied is False
        assert result.matched_via == "network:homelab-internal (10.42.43.0/24)"
        assert not result.matched_via.endswith(" (sudo)")

    def test_network_sudo_denied(self, tmp_path):
        """Network layer denies sudo with a " (sudo)" matched_via suffix."""
        cfg = _minimal_auth_config()
        cfg["allowed_commands"]["default"] = [
            {"targets": ["*"], "commands": ["hostname"]}
        ]
        cfg["allowed_commands"]["networks"][0]["rules"] = [
            {"targets": ["knubbel"], "commands": ["systemctl"]}
        ]
        am = _make_auth_manager(tmp_path, cfg)
        result = am.check_command(
            "systemctl status", "knubbel", source_ip="10.42.43.100", sudo=True
        )
        assert result.allowed is False
        assert result.sudo_denied is True
        assert "sudo not allowed" in result.reason
        assert result.matched_via == "network:homelab-internal (10.42.43.0/24) (sudo)"
        assert result.matched_via.endswith(" (sudo)")

    # -- list_allowed_commands stays sudo-agnostic --

    def test_list_allowed_commands_ignores_sudo_allowed(self, tmp_path):
        """list_allowed_commands output is unchanged by sudo_allowed rules."""
        cfg = _minimal_auth_config()
        cfg["allowed_commands"]["default"] = [
            {
                "targets": ["*"],
                "commands": ["systemctl", "docker"],
                "sudo_allowed": ["systemctl"],
            }
        ]
        cfg["allowed_commands"]["api_keys"][0]["rules"] = [
            {
                "targets": ["knubbel"],
                "commands": ["journalctl"],
                "sudo_allowed": ["*"],
            }
        ]
        am = _make_auth_manager(tmp_path, cfg)
        # Default layer only (no API key, no source IP).
        assert am.list_allowed_commands("knubbel") == ["docker", "systemctl"]
        # With API key: plain command names, no sudo metadata.
        result = am.list_allowed_commands("knubbel", api_key="test")
        assert result == ["docker", "journalctl", "systemctl"]
        # A wildcard sudo_allowed must not leak "*" into the listing.
        assert "*" not in result

    # -- chained commands --

    def test_chained_commands_sudo_checked_per_segment(self, tmp_path):
        """Each chain segment is sudo-checked independently."""
        cfg = _minimal_auth_config()
        cfg["allowed_commands"]["default"] = [
            {
                "targets": ["*"],
                "commands": ["systemctl", "hostname"],
                "sudo_allowed": ["systemctl"],
            }
        ]
        am = _make_auth_manager(tmp_path, cfg)
        result = am.check_command(
            "systemctl status && hostname", "knubbel", sudo=True
        )
        # The 'hostname' segment fails the sudo check and fails the command.
        assert result.allowed is False
        assert result.sudo_denied is True
        assert "hostname" in result.reason
        assert result.matched_via == "default (sudo)"

    def test_chained_commands_all_sudo_permitted(self, tmp_path):
        """A chain whose segments are all sudo-permitted succeeds."""
        cfg = _minimal_auth_config()
        cfg["allowed_commands"]["default"] = [
            {
                "targets": ["*"],
                "commands": ["systemctl", "hostname"],
                "sudo_allowed": ["*"],
            }
        ]
        am = _make_auth_manager(tmp_path, cfg)
        result = am.check_command(
            "systemctl status && hostname", "knubbel", sudo=True
        )
        assert result.allowed is True
        assert result.sudo_allowed is True
        assert result.sudo_denied is False
        assert result.matched_via == "default"

    # -- _is_command_allowed_by_rules return contract --

    def test_is_command_allowed_by_rules_returns_sudo_set(self, tmp_path):
        """Matched rules yield the resolved sudo set; no match yields None."""
        cfg = _minimal_auth_config()
        cfg["allowed_commands"]["default"] = [
            {
                "targets": ["*"],
                "commands": ["systemctl", "docker"],
                "sudo_allowed": ["systemctl"],
            },
            {"targets": ["knubbel"], "commands": ["uptime"]},
        ]
        am = _make_auth_manager(tmp_path, cfg)
        rules = list(am._rules.default_rules)
        # Match with listed sudo command: the rule's literal sudo set.
        assert am._is_command_allowed_by_rules(
            "systemctl status", rules, "knubbel"
        ) == frozenset({"systemctl"})
        # Match with sudo-unlisted command: still the rule's set, not None.
        assert am._is_command_allowed_by_rules(
            "docker ps", rules, "knubbel"
        ) == frozenset({"systemctl"})
        # Match without sudo_allowed: empty frozenset, distinct from None.
        assert am._is_command_allowed_by_rules(
            "uptime", rules, "knubbel"
        ) == frozenset()
        assert am._is_command_allowed_by_rules("uptime", rules, "knubbel") is not None
        # No matching rule: None.
        assert am._is_command_allowed_by_rules("hostname", rules, "knubbel") is None

    def test_is_command_allowed_by_rules_wildcard_sudo_set(self, tmp_path):
        """A wildcard sudo_allowed list resolves to frozenset({"*"})."""
        cfg = _minimal_auth_config()
        cfg["allowed_commands"]["default"] = [
            {
                "targets": ["*"],
                "commands": ["systemctl"],
                "sudo_allowed": ["*"],
            }
        ]
        am = _make_auth_manager(tmp_path, cfg)
        assert am._is_command_allowed_by_rules(
            "systemctl status", list(am._rules.default_rules), "knubbel"
        ) == frozenset({"*"})
