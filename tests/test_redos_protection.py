"""Unit tests for the ReDoS protection module.

Covers the three defense layers implemented in :mod:`lib.redos_protection`:
static analysis (:func:`check_redos_risk`), safe compilation
(:func:`compile_safe_pattern`), and timeout-bounded matching
(:func:`safe_regex_search`).
"""

from __future__ import annotations

import re
import time

import pytest

from lib.constants import DEFAULT_REDOGS_TIMEOUT_SECONDS, REDOGS_DANGEROUS_PATTERNS
from lib.exceptions import RegexTimeoutError
from lib.redos_protection import check_redos_risk, compile_safe_pattern, safe_regex_search


class _SleepingMatch:
    """Fake compiled pattern whose ``.search`` sleeps past any sane timeout.

    Mimics the two attributes ``safe_regex_search`` touches on its argument:
    ``pattern`` (used for the timeout WARNING) and ``search`` (never returns
    in time).
    """

    pattern = "(always-timeout)"

    def search(self, text: str) -> None:  # pragma: no cover - never returns
        time.sleep(10.0)
        return None  # type: ignore[unreachable]


# ---------------------------------------------------------------------------
# Static analysis -- check_redos_risk
# ---------------------------------------------------------------------------


class TestCheckRedosRisk:
    """Known dangerous constructs are flagged, safe patterns are not."""

    @pytest.mark.parametrize(
        "dangerous",
        [
            "(a+)+",   # nested quantifiers: star/plus on a group
            "(a*)*",   # nested quantifiers: star on a group
            "(a+)*",   # nested quantifiers: mixed
            "(a*)+",   # nested quantifiers: mixed
            "(a|a)+",  # overlapping alternation with a quantifier
            "(ab|a)+", # overlapping alternation with a quantifier
            "(a+)+x",  # nested quantifier embedded in a larger pattern
        ],
    )
    def test_dangerous_patterns_detected(self, dangerous: str) -> None:
        reason = check_redos_risk(dangerous)
        assert reason is not None
        assert "e.g." in reason  # a human-readable risk description

    @pytest.mark.parametrize(
        "safe",
        [
            r"\bsudo\b",        # simple word boundary
            r"[a-z]+",          # character class (no wrapping group quantifier)
            r"^rm\s+-rf$",      # anchored command
            r"(dev|proc|sys)",  # alternation without a quantifier
            r"\b(\w+)\s+\1\b",  # backreferences (no ReDoS risk)
            r"[~/]*/(dev|proc|sys)/",  # protected-path style pattern
        ],
    )
    def test_safe_patterns_pass(self, safe: str) -> None:
        assert check_redos_risk(safe) is None

    def test_empty_string_passes(self) -> None:
        assert check_redos_risk("") is None

    def test_returns_first_risk_reason(self) -> None:
        reasoning = check_redos_risk("(a+)+")
        assert reasoning == "nested quantifiers (e.g. (a+)+)"


# ---------------------------------------------------------------------------
# Safe compilation -- compile_safe_pattern
# ---------------------------------------------------------------------------


class TestCompileSafePattern:
    """compile_safe_pattern returns a working pattern with the safety flag."""

    def test_compiles_valid_pattern_with_ignorcease(self) -> None:
        compiled = compile_safe_pattern(r"\bsudo\b", re.IGNORECASE)
        assert compiled is not None
        assert compiled.search("  SUDO  ") is not None
        assert compiled.search("unsudoed") is None

    def test_flags_include_limited_time_when_available(self) -> None:
        # CPython exposes no re.LIMITED_TIME (checked on 3.13/3.14); if a
        # runtime does provide it, compile_safe_pattern must OR it in.
        compiled = compile_safe_pattern(r"a+")
        if hasattr(re, "LIMITED_TIME"):
            assert compiled.flags & int(re.LIMITED_TIME)  # type: ignore[attr-defined]
        else:
            # Without the flag the pattern still compiles and matches.
            assert compiled.search("aaa") is not None

    def test_invalid_regex_raises(self) -> None:
        with pytest.raises(re.error):
            compile_safe_pattern("(unclosed")

    def test_detectors_themselves_are_valid(self) -> None:
        """The bundled detector patterns must be compilable on all versions."""
        for detector in REDOGS_DANGEROUS_PATTERNS:
            assert re.compile(detector) is not None


# ---------------------------------------------------------------------------
# Timeout-bounded matching -- safe_regex_search
# ---------------------------------------------------------------------------


class TestSafeRegexSearch:
    """safe_regex_search matches normally but never hangs on slow patterns."""

    def test_normal_match(self) -> None:
        compiled = compile_safe_pattern(r"\buname\b")
        result = safe_regex_search(compiled, "uname -a")
        assert result is not None
        assert result.group() == "uname"

    def test_normal_non_match(self) -> None:
        compiled = compile_safe_pattern(r"\buname\b")
        assert safe_regex_search(compiled, "hostname") is None

    def test_slow_match_times_out_by_raising(self) -> None:
        """A search that overruns the timeout raises promptly (no hang), and a
        hung worker thread never blocks the caller."""

        start = time.monotonic()
        # type: ignore[arg-type] -- intentionally passing a fake pattern-like.
        with pytest.raises(RegexTimeoutError, match="exceeded the 0.05s"):
            safe_regex_search(
                _SleepingMatch(), "input", timeout=0.05  # type: ignore[arg-type]
            )
        elapsed = time.monotonic() - start

        assert elapsed < 5.0  # raised promptly rather than blocking

    def test_timeout_logs_warning(self, caplog) -> None:
        """A timed-out match is logged at WARNING: fail-closed must be visible."""

        with caplog.at_level("WARNING", logger="lib.redos_protection"):
            with pytest.raises(RegexTimeoutError):
                # type: ignore[arg-type] -- fake pattern-like.
                safe_regex_search(
                    _SleepingMatch(), "input", timeout=0.05  # type: ignore[arg-type]
                )

        assert "exceeded the 0.05s match timeout" in caplog.text
        assert "(always-timeout)" in caplog.text

    def test_does_not_build_an_executor_per_call(self, monkeypatch) -> None:
        """Matching reuses the shared module pool (CODE-005): constructing a
        ThreadPoolExecutor inside safe_regex_search must fail the test."""

        def _forbid_executor(*args, **kwargs) -> None:
            raise AssertionError(
                "ThreadPoolExecutor must not be constructed per call"
            )

        monkeypatch.setattr(
            "lib.redos_protection.ThreadPoolExecutor", _forbid_executor
        )
        compiled = compile_safe_pattern(r"\buname\b")
        assert safe_regex_search(compiled, "uname -a") is not None

    def test_default_timeout_constant_is_positive(self) -> None:
        assert DEFAULT_REDOGS_TIMEOUT_SECONDS > 0
