"""ReDoS protection for user-provided regex patterns.

Provides three complementary layers of defense against catastrophic
backtracking (ReDoS) on operator-supplied ``block_patterns``:

1. Static analysis (:func:`check_redos_risk`) that scans a pattern source
   string for known dangerous constructs at config load, rejecting clearly
   unsafe patterns before they ever reach runtime.
2. Safe compilation (:func:`compile_safe_pattern`) that applies the
   :data:`re.LIMITED_TIME` engine flag on runtimes that expose it.  No
   CPython release does (checked on 3.13 and 3.14), so this layer is a
   compatibility guard -- layer 3 is the actual time bound.
3. A timeout-bounded matcher (:func:`safe_regex_search`) that runs
   ``compiled.search()`` on a shared bounded worker pool with a hard
   wall-clock limit as a last-resort safety net; a search that exceeds the
   limit (or waits behind saturated workers) raises
   :class:`~lib.exceptions.RegexTimeoutError` (logged at WARNING), and the
   authorization layer then fails **closed** -- the command is denied.

These are best-effort heuristics; they are intentionally conservative.  The
runtime timeout is the true guarantee that no single command evaluation can
block the authorization thread pool indefinitely, and an indeterminate
check denies the command instead of passing it.
"""

from __future__ import annotations

import logging
import re
from concurrent.futures import ThreadPoolExecutor, TimeoutError as _FuturesTimeout

from lib.constants import (
    DEFAULT_REDOGS_TIMEOUT_SECONDS,
    REDOGS_DANGEROUS_PATTERNS,
    REDOGS_MATCH_EXECUTOR_MAX_WORKERS,
    REDOGS_MATCH_EXECUTOR_THREAD_PREFIX,
)
from lib.exceptions import RegexTimeoutError

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Static analysis
# ---------------------------------------------------------------------------


def check_redos_risk(pattern: str) -> str | None:
    """Scan *pattern* for known ReDoS-prone constructs.

    Each entry of :data:`REDOGS_DANGEROUS_PATTERNS` is matched against the
    raw *pattern* source text.  If any detector fires, a human-readable risk
    description is returned; otherwise ``None`` indicates no apparent risk.

    Args:
        pattern: The raw regex source string to inspect (not yet compiled).

    Returns:
        A risk description string if a dangerous construct was detected, or
        ``None`` if the pattern passes the static heuristic scan.
    """
    risk_reasons: tuple[str, ...] = (
        "nested quantifiers (e.g. (a+)+)",
        "overlapping alternation with a quantifier (e.g. (a|a)+)",
        "quantified dot-star group (e.g. (.*a){n})",
    )
    for detector, reason in zip(REDOGS_DANGEROUS_PATTERNS, risk_reasons):
        if re.search(detector, pattern):
            return reason
    return None


# ---------------------------------------------------------------------------
# Safe compilation
# ---------------------------------------------------------------------------


def compile_safe_pattern(pattern: str, flags: int = 0) -> re.Pattern[str]:
    """Compile *pattern*, applying :data:`re.LIMITED_TIME` where it exists.

    CPython exposes no ``re.LIMITED_TIME`` attribute (checked on 3.13 and
    3.14), so on today's interpreters the pattern is compiled with *flags*
    only; the flag is applied purely as a compatibility guard for a runtime
    that does provide it.  The :func:`safe_regex_search` timeout wrapper is
    the actual safety net.

    Args:
        pattern: The regular expression source to compile.
        flags: Additional compilation flags (defaults to ``0``).

    Returns:
        A compiled :class:`re.Pattern`, with the engine time-limit flag set
        only where the runtime supports it.

    Raises:
        re.error: If *pattern* is not a valid regular expression.
    """
    if hasattr(re, "LIMITED_TIME"):
        flags |= int(re.LIMITED_TIME)  # type: ignore[attr-defined]
    return re.compile(pattern, flags)


# ---------------------------------------------------------------------------
# Timeout-bounded matching
# ---------------------------------------------------------------------------

_MATCH_EXECUTOR = ThreadPoolExecutor(
    max_workers=REDOGS_MATCH_EXECUTOR_MAX_WORKERS,
    thread_name_prefix=REDOGS_MATCH_EXECUTOR_THREAD_PREFIX,
)
"""Shared pool for timeout-bounded pattern matches.

Built once at module import; worker threads spawn lazily on the first
submit, so importing this module stays free of side effects.  Reusing one
bounded pool removes the per-call ``ThreadPoolExecutor`` construction and,
more importantly, bounds the number of workers a pathological pattern can
occupy (CODE-005).
"""


def safe_regex_search(
    compiled: re.Pattern[str],
    text: str,
    timeout: float = DEFAULT_REDOGS_TIMEOUT_SECONDS,
) -> re.Match[str] | None:
    """Run ``compiled.search(text)`` with a hard wall-clock *timeout*.

    The search runs on the shared :data:`_MATCH_EXECUTOR` worker pool.  If
    it does not return within *timeout* seconds -- including time spent
    queued behind busy workers -- the wait is abandoned and
    :class:`~lib.exceptions.RegexTimeoutError` is raised.  The caller treats
    that as an *indeterminate* check and fails **closed** (the command is
    denied): with a shared pool, returning "no match" on timeout would let
    an attacker who keeps every worker busy skip the block-pattern deny
    layer for all clients.  Each timeout is logged at WARNING naming the
    pattern so the operator can repair it.

    Args:
        compiled: A pre-compiled (ideally via :func:`compile_safe_pattern`)
            regular expression.
        text: The string to search.
        timeout: Maximum seconds to wait for the search to complete.

    Returns:
        The first :class:`re.Match` found, or ``None`` if there is no match.

    Raises:
        RegexTimeoutError: If the search does not finish within *timeout*
            seconds (pattern too slow or the shared pool is saturated).
    """
    def _run() -> re.Match[str] | None:
        return compiled.search(text)

    future = _MATCH_EXECUTOR.submit(_run)
    try:
        return future.result(timeout=timeout)
    except _FuturesTimeout:
        # Indeterminate result: fail closed in the caller (deny) rather
        # than skipping the pattern -- with a shared pool, a "no match"
        # here would be a global fail-open a saturation attacker could
        # trigger for every client.
        logger.warning(
            "Block pattern %r exceeded the %.2fs match timeout; the check "
            "is indeterminate (fail-closed).",
            compiled.pattern,
            timeout,
        )
        # Drop a task that has not started yet; a running search is left to
        # finish on its worker (the pool bounds how many can pile up).
        future.cancel()
        raise RegexTimeoutError(
            f"pattern {compiled.pattern!r} exceeded the {timeout:.2f}s "
            "match timeout"
        ) from None
