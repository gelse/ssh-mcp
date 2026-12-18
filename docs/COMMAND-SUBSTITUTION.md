# Command and Process Substitution: Resolution vs Flat-Deny

**Issue:** [#91](https://github.com/gelse/ssh-mcp/issues/91)  
**Status:** Investigation complete — recommendation: **keep flat-deny**  
**Date:** 2026-12-18

## Recommendation

**Keep the current flat-deny behaviour** in
[`check_dangerous_patterns()`](../lib/command_security.py) for `$()`,
backticks, `<(…)` and `>(…)`. Newline and carriage-return injection stay
flat-denied as well.

Resolving embedded commands and running them through the normal
authorization chain is technically possible, but the security boundary would
become a hand-written shell parser that must not disagree with the target's
login shell. The convenience gain is small under this project's
token-prefix allow-list model, while the parser, re-authorization, sudo,
redirect and test matrix costs are substantial. The fail-closed flat-deny
check remains the smallest correct control.

Operators who need a legitimate command containing process substitution
should allow a small wrapper script on the target (the alternative already
noted in PR #90) rather than weakening the global shell-syntax check.

## Current Behaviour

The dangerous-pattern layer is an unconditional substring scan on the **raw**
command at authorization step 2b, before the redirection-target guard,
`strip_redirects()` and segmentation. It denies:

- `$(` command substitution;
- `` ` `` backtick substitution;
- `<(` and `>(` process substitution (including fd-prefixed forms such as
  `2>(cmd)`);
- `\n` and `\r`.

The command is then sent verbatim through Paramiko's `exec_command()`, which
leaves parsing and expansion to the SSH target's login shell. The server does
not know or control whether that shell is `bash`, `zsh`, `dash`, BusyBox
`ash` or another implementation; process substitution, for example, is not
POSIX and is unsupported by `sh`/`dash`/BusyBox `ash`.

Two properties of the existing authorization model matter for the cost
analysis:

- Allow-list entries match as a **token prefix** of the command; arguments
  after the matched prefix are unrestricted.
- Chained segments (`|`, `&&`, `;`, …) are already re-authorized
  individually, and redirections are stripped only for segmentation (their
  targets are covered by the separate protected-path guard, not by allow
  rules).

## 1. Parsing and Extraction

`shlex.split()` cannot be used to locate substitutions. It is a tokenizer,
not a shell parser: it strips quotes, so `echo '$(id)'` and `echo $(id)`
produce the same token list even though only the second executes `id`. It
does not understand command/process substitution boundaries, nested
substitution, `$((…))` arithmetic, `${…}` parameter expansion, `$'…'`
quoting, here-documents or line continuations.

A resolve implementation therefore needs its own stateful scanner that:

- tracks single quotes, double quotes, backslash escapes and command/
  argument positions;
- extracts balanced `$(…)`, backtick, `<(…)` and `>(…)` spans, including
  nested and mixed forms such as `$(cat <(sort f))`;
- distinguishes `$((…))` arithmetic from `$()` substitution;
- works on arbitrary nesting without recursion exhaustion;
- fails closed on unbalanced or unsupported syntax, with an explicit maximum
  depth, substitution count and input length.

There is an unavoidable **shell-dialect gap**: the scanner runs in the
mcp-ssh process, while execution is performed by an unknown remote login
shell. A construct the scanner treats as inert or as part of an argument but
the remote shell expands into a command is a fail-open bypass. A conservative
superset scanner (for example, extracting substitutions even inside single
quotes) reduces that risk but still cannot prove equivalence with every
target shell, and increases false denials.

## 2. Authorization Semantics

A resolve design would replace step 2b, not add to it. For each command:

1. Extract inner commands from every substitution in the raw command.
2. Recursively run the **full** authorization chain for each inner command —
   `block_patterns`, dangerous-pattern scan (with depth limit), redirection
   guard, segmentation, default/API-key/network rules — under the same
   target, source IP and API key.
3. Authorize the **outer** command on a skeleton in which substitution spans
   are replaced by inert placeholder tokens, while still running
   `block_patterns` and the redirection-target guard on the raw input.
4. Fail closed if a substitution appears in **command position** or glued to
   the command name (`$(echo ls) -la`, `foo$(id)`): the actual command name
   is only known at runtime.
5. Keep recursion depth and total work bounded.

Important semantic details:

- **Sudo:** the remote shell evaluates substitutions before starting `sudo`,
  so inner commands run as the SSH user, not as root, even when the outer
  call has `sudo=True`. Inner commands must therefore be authorized with
  `sudo=False`; only the outer command uses the rule's `sudo_allowed` grant.
  A literal `sudo` inside a substitution remains subject to
  `block_patterns` and cannot inherit the outer sudo permission.
- **Quoted occurrences:** treating a quoted `$(…)` as literal is unsafe when
  an allow-listed interpreter receives the string (`sh -c '$(id)'`,
  `bash -c …`). A robust design would have to extract and check potential
  substitutions in quoted text too, which removes much of the claimed
  convenience gain.
- **`strip_redirects()` / segmentation:** the current redirect stripper
  removes `>(…)` as if it were a file redirection and leaves `<(...)` as an
  argument, so substitution extraction must happen first and the skeleton
  must be passed through the redirect guard and segmentation.
- **Redirection targets:** inner commands can contain redirects; the guard
  and rule checks must apply to each inner command, and the outer skeleton
  must still receive the redirect-target guard.

## 3. Security Analysis

### What flat-deny prevents today

The current check rejects every occurrence of the shell constructs that can
launch a hidden command, regardless of quoting or which allow-listed command
contains them. This is what closed SEC-001: `cat <(whoami)` was executed
under an allow-listed `cat` even though `whoami` never appeared as a command
segment. It also catches command-position substitution and fd-prefixed
process substitution without needing to model shell grammar.

### What resolve-and-filter would add, and its risks

Under a resolved model, the following become possible that are impossible
today (provided both outer and inner commands are allow-listed):

- Legitimate uses such as `diff <(sort a) <(sort b)` and
  `tee >(grep pattern > /tmp/out)` pass.
- Output of one allowed command can be injected as **arguments** of another
  allowed command (`curl -H "X-Token: $(cat token)"`, unquoted word
  splitting/globbing). With command-prefix rules and unrestricted arguments,
  much of this is already reachable via literals, pipes and temporary files,
  but the resulting argv is less visible in the audit log: the log records
  the raw substitution text, not what the inner command actually produced.
- Process substitution runs inner commands **concurrently** and passes a
  `/dev/fd` path or FIFO to the outer command; `>(…)` gives the outer command
  a writer supplied by an inner command. This adds side-effect timing and
  resource/fan-out considerations (and `>(…)` would no longer be inertly
  swallowed by the redirect stripper).

The main new failure mode is **parser differential**: if the scanner misses
or mis-parses a syntax the remote shell executes, the inner command never
reaches the recursive check and the request is allowed. A custom parser
handling quotes, nesting, backticks, heredocs and shell dialect differences
is exactly the component where a single gap becomes a bypass; the flat
substring check has no such gap.

The resolved model also does **not** improve the residual risk of
allow-listed interpreters (`sh -c`, `awk`, `find -exec`, `xargs`, `env`,
Python/Perl one-liners) or of unrestricted arguments. Those already can
execute arbitrary commands if an operator grants them, independently of
substitution. Resolution must not be presented as making such rules safe.

### Verdict

Flat-deny is the stronger, simpler control. Resolve-and-filter is only
defensible as an explicitly opt-in mode with a dedicated fail-closed parser,
complete recursive re-authorization, depth/work limits and a shell-dialect
test matrix. No security capability is gained by resolution; the benefit is
convenience for a small set of legitimate commands.

## 4. Configuration Surface (if ever implemented)

If a future issue adopts resolve-and-filter, the recommended surface is a
global setting, for example:

```json
"settings": {
  "dangerous_pattern_mode": "deny"
}
```

- Values: `deny` (default) or `resolve`.
- **Backward compatibility:** `deny` preserves the current behaviour and no
  config migration is needed; absent keys fall back to `deny`. Making
  resolution the default would be an unjustified behaviour and security
  change and would require a migration/deprecation path.
- Newline/CR injection stays flat-denied in both modes.
- A per-rule or per-target toggle would add combinatorial complexity to a
  parser-level decision made before rule matching and is not recommended.
- The setting would need entries in `SETTING_KEY_TYPES` (or the nested
  settings validator), `default-config.json`, `config.schema.json`,
  `tests/test_config_schema.py`, `docs/CONFIGURATION.md`, and the Config API
  settings form if exposed there. Hot-reload should rebuild the parser mode
  with the rules snapshot.

## 5. Effort Estimate (resolve-and-filter, if revisited)

Rough estimate for one experienced engineer familiar with the codebase:

| Area | Estimate | Main work |
|------|----------|-----------|
| Implementation | 5–8 days | Stateful shell scanner/extractor with quote, escape, nesting, arithmetic/backtick/heredoc handling; skeleton substitution; fail-closed depth/count/length caps; auth integration; sudo/redirect/segmentation wiring; diagnostics |
| Unit tests | 2–3 days | Extraction and malformed-input tables, quoting/nesting cases, both modes, recursion limits, block-pattern/redirect/segmentation/sudo interactions, randomized parser cases |
| Integration tests | 1–2 days | End-to-end allowed/denied cases including SEC-001 regressions (`cat <(whoami)` still denied), quoted literal handling, inner unprivileged under outer sudo, timeout/concurrency behaviour across test targets (bash vs `sh`/ash) |
| Docs | 1–2 days | Rewrite `docs/SECURITY.md` §2 with the compare-models analysis, `ARCHITECTURE.md` flow, `README.md`/`docs/CONFIGURATION.md` setting, `CHANGELOG.md` |
| Config schema | 0.5–1 day | Setting default/validation, schema and schema-sync tests, dashboard/settings display if applicable |
| Migration | 0.25–0.5 day | None required for optional default `deny`; add compatibility tests and documentation |
| **Total** | **~9–16 person-days (2–3 weeks)** | Before merge: security review of the parser and shell-dialect test evidence |

This estimate excludes follow-up bug-fixing from parser edge cases found
after release. For comparison, **keeping flat-deny** costs no code, test,
schema or migration changes; only this design note and the cross-reference in
[`docs/SECURITY.md`](SECURITY.md) are required.

## Decision

Keep flat-deny. Revisit only if a concrete operator use case cannot be met
with an allow-listed wrapper script and the project accepts shipping an
opt-in resolved mode with the parser and test investment above. Because the
recommendation is not to implement, no follow-up implementation issue is
opened from this investigation.
