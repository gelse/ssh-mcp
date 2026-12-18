# Security Model

This document describes the security architecture of the SSH MCP server, the
threats it mitigates, and how to configure and operate it securely.

---

## Table of Contents

- [Transport Security](#transport-security)
- [API Key Authentication](#api-key-authentication)
- [Command Authorization](#command-authorization)
- [Input Sanitization](#input-sanitization)
- [Path Traversal Prevention](#path-traversal-prevention)
- [Rate Limiting](#rate-limiting)
- [Network Authorization](#network-authorization)
- [Secure Defaults](#secure-defaults)
- [Log Target Security](#log-target-security)
- [Configuration Hardening](#configuration-hardening)
- [Client IP Extraction](#client-ip-extraction)
- [Config API Session Management](#config-api-session-management)
- [Vulnerability Reporting](#vulnerability-reporting)

---

## Transport Security

**The SSH MCP server is designed to run behind a TLS-terminating reverse proxy
(e.g. nginx, Caddy, Traefik).** The built-in HTTP server listens on
`[::]:8080` (dual-stack, both IPv4 and IPv6) in plain HTTP. Exposing it
directly to untrusted networks without TLS will leak API keys in transit.

Recommended deployment pattern:

```
Client  ──[HTTPS]──►  Reverse Proxy  ──[HTTP]──►  mcp-ssh :8080
```

The reverse proxy should:

- Terminate TLS with a valid certificate.
- Forward `X-Forwarded-For` so that it **ends with the real client IP** and
  list the proxy itself in `settings.trusted_proxies`. Both styles are
  handled: *overwrite* (`proxy_set_header X-Forwarded-For $remote_addr;`)
  and *append* (`$proxy_add_x_forwarded_for`, Traefik's default). Never
  pass a client-supplied header through unmodified — the server selects
  the rightmost untrusted hop, which must be the real client.
- (Optional) Enforce IP allowlisting for the `/mcp` path at the proxy level.

### Client IP Extraction

The effective client IP used for rate limiting and network authorization is
resolved by [`lib/request_context.py`](../lib/request_context.py) from two
sources, in order:

1. **`X-Forwarded-For` header** — but **only** when the direct connection peer
   is listed in the `settings.trusted_proxies` configuration list. An empty
   `trusted_proxies` list (the default) means **no proxy is trusted** and the
   header is ignored entirely, falling back to the direct peer IP.
2. **Direct peer IP** (`request.client.host`) — used whenever the header is
   absent, untrusted, malformed, or empty.

When the header is honored, the client address is selected as the
**rightmost untrusted hop**:

- The comma-separated hops are walked from the right — the end the closest
  proxy appended — and the first valid address that is **not** in
  `trusted_proxies` is used. Hops that are themselves trusted proxies
  (intermediary proxies in a chain append their own address) and malformed
  hops are skipped.
- This is correct for both proxy styles: *overwrite* proxies
  (`proxy_set_header X-Forwarded-For $remote_addr;`) present a single hop,
  and *append* proxies (Traefik's default, nginx
  `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`) present
  `<client-supplied…, real-client>`, where the rightmost untrusted hop is
  the real client. A client that sends `X-Forwarded-For: 10.1.2.3` through
  such a proxy therefore resolves to the proxy-appended real client —
  spoofed values cannot choose the IP used for network authorization,
  rate-limit keying, or audit logging.
- If every hop is a trusted proxy, the leftmost hop is used. If the header
  carries no usable entry at all, `FALLBACK_CLIENT_IP` is used — the direct
  peer is deliberately *not* used as a fallback in that case, because it
  would be the proxy itself.

The extracted value is always normalized and validated using the standard
library `ipaddress` module:

- **Invalid IPs are rejected.** Values that fail `ipaddress.ip_address()` (for
  example `not-an-ip`, `999.999.999.999`, or trailing garbage) are discarded
  and the caller falls back to `FALLBACK_CLIENT_IP`.
- **IPv4-mapped IPv6 is collapsed.** `::ffff:192.168.1.1` is normalized to
  `192.168.1.1` so that IPv4 addresses carried over IPv6 do not bypass
  IPv4-based allowlists or rate-limit keys.
- **Whitespace is trimmed.** Leading/trailing whitespace around each
  `X-Forwarded-For` entry is removed before validation; empty entries are
  dropped.
- **Untrusted headers are ignored.** If the direct peer is not in
  `trusted_proxies`, the `X-Forwarded-For` header is never honored, defeating
  spoofed-header attacks against the rate limiter and network authorization.

`trusted_proxies` entries are validated at config load time with
`ipaddress.ip_address()` and normalized the same way, so only syntactically
valid IP addresses can be trusted.

---

## API Key Authentication

### Hashing

API keys stored in the configuration file are hashed using **PBKDF2-HMAC-SHA256**
with 100,000 iterations and a 16-byte random per-key salt. The stored format is:

```
pbkdf2:sha256:100000$<salt_hex>$<hash_hex>
```

Legacy SHA-256 hashes (prefixed `sha256:`) are **no longer accepted**:
`verify_api_key()` recognizes only the PBKDF2 format, and the config
validator rejects a `sha256:` `key_hash` at load time. A stored hash
cannot be upgraded without the plaintext key, so a config that still
contains one must re-issue those API keys with `hash_api_key()`.

### Timing Safety

Key comparison uses [`secrets.compare_digest()`] to resist timing side-channel
attacks. An attacker cannot determine how close a guess is by measuring
response time.

### Best Practices

- Generate API keys with at least 128 bits of entropy (e.g. `openssl rand -hex 32`).
- Store only hashes in `config.json` — never plaintext keys.
- Rotate keys regularly, especially if a key may have been exposed.
- Re-issue any API key whose config still holds a `sha256:` hash — such
  configs no longer load, and the hash cannot be upgraded without the
  plaintext key.

### Format Validation

Before comparison, raw API keys submitted by clients are validated for
syntactic safety by [`lib/request_context.py`](../lib/request_context.py):

- **Non-empty** — empty or missing keys are rejected immediately.
- **Printable non-space ASCII only** — every byte must be in the
  `0x21`–`0x7E` range, rejecting control characters (e.g. `\x1f`),
  the space character (`0x20`), and non-ASCII bytes (e.g. `café`).
  This excludes spaces so that keys can be safely embedded in HTTP
  headers (e.g. `Authorization: Bearer <key>`) without ambiguous
  tokenisation.
- **Maximum length** — keys must not exceed `MAX_API_KEY_LENGTH` (default:
  1024 characters).

This prevents injection of control characters or extremely long strings into
the API key comparison path.


[`secrets.compare_digest()`]: https://docs.python.org/3/library/secrets.html#secrets.compare_digest

---

## Command Authorization

The authorization engine uses a **layered decision chain** evaluated in order:

```
block_patterns
  → dangerous patterns
  → redirection-target guard
  → strip redirectors
  → command segmentation
  → default
  → api_key
  → network
  → deny
```

All rules are compiled once into an immutable, frozen `RulesSnapshot`
(`block_patterns`, `default` rules, API-key rules, and network rules) and swapped
atomically as a single reference assignment on reload. A reader therefore never
observes a partially-updated rule set, even while the config is being hot-reloaded.
Rule commands are pre-tokenized into per-rule token sequences at the same build
point, so the hot path only tokenizes the incoming command once per segment.

The whole chain evaluates one **target** — the tool call's `server_name`
argument, which must be a key in `ssh_targets`. Rules match it under `targets`,
and `AuthResult.target` reports it.

### 1. Block Patterns (`block_patterns`)

Regex patterns defined in `config.json` that unconditionally deny commands
matching destructive or dangerous operations. Examples:

| Pattern               | Blocks                                      |
|-----------------------|---------------------------------------------|
| `\bsudo\b`            | Privilege escalation via sudo               |
| `\brm\s+-rf\b`        | Recursive forced deletion                   |
| `\bdd\s+if=`          | Direct disk writes                          |
| `\bshutdown\b`        | System shutdown                             |
| `\breboot\b`          | System reboot                               |

#### ReDoS Protection

Because `block_patterns` are evaluated against every command, a pathological
pattern could otherwise become a denial-of-service vector (catastrophic
backtracking). Three defense layers mitigate this:

1. **Load-time static screening** — each pattern is scanned by
   `check_redos_risk()` for known ReDoS-prone constructs (nested quantifiers like
   `(a+)+`, overlapping alternation like `(a|a)+`, and quantified dot-star groups
   like `(.*a){n}`). A risky pattern invalidates the whole config and is rejected.
2. **Engine time limit — compatibility only** — `re.LIMITED_TIME` is applied
   only where a runtime exposes it. No CPython release does (checked on 3.13
   and 3.14), so this compile-time flag is **not relied on**; the timeout
   wrapper in layer 3 is the actual time bound.
3. **Hard timeout on match — fail closed** — every block-pattern match runs
   through `safe_regex_search()`, which executes the search on a shared
   bounded worker pool (`REDOGS_MATCH_EXECUTOR_MAX_WORKERS` threads) and
   gives up past a wall-clock timeout. A timeout — including time spent
   queued behind workers still running earlier timed-out searches — raises
   `RegexTimeoutError`, and the authorization layer **denies the command**:
   an indeterminate check fails closed rather than being recorded as "no
   match", so an attacker cannot saturate the shared pool to disable the deny
   layer for every client. Each timeout is logged at **WARNING** with the
   offending pattern, so a pattern that stops working is visible to the
   operator. The trade-off is explicit: a pattern that slips past the layer-1
   screen yet backtracks pathologically can be used to cause command
   **denials** (an availability cost), never bypasses. Keep `block_patterns`
   free of backtracking-prone constructs — the load-time screen rejects the
   known shapes.

### 2. Dangerous Shell Patterns

Before any rule evaluation, commands are scanned for shell metacharacters
that enable injection:

- `$()` — command substitution
- Backticks — deprecated command substitution
- `<(...)` / `>(...)` — bash/zsh process substitution, which runs the command
  inside the parentheses as a hidden subprocess and passes its output (or
  input) as a file path (`cat <(whoami)`, `ls >(tee /tmp/out)`) — the
  executed command never appears as a command segment, so it would bypass
  the allow-list entirely
- `\n` / `\r` — newline injection

These patterns are **always denied**, regardless of quoting or context.
Process substitution is matched as the literal substrings `<(` and `>(`,
which also catches fd-prefixed forms such as `2>(f)`; a plain redirect to a
path (`ls > /tmp/x`) contains no `>(` and stays unaffected.

Flat-deny was evaluated against a resolve-and-filter model (extract inner
commands and run them through the authorization chain). The investigation
and effort estimate are in
[Command Substitution Analysis](COMMAND-SUBSTITUTION.md); the decision is to
**keep flat-deny** because resolution would turn this layer into a custom
shell parser whose dialect must match the target's login shell, while
providing no new security capability. Newline/CR injection stays flat-denied
regardless of any future setting.

### 3. Command Segmentation

Multi-segment commands joined by pipes (`|`), semicolons (`;`), or `&&`/`||`
are split into individual segments. **Each segment runs through the full
authorization chain independently.** If any segment is denied, the entire
command is denied.

Before segmentation, unquoted redirection operators and their targets are
**stripped from the command** (`strip_redirects`). This prevents a
"phantom-segment" denial where a redirection such as `2>&1 | grep` is
tokenized on the `&` and mis-parsed as invalid pipeline structure (which would
deny otherwise-valid commands like `ls -la 2>&1 | grep proc`). Only the
**segmentation** step uses the stripped string; `block_patterns` and the
dangerous-pattern scan always operate on the **raw** command string first, so
stripping never hides a redirector that a denial pattern should catch.

The strip is intentionally conservative:

- **`fd-dup` / `fd-close`** forms are removed: `2>&1`, `>&2`, `2>&-`, `&>`.
- **file-redirect** forms and their target filenames are removed: `2>`, `1>`,
  `>`, `>>`, `2>>`, `&>>`.
- **Here-docs / here-strings** (`<<`, `<<<`), quoted redirectors, and redirect
  targets embedded in quotes are **out of scope** and left untouched.

### Redirection Target Guard (defense-in-depth)

As a belt-and-braces control, commands are also scanned (via
`PROTECTED_REDIRECT_TARGET_RE`) for redirection into sensitive device and
pseudo-filesystem paths (`/dev/`, `/proc/`, `/sys/`). Any match is denied with
`matched_via: blocked:redirection-target`. This runs **after** `block_patterns`
and **before** the dangerous-pattern scan, so even a malformed or quoted
redirector that escapes stripping cannot write to protected paths.

### 4. POSIX Shell Tokenization

Command parsing uses [`shlex.split()`] for POSIX-compliant tokenization,
preventing whitespace normalization attacks. The extracted command basename
is validated against a character whitelist (`[a-zA-Z0-9][a-zA-Z0-9_-]*`).

Allow-list entries and `sudo_allowed` names are parsed with the same
tokenizer — the shared `tokenize_command()` helper in
[`lib/command_security.py`](../lib/command_security.py) — so quoting is
interpreted identically on both sides of a match, and a command or an entry
that cannot be parsed yields no tokens at all and therefore never matches
(fail closed: there is no whitespace-splitting fallback). Rule entries are
tokenized once when the snapshot is built, not once per call.

[`shlex.split()`]: https://docs.python.org/3/library/shlex.html#shlex.split

## Sudo Command Handling

When a tool call sets `sudo=True`, the server conditionally wraps the command
with the appropriate sudo flags via [`lib/sudo.py`](../lib/sudo.py). This
centralises all sudo-related logic and prevents misuse.

### Password vs Passwordless

| Scenario | Wrapper | Flag |
|----------|---------|------|
| `sudo=True` with a password | `sudo -S -p ''` | Reads the password from stdin; empty prompt string suppresses the sudo password prompt |
| `sudo=True` without a password | `sudo -n` | Refuses to run if the remote user's password is required |
| `sudo=False` (default) | None | Command runs unchanged |

The password is injected via stdin (`-S` flag) so it never appears in the
remote process's argument list or in `/proc/*/cmdline`.

### Double-Wrapping Prevention

`validate_sudo()` rejects requests where `sudo=True` **and** the raw command
already contains the word `sudo` (case-insensitive word-boundary match).
This prevents:

- **sudo-in-sudo escalation** — e.g. `sudo sudo whoami` would produce
  unexpected privilege stacking on the remote host.
- **Inconsistent audit trails** — double-wrapping obscures the true command
  executed.

When validation fails, the handler returns an error message and the command
is never executed.

### Relationship to Block Patterns

Operators can completely prohibit sudo by adding `\bsudo\b` to
`block_patterns` (see [Block Patterns](#1-block-patterns-block_patterns)).
Even when the tool supports `sudo=True`, the block-pattern layer runs first
and will deny any command containing `sudo` — regardless of whether it was
injected by the wrapper or present in the original command.

### Per-Rule Sudo Authorization

Beyond the target-wide `commands` allow-list, each rule may carry an
optional `sudo_allowed` list that controls which of the rule's commands may
be executed with `sudo=True`:

- **Semantics** — `sudo_allowed` is a list of command entries, each of
  which must also appear in the same rule's `commands` list.  When a call
  sets `sudo=True`, the matched rule's `sudo_allowed` list must contain the
  *matched entry* — the configured token sequence that allowed the command
  (e.g. `btrfs filesystem show`, not merely `btrfs`) — for the command to
  be permitted.
- **Wildcard** — the special entry `"*"` (see
  [`SUDO_ALLOWED_WILDCARD`](../lib/constants.py)) permits every command in
  the rule to run with sudo.
- **Secure by default** — when `sudo_allowed` is absent or empty, **all**
  sudo attempts are denied.  Only non-sudo execution is affected by the
  `commands` list alone.
- **Enforcement point** — the check runs inside the authorization chain
  (see [`lib/auth.py`](../lib/auth.py)) **before** the command is wrapped
  with sudo flags, so a denied sudo request never reaches the remote shell.
  Denied sudo attempts are reported as
  `sudo not allowed for '<command>' by this rule` with a `" (sudo)"` suffix
  on `matched_via`.
- **Subset validation** — config validation ([`lib/config.py`](../lib/config.py))
  rejects any `sudo_allowed` entry that is neither `"*"` nor a member of
  the rule's `commands` list, preventing dead or mistyped entries.
- **Backward compatibility** — existing configurations without
  `sudo_allowed` continue to work unchanged for non-sudo calls; their sudo
  attempts are denied, matching the previous behaviour where no rule-level
  sudo control existed.

### Generated Sudoers Files

The dashboard can turn those grants into a `/etc/sudoers.d` drop-in
(`GET /api/config/ssh_targets/{name}/sudoers`, see
[`lib/sudoers.py`](../lib/sudoers.py)).  This is an operator action behind
the Config API's authentication — it never runs during a tool call.

- **Root-equivalent grants** — every entry names a bare absolute path with
  no argument pattern (`/usr/bin/docker`), which permits any arguments.
  sudoers matches the whole command line while the runtime rule matches
  only the configured token prefix, so a grant for `docker`, `systemctl`
  or `ha` is root-equivalent for that binary; the dialog says so.
- **Multi-token grants are reduced — and reported** — sudoers cannot
  express "only this argument prefix": a trailing `*` is not implemented
  by sudo-rs before 0.2.9, and sudoers has no line-continuation for a
  narrower form. An entry such as `btrfs filesystem show` is therefore
  reduced to its base binary (`/usr/bin/btrfs`), which is *broader* than
  the runtime check. Every such reduction is reported: the response
  `notes` carry one line per entry, and the generated file carries a
  matching `# note:` comment (`collect_sudo_grants()` tracks them in its
  `broadened` list). This breadth is a known limitation for operators to
  weigh, not a silent widening.
- **No unrestricted rules** — a rule with `commands: ["*"]` and
  `sudo_allowed: ["*"]` is skipped and reported, so the generated file never
  contains `ALL`.
- **Validated interpolation** — command names and resolved paths must match
  [`SUDOERS_COMMAND_NAME_PATTERN`](../lib/constants.py) and
  [`SUDOERS_PATH_PATTERN`](../lib/constants.py) before they reach a
  sudoers line; anything else is reported as unresolved instead of being
  written out.
- **Fixed lookup command** — path resolution ([`resolve_command_paths`](../lib/ssh_operations.py))
  runs one constant, read-only `command -v`/`PATH`-scan script with
  shell-quoted names.  It bypasses the command authorization chain on
  purpose: no caller-supplied text is executed, and the call is made by the
  config service, not in response to a tool request.
- **Failure surface** — an unreachable target returns 502 and no file;
  error messages carry the SSH error type, never credentials or paths.

---

## Input Sanitization

Before any input reaches the authorization chain or logging, user-controlled
fields are sanitized by [`lib/sanitize.py`](../lib/sanitize.py). This is a
first-line defense, applied **before** authorization so that downstream checks
operate on a predictable, normalized value.

### Command sanitization (`sanitize_command`)

Every `command` argument is normalized via a fixed pipeline:

1. **Null-byte stripping** — embedded `\x00` bytes are removed.
2. **Control-character removal** — all control bytes except `\t`, `\n`, and `\r`
   are stripped, which neutralizes ANSI escape sequences and other terminal or
   log injection primitives.
3. **NFKC normalization** — Unicode is normalized to NFKC, collapsing
   visually-confusable characters and removing homoglyph bypasses.
4. **Whitespace trimming** — leading/trailing whitespace is removed.

`\n` and `\r` are **deliberately preserved** through sanitization: newline and
carriage-return injection are denied later by the dangerous shell-pattern scan
(see [Dangerous Shell Patterns](#2-dangerous-shell-patterns)). If they were
stripped here, payloads relying on them would pass the sanitizer and then be
denied by the same dangerous-pattern scan — so preserving them keeps the
authorization decision correct, not just after the fact.

### Target-name sanitization (`sanitize_target_name`)

This is the tool-level `server_name` argument, which names the target: it must
match `[a-zA-Z0-9._-]{1,128}`. Leading/trailing whitespace
is trimmed, then the value is validated against the regex and the
`MAX_TARGET_NAME_LENGTH` upper bound; invalid values raise `AuthorizationError`
and are denied at the handler boundary.

### Log-string sanitization (`sanitize_log_string`)

`command` and `server_name` (and remote-path display) fields that are written
to JSONL logs are passed through `sanitize_log_string`, which collapses `\r`
and `\n` to a single space. This prevents JSONL **log-injection**, where a
crafted value could otherwise forge additional log lines or alter the shape of
a log record.

---

## Path Traversal Prevention

SFTP file transfer paths are validated through **eight layers of defense**:

| Layer | Check | Threat Mitigated |
|-------|-------|------------------|
| 1 | Path is not empty | Null/invalid input |
| 2 | No null bytes | Poisoned-string attacks |
| 3 | No dangerous Unicode | Homoglyph attacks (e.g. `∕` instead of `/`) |
| 4 | URL-decoded form has no `..` | Double-encoding (`%2e%2e%2f`) |
| 5 | Path components not `.`, `..`, or `~` | Direct traversal |
| 6 | `normpath` result is absolute | Relative-path escape |
| 7 | SFTP `realpath` **on the SSH target** starts with the sandbox root (plus a local textual first pass) | Symlink escape on the target |
| 8 | Path length within configured limit | Protocol-level buffer overflows |

Layers 1–6 and 8 are pure string checks and run before any connection is
opened.  Layer 7 runs twice: as a cheap local first pass inside
`_validate_path()` (symlinks resolved in the mcp-ssh process, which shares
no filesystem with the target) and, authoritatively, in
`_validate_remote_path()` once the SFTP session is open.  There, both the
path **and** the sandbox root are resolved with the SFTP `realpath`
extension (paramiko's `SFTPClient.normalize()`) so symlinks are evaluated
on the SSH target, where the transfer actually happens; the transfer then
operates on the resolved path, never re-walking the original symlink.  A
destination that does not exist yet makes resolution fall back to the
nearest existing ancestor, and the unresolved suffix is re-appended
verbatim — it can contain no `..`, `.` or `~` (layer 5 already rejected
those).  A target whose SFTP server does not implement `realpath` fails
closed: no transfer is performed.

The sandbox root is configured via `settings.sftp.sandbox_root` and defaults
to `"/"`.  **The default grants access to the entire target filesystem and
provides no containment** — layer 7 is skipped entirely in that case.  To
restrict file transfers, set it to a subdirectory such as
`"/home/app/sftp"`.

`sandbox_root` is a *policy* control: it stops accidental or misdirected
paths and symlinks from reaching outside the configured area.  It is **not**
a defense against a hostile target root or login user — they control the
filesystem the check runs against — and it cannot close the
check-to-transfer window: a symlink or directory swapped *after*
validation (TOCTOU) can still redirect the transfer, because validation,
the transfer itself, and the upload handler's follow-up `chmod` are
separate operations on the target.  This residual TOCTOU exists no matter
where the check runs.

### Upload destination prefixes

Uploads carry a second, independent policy control:
`settings.sftp.upload_allowed_prefixes`, defaulting to
`["/tmp", "/home"]`.  Every prefix must be an absolute path; matching
is component-boundary aware (`/tmpfoo` is **not** under `/tmp`) and the
policy applies **to uploads only** — downloads are governed by
`sandbox_root` alone.

The check runs twice, mirroring how the sandbox is enforced:

1. A cheap raw-path pass inside `_validate_path()` — alongside the pure
   string layers, before any connection is opened — rejects a
   destination outside every prefix with the distinct error type
   `UploadPrefixError` ("Upload destination not allowed").
2. After the SFTP session is open and `_validate_remote_path()` has
   passed, the destination **and every prefix** are resolved on the
   target with the same `realpath` semantics as layer 7, and the
   resolved destination must fall under a resolved prefix.  The
   transfer then writes to the resolved path, so a symlink on the
   target leading from an allowed prefix to somewhere else is rejected
   even when the raw path passed the first pass — and a link swapped in
   after validation cannot redirect the write.

Resolution fails closed: a non-absolute resolution result rejects the
upload.  `[]` disables the policy entirely and `["/"]` allows every
absolute destination.  Like `sandbox_root`, the setting is read once at
startup — restart mcp-ssh after changing it; a config hot-reload alone
does not apply it.

Unlike `sandbox_root`'s default (no containment), the prefix default
*does* restrict uploads: a destination such as `/opt/drop.bin` is
rejected even where the default sandbox would pass.  The earlier check
was a raw `startswith("/tmp/")` string test that had been removed as
weak; this two-layer, component-boundary, target-resolved version
restores the control (SEC-004).

The maximum path length is configured via `settings.sftp.max_path_length` and
defaults to `4096` bytes. Set to `0` to disable the length check.

---

## Rate Limiting

Per-IP rate limiting uses a **sliding-window algorithm** with the following
defaults:

| Setting                    | Default | Description                                |
|----------------------------|---------|--------------------------------------------|
| `max_requests_per_minute`  | 60      | Maximum requests per client IP per window  |
| `window_seconds`           | 60.0    | Sliding-window duration                    |
| `cleanup_interval_seconds` | 300.0   | Stale-entry garbage collection interval    |

When a client exceeds the limit, the server returns:

```
HTTP 429 Too Many Requests
Retry-After: 60
```

The `/health` endpoint is **never** rate-limited.

These values can be overridden in `ssh-mcp-config.json` under
`settings.rate_limit`:

```json
{
  "settings": {
    "rate_limit": {
      "max_requests_per_minute": 120,
      "window_seconds": 30.0,
      "cleanup_interval_seconds": 600.0
    }
  }
}
```

### Thread Safety

All rate-limit state is guarded by a single `threading.Lock`. The lock is
held only for the duration of the in-memory deque operation, ensuring minimal
contention. Periodic cleanup prevents unbounded memory growth from abandoned
IP addresses.

---

## Network Authorization

Network rules allow commands based on the **observed client source IP**
matching a configured CIDR range. They are evaluated after the API key layer,
and every entry carries one `range` and its own `rules` list:

```json
{
  "allowed_commands": {
    "networks": [
      {
        "name": "home-lan",
        "range": "10.0.0.0/8",
        "rules": [
          {
            "targets": ["web-1"],
            "commands": ["docker", "systemctl", "journalctl"]
          }
        ]
      }
    ]
  }
}
```

Network rules provide defense-in-depth alongside API key rules: a stolen API
key is useless from outside the approved network range.

### Network rules in Docker deployments

**The observed source is the TCP peer address, not the client's LAN address.**
With Docker's default bridge network and published ports (the `compose.yaml`
setup), the peer is the Docker bridge gateway or userland proxy, for example
`172.18.0.1`. A `networks` rule bound to the client LAN (e.g.
`192.168.1.0/24`) therefore never matches. The reverse is also a risk: a rule
whose range includes the bridge gateway matches *every* client that reaches
the published port.

Choose one of these ways to make the effective source match your rule:

- **Host networking** (`network_mode: host`) — the container sees the real
  client address, so LAN-bound ranges work directly. The port is then exposed
  on every host interface.
- **Trusted reverse proxy** (recommended behind Traefik/nginx) — keep bridge
  networking, add the proxy's address as seen by the container (typically the
  Docker bridge gateway, e.g. `172.18.0.1`, as in
  [`examples/config-network-auth.json`](../examples/config-network-auth.json))
  to `settings.trusted_proxies`, and have the proxy set or append
  `X-Forwarded-For`. The effective source is then the real client address from
  the header (see [Client IP Extraction](#client-ip-extraction)).
- **Bind to the observed source** — use the gateway address as the rule range.
  This grants access to *every* client that reaches the published port, so
  pair it with API key rules or proxy-level restrictions.

### Diagnosing network denials

A denial caused by a network source mismatch is distinguishable from a plain
fall-through deny:

- The `auth.deny` log entry records the observed `source_ip`, and its `reason`
  states `no network rule matched observed source <ip> (configured ranges: …)`.
  When a rule matched the source but has no allow entry for the target/command,
  the reason says so instead (`network rule '<name>' (<range>) matched observed
  source <ip>, but allows no matching command for this target`).
- The first evaluation for a non-matching observed source logs a WARNING
  naming the source and configured ranges and pointing to this section, once
  per source.
- `mcpssh_auth_denials_total{reason}` uses a bounded denial code:
  `network_no_match` (no rule matched the source), `network_no_rule` (a rule
  matched the source but not this target/command), or `not_allowed` (no
  network rules configured).
- The client-facing error remains the generic `Command not authorized`, so
  configuration details never reach the caller; diagnose from the server logs.
  `ssh_list_allowed_commands` likewise shows only the effective allow set and
  does not say which layer produced it.

### Request context fallbacks

The request-context accessors in [`lib/request_context.py`](../lib/request_context.py)
return safe fallback values when called outside an active request context
(e.g. during startup, shutdown, or background tool execution):

| Accessor                | Fallback                | Notes                                        |
|-------------------------|-------------------------|----------------------------------------------|
| `get_client_ip()`       | `127.0.0.1`             | Loopback never grants external allow-list IP |
| `get_api_key()`         | `None`                  | No key available outside a request           |
| `get_request_id()`      | `"unknown"`             | Non-empty for log/error correlation     |
| `get_current_request()` | `None`                  | Must be null-checked before dereferencing    |

Callers must null-check `get_current_request()` (and any `None`-capable
accessors) rather than assuming a request is always in progress.

---

## Secure Defaults

The server ships with conservative defaults designed for production safety:

| Default                        | Value                  | Rationale                              |
|--------------------------------|------------------------|----------------------------------------|
| API key hashing                | PBKDF2-SHA256, 100k    | Resistant to offline brute-force       |
| Command timeout                | 120 seconds            | Prevents runaway remote processes      |
| Max output length              | 50,000 bytes           | Caps command output          |
| Max file transfer size         | 10 MiB                 | Prevents disk-fill attacks             |
| Dangerous pattern detection    | Always enabled         | Prevents command injection             |
| Path traversal checks          | 8-layer validation     | Defense-in-depth for SFTP paths        |
| Per-IP rate limiting           | 60 req/min             | Mitigates brute-force and DoS          |
| Max concurrent SSH connections | 20                     | Global cap; excess gets HTTP 503     |
| Non-root container user        | `mcpssh`               | Limits impact of container escape      |
| `--no-cache-dir` in Dockerfile | Enabled                | Reduces image size and attack surface  |

---

### Log Target Security

- **Stdout target:** Log entries are written to stdout. In Docker environments, ensure container logs are not exposed to untrusted parties.
- **File targets:** Log files are created with standard file permissions. Ensure the log directory has appropriate permissions (e.g., `chmod 750`).
- **Log level override:** The `MCP_SSH_LOG_LEVEL` environment variable can increase verbosity. Ensure this is not set to `DEBUG` in production, as it may expose sensitive information.
- **Per-target log levels:** Individual targets can have their own log levels. Be cautious when setting a file target to `DEBUG` — it may log sensitive request details.

#### Log Path Validation

Log file and directory paths are validated by `validate_log_path()` in
[`lib/sanitize.py`](../lib/sanitize.py) before any file is opened:

1. **Empty-string rejection** — blank or whitespace-only paths are rejected.
2. **Null-byte rejection** — paths containing `\x00` are rejected, preventing
   C-string truncation attacks.
3. **Symlink resolution** — `Path.resolve()` collapses symbolic links and `..`
   traversals before further checks.
4. **Base-directory containment** — when a base directory is configured, the
   resolved path must reside within (or equal to) the resolved base directory.
   Paths that escape are rejected with a `ConfigValidationError`.

Without this validation, an attacker with config write access could write logs
to arbitrary paths (e.g. `/etc/cron.d/malicious`) or exploit symlink traversal
to overwrite sensitive files.

---

## Configuration Hardening

### Circuit Breaker

The SSH client uses a per-target circuit breaker ([`lib/circuit_breaker.py`](../lib/circuit_breaker.py))
to prevent cascading failures and resource exhaustion against unhealthy SSH
targets. It is consulted by [`lib/ssh_client.py`](../lib/ssh_client.py) before
every SSH connection attempt.

#### State Machine

```
CLOSED ──(failure_threshold consecutive failures)──► OPEN
  ▲                                                       │
  │                                           (timeout_seconds elapsed)
  │                                                       ▼
  │                                                  HALF_OPEN
  │                                                       │
  │              ┌───(probe succeeds)───┐                  │
  └──────────────┘                      └──(probe fails)──┘
```

| State | Behaviour |
|-------|-----------|
| **CLOSED** | Normal operation — all connection requests are allowed through. Failures are counted. |
| **OPEN** | All connection requests are **rejected immediately** (fail-fast). After `timeout_seconds`, a single probe is allowed through. |
| **HALF_OPEN** | Exactly one connection attempt is permitted as a probe. Success returns the circuit to CLOSED; failure re-opens it. |

#### Defaults

| Setting | Default | Config Key |
|---------|---------|------------|
| Failure threshold | 5 consecutive failures | `settings.circuit_breaker.failure_threshold` |
| Open-circuit timeout | 60 seconds | `settings.circuit_breaker.timeout_seconds` |

#### Security Implication

Without a circuit breaker, a failing target would cause every request to
block on a slow or hanging TCP/SSH handshake, exhausting the global
connection pool and starving other targets. The circuit breaker enforces
**fail-fast** — after the configured threshold, the target is skipped
immediately, protecting both the server's resources and other healthy
targets. Operators should tune the threshold and timeout for their
environment: a lower threshold tightens brute-force protection, while a
higher timeout gives recovering targets more time.

---

### Connection Pool Security

The SSH connection pool ([`lib/connection_pool.py`](../lib/connection_pool.py))
reuses established paramiko connections across requests and enforces several
security-relevant limits:

| Setting | Default | Config Key | Behaviour |
|---------|---------|------------|-----------|
| Global concurrency cap | 20 | `settings.max_concurrent_ssh_connections` | Enforced via `threading.Semaphore`; excess checkouts receive **HTTP 503** |
| Per-target idle cap | 5 | `settings.pool_max_connections_per_target` | Returned connections beyond this limit are closed immediately |
| Idle timeout | 300 seconds | `settings.pool_idle_timeout_seconds` | Stale connections are evicted by a background cleanup thread |
| Cleanup interval | 60 seconds | `settings.pool_cleanup_interval_seconds` | Frequency of the idle-eviction sweep |

**Config-change invalidation:** When the config is hot-reloaded, the pool
receives a change notification and invalidates idle connections for any
removed or reconfigured targets. This ensures credential changes and target
removals take effect immediately for pooled connections, without waiting for
idle eviction.

**Thread safety:** Each target has its own `threading.Lock`. Locks are never
nested — helpers that touch multiple targets acquire and release locks one at
a time.

---

### Secrets Management

- SSH private keys should be mounted as files (Docker secrets or Kubernetes
  secrets), never baked into the image.
- SSH target `password` and API-key `key_hash` values should live in a
  separate `secrets.json` file or `MCP_SSH_SECRET_*` environment variables
  rather than inline in `ssh-mcp-config.json`. Precedence is **env vars >
  `secrets.json` > main config**. See [`lib/secrets.py`](../lib/secrets.py)
  and docs/CONFIGURATION.md § Secrets.
- `secrets.json` uses a parallel structure keyed by identifier:

```jsonc
{
  "version": 1,
  "ssh_targets": {
    "<target-id>": { "password": "..." }
  },
  "api_keys": [
    { "name": "<key-name>", "key_hash": "pbkdf2:sha256:..." }
  ]
}
```

- API keys should be hashed before writing. The server provides
  `hash_api_key()` in [`lib/crypto.py`](../lib/crypto.py) for offline
  hashing. `key_hash` is the **only** form stored — never a raw key.
- Env-var mapping: `MCP_SSH_SECRET_PASSWORD_<TARGET_ID>` overrides a target
  password; `MCP_SSH_SECRET_API_KEY_<KEY_NAME>` overrides a `key_hash`.
  Values are hash strings for API keys, not raw keys.

### Error Messages

Config validation messages returned to API clients are sanitized: a
`ConfigValidationError` message never contains raw config values, type names,
CIDRs, or echoed identifiers. Operators get the full path/field via the
structured `field=` attribute; the prose is safe to surface to clients.

MCP transport failures in the Config API are also sanitized: when the
standalone MCP client cannot reach the MCP server, the client receives only
`MCP server unreachable`, while the underlying details (URL, HTTP status,
exception text) are logged server-side.

### File Permissions

- `ssh-mcp-config.json` should be readable only by the `mcpssh` user
  (`chmod 600`). The server warns (`config.permissions_insecure`) when it is
  more permissive than `0o600`.
- `secrets.json` must not be group/world readable. The server warns
  (`secrets.permissions_insecure`) when it is more permissive than `0o600`.
- The `--fix-permissions` CLI flag auto-corrects both
  `ssh-mcp-config.json` and `secrets.json` to `0o600` on startup, emitting
  `config.permissions_fixed` / `secrets.permissions_fixed` events. Without
  it, the operator must set the mode manually.
- SSH private keys should be readable only by the `mcpssh` user.
- The log directory should be writable by `mcpssh` but not world-readable
  (logs may contain command output and server names).

### Environment Variables

Sensitive values can be injected at runtime:

| Variable          | Purpose                        |
|-------------------|--------------------------------|
| `MCP_SSH_CONFIG_PATH` | Path to configuration directory |
| `MCP_SSH_LOG_DIR`    | Path to log output directory   |
| `MCP_SSH_SSH_KEY`    | Path to SSH private key        |
| `CONFIG_DIR` / `SSH_KEY_PATH` / `LOG_DIR` | Legacy fallbacks for the three above |
| `MAX_OUTPUT_LENGTH` | Max command output length    |
| `MCP_SSH_SETTING_*` | Non-secret `settings` overrides (see below) |
| `MCP_SSH_SECRET_*` | Secrets override (see above) |

`MCP_SSH_SETTING_<KEY>` overrides the `settings` table with the same
precedence as secrets (env vars > `secrets.json` > main config > defaults).
Only keys declared in `SETTING_KEY_TYPES` are accepted; unknown keys and
un-coercible values are ignored with a warning, and the value is never
logged. See [`lib/constants.py`](../lib/constants.py) for the accepted keys.

### Config Validation Depth

At load time, [`lib/config.py`](../lib/config.py) performs several
security-relevant validation checks beyond basic schema conformance:

- **ReDoS screening** — block patterns are scanned for known
  ReDoS-prone constructs (nested quantifiers, overlapping alternation)
  via `check_redos_risk()`. Risky patterns invalidate the config.
- **CIDR overlap detection** — network authorization ranges are checked
  for overlapping CIDRs that could produce unintended allow/deny
  precedence.
- **Trusted-proxy normalization** — each `trusted_proxies` entry is
  validated as a parseable IP address and IPv4-mapped IPv6 is collapsed.
- **Setting override coercion** — `MCP_SSH_SETTING_*` env-var values are
  type-coerced (string, int, float, bool) according to
  `SETTING_KEY_TYPES` and rejected with a warning if un-coercible.

### Hot-Reload Security

The config hot-reload mechanism uses a **2-second debounce window** to
prevent rapid config thrashing. Multiple filesystem events within the
window are coalesced into a single reload, preventing an attacker from
rapidly toggling config to exploit race conditions.

Combined with the atomic `RulesSnapshot` reference swap (documented in
[Command Authorization](#command-authorization)), readers never observe a
partially-updated rule set, and the debounce ensures the swap frequency
is bounded.

---

## Config API Session Management

The config-api SPA ([`config-api/config_api/ui/index.html`](../config-api/config_api/ui/index.html))
uses a **cookie-based session system** for browser authentication instead of
storing raw tokens in `sessionStorage`. This section documents the threat model,
session architecture, and operational constraints.

### Dashboard Content Security Policy

Every `/api/ui/` response carries a `Content-Security-Policy` header:

- `default-src 'self'` — same-origin only by default.
- `script-src 'self' 'sha256-…'` — same-origin scripts (the self-hosted
  Tailwind bundle) plus a SHA-256 hash of the SPA's one inline application
  script. The hash is computed from `index.html` at app startup, so the
  single-file SPA keeps working while injected inline scripts and event
  handlers are rejected.
- `style-src 'self' 'unsafe-inline'` — required because the Tailwind runtime
  injects its generated stylesheet.
- `img-src 'self' data:`.

The header is attached only by the `/ui` static mount; the REST API and
`/api/docs` are unaffected. Changing the SPA's inline script updates the hash
on the next app start (no code change needed).

### Threat Model

Prior to this change, the SPA stored the API token in `sessionStorage`, which
is accessible to any JavaScript running on the same origin. An XSS
vulnerability in the SPA or a third-party script loaded from the same origin
could exfiltrate the token. The cookie-based approach mitigates this because
**HttpOnly cookies are invisible to JavaScript** — they are sent automatically
by the browser on matching requests but cannot be read by `document.cookie` or
any client-side script.

### Session ID Architecture

On successful login (`POST /api/auth/login`), the server:

1. Validates the submitted API token using timing-safe comparison
   (`hmac.compare_digest`).
2. Generates a **cryptographically random session ID** — `secrets.token_hex(32)`
   (32 bytes / 256 bits of entropy).
3. Stores the session ID and its creation timestamp in an **in-memory
   dictionary** (`_sessions`).
4. Returns the session ID in an **HttpOnly cookie** — the raw API token is
   *never* placed in the cookie.

The session ID is an opaque handle with no relationship to the API token.
Compromising a session ID does not reveal the token; revoking a session by
deleting it from the store immediately invalidates the cookie without affecting
other sessions or the underlying token.

### Cookie Attributes

| Attribute    | Value                                    | Rationale                                           |
|--------------|------------------------------------------|-----------------------------------------------------|
| `HttpOnly`   | `true`                                   | Prevents JavaScript access (XSS mitigation)         |
| `Secure`     | `true` (configurable)                    | Prevents transmission over plain HTTP               |
| `SameSite`   | `strict`                                 | Blocks cross-origin requests (CSRF mitigation)      |
| `Path`       | `/api`                                   | Scoped to config-api routes only                    |
| `Max-Age`    | `3600` (1 hour)                          | Hard server-side expiry via cookie lifetime         |

The `Secure` flag defaults to `true` (set in
[`lib/constants.py`](../lib/constants.py)). At runtime the
`CONFIG_API_SESSION_COOKIE_SECURE` environment variable overrides this
default — any falsy token (`false`, `0`, `no`, `off`, `disabled`, or an
empty string) disables the flag. When the environment variable is not set,
the `lib/constants.py` constant is used as the fallback.

To disable the `Secure` flag for HTTP-only local development, set:

```
CONFIG_API_SESSION_COOKIE_SECURE=false
```

### Idle Timeout

The session system enforces a **dual-expiry model**:

- **Server-side hard expiry** — the cookie's `Max-Age` (3600 s) enforces an
  absolute upper bound. After this, the browser drops the cookie and any
  subsequent request falls through to Bearer-header auth (or is rejected).
- **Client-side idle timeout** — the SPA monitors user activity (mouse,
  keyboard, scroll events) and clears the session after **30 minutes** of
  inactivity (`CONFIG_API_SESSION_IDLE_TIMEOUT_SECONDS`). This provides a
  tighter bound than the cookie's hard expiry for interactive sessions.

Both layers are independent: the client-side timeout provides a better user
experience for idle sessions, while the server-side `Max-Age` guarantees
termination even if the client-side logic is bypassed.

### Server-Side Revocation

Sessions can be revoked at any time by deleting the session ID from the
in-memory store ([`config-api/config_api/auth.py`](../config-api/config_api/auth.py:129)):

```python
revoke_session(session_id)  # removes from _sessions dict
```

The logout endpoint (`POST /api/auth/logout`) performs two actions:

1. Calls `revoke_session()` to remove the session from the store.
2. Clears the cookie by sending a `Set-Cookie` header with `Max-Age=0`.

Expired sessions are also cleaned up eagerly during validation
(`validate_session`) and periodically via `cleanup_expired_sessions()`.

### Bearer Header Fallback

API clients (curl, scripts, CI pipelines) that cannot use cookies can
authenticate via the standard `Authorization: Bearer <token>` header. The
[`verify_token()`](../config-api/config_api/auth.py:170) dependency checks
authentication in this order:

1. **Session cookie** — if a valid, non-expired session cookie is present, the
   request is authenticated immediately.
2. **Bearer header** — if no valid cookie is found, the `Authorization` header
   is checked using `hmac.compare_digest` for timing-safe comparison.

This means browser-based and programmatic clients can coexist on the same
endpoints without conflict.

### Limitations

| Limitation | Impact | Mitigation |
|------------|--------|------------|
| **In-memory session store** | Sessions are lost on server restart | Clients must re-authenticate after restart; acceptable for single-instance deployments |
| **Single-instance only** | Sessions are not shared across multiple config-api containers | Deploy behind a single instance or use sticky sessions; multi-container deployments should use Bearer-header auth instead |
| **No persistent audit log** | Session creation/revocation events are logged at DEBUG level only | Enable DEBUG logging for the `config_api.auth` logger if session auditing is required |

### Related Constants

All session-related magic values are centralized in
[`lib/constants.py`](../lib/constants.py):

| Constant | Default | Description |
|----------|---------|-------------|
| `CONFIG_API_SESSION_COOKIE_NAME` | `config_api_session` | Cookie name |
| `CONFIG_API_SESSION_ID_LENGTH` | `32` | Bytes of randomness per session ID |
| `CONFIG_API_SESSION_MAX_AGE_SECONDS` | `3600` | Hard cookie expiry (1 hour) |
| `CONFIG_API_SESSION_COOKIE_SECURE` | `true` | HTTPS-only flag |
| `CONFIG_API_SESSION_COOKIE_SAMESITE` | `strict` | SameSite attribute |
| `CONFIG_API_SESSION_IDLE_TIMEOUT_SECONDS` | `1800` | Client-side idle timeout (30 min) |

---

## Vulnerability Reporting

If you discover a security vulnerability in this project, please **do not**
open a public issue. Instead, report it privately:

1. **Email**: Open a private security advisory through the repository's
   Security tab, or contact the maintainers directly.
2. **Scope**: Include a clear description of the vulnerability, steps to
   reproduce, and the affected versions.
3. **Response**: The maintainers aim to acknowledge reports within 48 hours
   and provide an initial assessment within 5 business days.

### Out of Scope

- Vulnerabilities in third-party dependencies (report to the upstream project).
- Denial-of-service attacks that require an already-authenticated client
  (rate limiting provides basic mitigation).
- Social engineering or phishing attacks against operators.

---

## Related Documentation

- [API Key Hashing](../lib/crypto.py) — `hash_api_key()` and `verify_api_key()`
- [Circuit Breaker](../lib/circuit_breaker.py) — Per-target failure tracking and fail-fast recovery
- [Command Security](../lib/command_security.py) — Dangerous-pattern and segmentation checks
- [Command Substitution Analysis](COMMAND-SUBSTITUTION.md) — Why substitution stays flat-denied
- [Connection Pool](../lib/connection_pool.py) — Per-target SSH connection pooling
- [File Transfer Security](../lib/file_transfer.py) — `_validate_path()` (local
  layers 1–8) plus `_validate_remote_path()` (target-side sandbox resolution)
- [Input Sanitization](../lib/sanitize.py) — Command, target-name, and log-string sanitization
- [Rate Limiter](../lib/rate_limiter.py) — Sliding-window implementation
- [Request Context](../lib/request_context.py) — Client IP extraction and API key format validation
- [Secrets Management](../lib/secrets.py) — `secrets.json` loading and env-var override
- [Sudo Handler](../lib/sudo.py) — Command wrapping and double-wrapping prevention
- [Authorization Engine](../lib/auth.py) — Layered decision chain
