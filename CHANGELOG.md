# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/), and this project adheres to
[Semantic Versioning](https://semver.org/).

## [0.4.0] - 2026-12-18

### Added

- Upload destination policy `settings.sftp.upload_allowed_prefixes`
  (default `["/tmp", "/home"]`): uploads must stay under one of the
  configured prefixes, matched on path-component boundaries; `[]`
  disables the policy, `["/"]` allows every absolute destination.
  The key is validated at load time and exposed in the dashboard's
  settings form.  Like the other SFTP keys it is read once at startup —
  restart mcp-ssh after changing it.
- Sudoers drop-in generator: `GET /api/config/ssh_targets/{name}/sudoers`
  turns the configured `sudo_allowed` grants into an `/etc/sudoers.d` file
  with paths resolved on the host; response lists resolved, unresolved,
  skipped and invalid commands.
- Per-credential removal in the Config API: a target's `password` or
  `private_key` can now be deleted with an explicit `null`; missing or
  empty keeps the stored value, and deleting the last credential is refused.
- Dashboard: a "Sudoers" button per SSH target plus per-field removal
  checkboxes that clear the corresponding input while ticked.
- Duplicate command names are refused when editing allowed-command rules.

### Changed

- Allow-list entries now match as a **token prefix** of the full command:
  `btrfs filesystem show` allows `btrfs filesystem show /mnt/sdc1` but
  denies `btrfs filesystem usage`, and `sudo_allowed` is checked against
  the matched token sequence instead of the base name alone. Rules are
  pre-tokenized once per snapshot, all layers share one module-level
  matcher, and unparseable commands or entries fail closed instead of
  falling back to whitespace splitting.
- Config API writes are now read-modify-write for secrets: missing or `""`
  keeps the stored credential, explicit `null` deletes it, any value
  replaces it.
- Block-pattern matching reuses one shared bounded worker pool instead of
  constructing (and abandoning) a thread pool per match (CODE-005). A match
  that exceeds its wall-clock timeout — or waits behind a saturated pool —
  is now an indeterminate check that **denies the command** (fail-closed)
  with a WARNING naming the pattern, instead of silently skipping it.

### Security

- Legacy `sha256:` API-key hashes are no longer accepted (**breaking**,
  code-scanning alert `py/weak-sensitive-data-hashing` at
  `lib/crypto.py`): `verify_api_key()` recognizes only the PBKDF2 format,
  and the config validator rejects a `sha256:` `key_hash` at load time.
  A hash cannot be upgraded without the plaintext key, so configs still
  containing one must re-issue those keys with `hash_api_key()` (or the
  Config API dashboard).
- Block-pattern match timeouts now fail **closed** (CODE-005 follow-up):
  `safe_regex_search()` raises `RegexTimeoutError` instead of returning
  "no match", and the auth chain denies the command, so a shared match pool
  kept busy by a pathologically backtracking pattern can no longer skip the
  deny layer for every client. Also corrects the ReDoS documentation: no
  CPython release provides `re.LIMITED_TIME`, so the compile-time flag is a
  compatibility guard rather than a defense layer.
- Upload destinations are restricted to allowed path prefixes again
  (SEC-004): the control removed earlier as "weak" (a raw
  `startswith("/tmp/")` string test that also matched `/tmpfoo`) is
  restored as two layers — a component-boundary check on the raw path
  before any connection is opened, and an authoritative check that
  resolves the destination **and** the prefixes on the SSH target after
  the SFTP session opens.  The transfer writes the resolved path, a
  non-absolute resolution fails closed, and rejections surface as the
  distinct `UploadPrefixError` error type.  Downloads are unaffected.
- `sandbox_root` is now enforced against paths resolved **on the SSH
  target**: the check used `os.path.realpath()` inside the mcp-ssh
  process, which shares no filesystem with the target, so a target-side
  symlink out of a restrictive sandbox was followed while the local
  check passed (SEC-003). Both the path and the sandbox root are now
  resolved with the SFTP `realpath` extension before any bytes move (with
  an ancestor fallback for destinations that do not exist yet), the
  transfer operates on the resolved path, and `docs/SECURITY.md` now
  states honestly that the residual check-to-transfer TOCTOU remains and
  that the default `sandbox_root: "/"` grants no containment.
- Generated sudoers drop-ins no longer widen multi-token grants silently:
  an entry like `btrfs filesystem show` is still reduced to its base
  binary (sudoers cannot restrict arguments), but each reduction is now
  reported in the response `notes` and as a `# note:` comment in the file,
  keeping the installed grant's extra breadth visible (SEC-005). The
  collector tokenizes entries with the shared tokenizer and no longer
  crashes on an empty command entry.
- Bash/zsh process substitution (`<(…)` / `>(…)`) is now an
  unconditionally dangerous pattern: `cat <(whoami)` and `ls >(cat)`
  executed arbitrary commands under an allow-listed base command, bypassing
  the command allow-list entirely (SEC-001).
- `X-Forwarded-For` is now resolved by walking **rightmost-untrusted-hop**
  instead of taking the leftmost entry: behind an append-style proxy
  (Traefik, nginx `$proxy_add_x_forwarded_for`) any client could choose
  the IP used for network-rule authorization, rate-limit keying, and
  audit logs (SEC-002).
- Sudoers generation validates every interpolated name and path against
  `SUDOERS_*` patterns; `commands: ["*"]` with `sudo_allowed: ["*"]` is
  skipped rather than rendered as `ALL`.
- Bare absolute paths are emitted with no argument wildcard, which is
  unsupported by sudo-rs before 0.2.9.

## [0.3.0] - 2026-09-14

### Added

- Fine-grained `sudo_allowed` control per authorization rule (#65)
- Examples directory with validated configs and client examples (#69)
- CONTRIBUTING guide (#73)
- ARCHITECTURE.md with diagrams and design rationale (#71)
- Document `ssh_<verb>_<noun>` MCP tool naming convention (#60)

### Fixed

- Bind dual-stack socket to fix IPv6 healthcheck failure (#77)
- Fix Docker healthcheck: probe 127.0.0.1 instead of localhost (#72)
- Narrow startup exception handling and make default-config creation atomic (#64)

### Security

- Enforce body size limits via ASGI middleware (#62)
- Restrict API key charset to non-space printable ASCII `0x21-0x7E` (#61)

### Changed

- Rewrite README as human-facing front page, split reference docs (#78)
- Replace explicit boolean checks with idiomatic truthiness (#74)
- Refactor test_server.py to remove duplicated test logic (#63)
- Add testing branch support to Docker workflow (#66)

## [0.2.2] - 2026-08-30

### Security
- Sanitize catch-all exception handlers to avoid leaking internal details (#28)
- Add `user_message` to `MCPSSHError` and all subclasses for safe external error display (#31)
- Use `user_message` in `_format_error` to prevent internal details leaking (#31)
- Sanitize error messages in Config API routes (#32)
- Self-host Tailwind CSS to eliminate CDN supply-chain risk (#33)
- Escape `target.port` in Edit Target modal `innerHTML` to prevent XSS (#34)
- Refactor `showModal` to eliminate XSS surface via `innerHTML` (#37)
- Mask API key input and add show/hide toggle (#36)

### Added
- CIDR host-bits warning in config-api (#30)
- Document `ssh_<verb>_<noun>` MCP tool naming convention (#46)

### Fixed
- Fix `allowed_commands` partial write merging in config API (#38)
- Make `CONFIG_API_SESSION_COOKIE_SECURE` configurable via env var (#39)
- Fix cookie-secure falsy parser and update security docs (#39)
- Session-based authentication for Config API with cookie auth endpoints (#39)

## [0.2.1] - 2026-08-26

Initial tagged release.

## [0.2.0] - 2026-08-26

Initial public release.

[0.3.0]: https://github.com/gelse/ssh-mcp/compare/v0.2.2...v0.3.0
[0.2.2]: https://github.com/gelse/ssh-mcp/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/gelse/ssh-mcp/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/gelse/ssh-mcp/releases/tag/v0.2.0
