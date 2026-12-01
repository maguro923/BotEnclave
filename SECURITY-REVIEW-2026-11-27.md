# Security design re-review — 2026-11-27 (local note, not published)

Scope: full re-check of the security design after the Nov 26–27 fix
batches (HTTPS, access.toml, publish_release / point_current helper
ops, logging unification, TLS rotation, usernames, i18n). Method:
line-by-line read of the privileged and input-facing surfaces, plus
the existing negative/rejection tests.

## Verdict

The design still holds. The permission-model fixes moved work INTO
the helper instead of widening the manager's reach, and no surface
reviewed has regressed. One substantive gap was found and fixed
(F1). The rest are observations.

## Confirmed, per surface

- **Helper (helperd.py)** — fixed op enumeration; unknown request
  keys rejected; every argument validated at the boundary (bot-name
  regex, release-id regex, process-identity bounds, grace bounds,
  console text length/NUL, resize bounds). No shell anywhere; tmux
  is reached via `su` + `shlex.join` of fixed argv; console input
  uses `send-keys -l --`. Launch configs are re-validated
  (config_from_json) and cwd is confined to the bot's own tree after
  resolution. stop_bot re-verifies PID start-times before SIGKILL
  (no recycled-PID kills). The new ops are symlink-safe:
  publish_release lstat()s and never follows links; point_current
  refuses a symlinked release dir and swaps atomically.
  delete_bot_files refuses symlinked bot dirs.
- **File operations (fileops.py)** — zone allowlist (venvs never
  exposed), `..`/absolute/NUL rejected, every existing path
  component checked for symlinks, O_NOFOLLOW + /proc/self/fd
  realpath re-check on reads, size caps on read/edit, atomic writes.
- **Web app (app.py)** — single `authorize()` ownership check behind
  a `bot_access` dependency, PLUS a startup assertion that fails
  the whole app if any `{bot_id}` route lacks the guard (the HMAC
  webhook is the one explicit exemption). Guests probing other
  users' bots get 404s that don't confirm existence (including the
  create-bot name-collision path). Settings are admin-only and the
  language value is allowlist-validated. Env GET returns keys only;
  audit records key counts, never values; log streaming masks
  secret values. Upload is size-capped while streaming and cleaned
  up in a finally. Admin user deletion guards the last admin.
  WebSockets: Origin-vs-Host check, per-message user revalidation
  on the overview socket, private capture mode on console connect,
  history cleared on disconnect. Cookies: HttpOnly, Secure,
  SameSite=Lax.
- **Deploy (deploy.py)** — git URL scheme allowlist, leading-dash
  and control-char rejection, `protocol.file.allow=never`, branch
  regex with `..`/`.lock` rejection. URL credentials are redacted
  from logs AND rewritten out of the cloned .git/config before the
  release is published (the bot group can never read them). ZIP:
  member-count and expansion caps, traversal rejection, symlink
  members rejected outright. Activation builds the launch command
  itself (release venv python + detected entry, cwd=data/) — never
  from archive contents — and rolls back to the previous release on
  failure. Work runs in a subprocess with a timeout and a
  process-tree kill.
- **Webhook** — HMAC + timestamp verified before bot existence is
  revealed (uniform 401), payload capped, repo/branch must match
  the stored (Fernet-encrypted) source, rejects are audited.
- **Auth (auth/)** — setup token compared with hmac.compare_digest,
  single-use (file unlinked on success), double count-check closes
  the setup race; login has per-(client,email) throttling plus
  account lockout; TOTP backup codes are single-use and count
  toward lockout; the FastAPI Users router is reduced to GET-only.
- **Access control (access.py)** — strict parse for validation;
  serve uses the lenient loader whose only fallback is
  loopback-only (fail-closed, never wider than intended);
  X-Forwarded-For is never trusted.
- **Secrets (envstore.py / launcher.py)** — env keys validated
  against a strict regex; systemd-creds ciphertext names are bound
  to the bot; the helper decrypts and merges so plaintext never
  passes through the manager on that path; the launcher strips
  loader-injection keys (LD_PRELOAD, PYTHONPATH, NODE_OPTIONS, …)
  and the launch FIFO is single-use (unlinked after read, removed
  on every failure path). `_start_via_unit` refuses to carry raw
  secret values in launch.json.
- **TLS / logging changes** — rotation replaces the pair atomically
  and keeps serving on the old pair if renewal fails; unified
  logging goes to stderr → journald (root/journal-group only),
  audit.log and per-bot logs stay separate as designed.

## F1 — restore did not restore the OS-side layout (FIXED)

`restore_backup` copied files back owned by the restore operator
with umask-default modes, and nothing recreated the per-bot OS
users. Consequences: on a fresh host no restored bot could start
(bm-<bot> missing, nothing recreates it); on the same host a bot's
`data/` came back 0755/0644 instead of 0700 (a dotenv-mode `.env`
world-readable) and root-owned, so bots and the manager could not
write their own files — inviting chmod-777 improvisation.

Fix: restore (as root) now re-applies the layout through the
helper's own SystemExecutor.create_user plus content hand-back
(data 0700/0600 bot-owned, logs contents manager-group-readable,
releases re-published via publish_release), chowns top-level files
back to the data root's owner, and reports anything it could not
re-apply as a printed warning. Non-root restores warn instead of
silently skipping. Tests: warning path (monkeypatched euid) and a
root-gated end-to-end layout test. Docs (backup.md) and CHANGELOG
updated.

## Observations (no action taken)

- pip-audit in CI would flag the runner's own pip if the
  pip-upgrade step ever changed; today CI upgrades pip first, and
  all project dependencies audit clean.
- Starlette 1.10 deprecates httpx-based TestClient (warning only);
  watch when the test client migrates to httpx2.
- publish_release has a theoretical TOCTOU between lstat and
  chown/chmod, but both use follow_symlinks=False, so a swapped-in
  symlink is only ever lchown'ed itself — the target is never
  touched. Accepted.
- By design, unchanged: dotenv mode stores plaintext in data/.env
  (documented weakness, opt-in per bot); access allow_all=true is
  an explicit operator choice; TLS is self-signed by design.
