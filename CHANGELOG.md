# Changelog

## Unreleased

- Removed: internal development documents (design notes, the
  implementation plan, dated reviews and proposals) were removed
  from the repository. Documentation is now the README, this
  changelog, the contributing and security notes, and the guides
  under docs/.
- Fixed: the audit log table changed its column widths and row
  heights on every page turn, shifting the pager and breaking the
  layout. Columns are now fixed-width, every row is a single line
  with long values ellipsized, and hovering a cell shows the full
  value.
- Added: clicking an audit log row opens a detail view with the
  full entry, including its hash and previous hash.
- Changed: the audit log page now renders each action as a
  readable label in the UI language (for example "Bot started"),
  with the raw action code kept next to it, and a "System" actor
  label for system entries. Stored entries are unchanged.
- Changed: a manager restart no longer writes an audit entry for
  each bot it re-adopts; adoption is the expected outcome of a
  restart. A recorded-running bot found dead is still recorded.
- Fixed: searching the audit log for "failure" (or "failed") now
  returns every failure entry; the action codes spell failure two
  ways (login.failure vs *.failed) and only one spelling matched
  before.
- Fixed: CI lint failed on a fresh checkout. The release-storage
  migration script carried a shebang while being stored without
  the executable bit, tripping ruff rule EXE001. The shebang is
  removed; the one-off script is run with python3.
- Added: audit log entries now record the source IP address of
  the request that caused them. The audit page shows it in a new
  column and keyword search matches it. Entries written outside a
  request (startup, background loops) carry no address.
- Fixed: the login-failure counter behind the account lockout is
  now incremented with a single atomic UPDATE statement. Parallel
  failed attempts previously used a read-modify-write that could
  lose increments, letting a burst slip extra guesses under the
  lockout threshold.
- Changed: the settings timezone field is now a pulldown listing
  every IANA zone with its current GMT offset (for example
  "Asia/Tokyo (GMT+9)").
- Changed: the audit log page shows 15 entries per page, newest
  first, with prev/next and numbered page buttons, and can be searched by
  keyword (actor, action, target, detail) and by time range. The
  audit API now returns one page plus the total count.
- Added: an NTP server setting and a "Sync now" button on the
  settings page. Syncing queries the configured server over SNTP
  and sets the host clock through the privileged helper
  (set_system_time, range-validated); the measured clock offset is
  no longer displayed.
- Changed: self-signed TLS keys are now RSA-3072. Elliptic-curve
  keys are no longer generated, and an existing EC pair is rotated
  to RSA automatically at startup (sealed installs converge
  through the usual helper rotation).

- Added: a Server status page (administrators only) with live
  charts of host CPU, memory, disk I/O and network throughput.
  Metrics are sampled from /proc every 5 seconds into the existing
  SQLite database: raw samples are kept for 48 hours and 1-minute
  averages for 31 days, selectable from a range pulldown (1 hour /
  24 hours / 7 days / 30 days). Charts are drawn with Chart.js,
  vendored under static/vendor/chartjs.
- Changed: the top page (/) is now the server status page for
  administrators (guests are redirected to the bot list), and the
  bot list moved from / to /bots. The former /server-status URL
  redirects to /.
- Changed: the server status 1-hour graph now averages the raw
  5-second samples into 30-second buckets. Disk and network rates
  are bursty at 5-second resolution and drew as noise; the stored
  samples and the current-value cards are unchanged.
- Fixed: server status graphs stretched whatever data existed
  across the whole selected range and drew lines across gaps.
  The history API now returns the full bucket grid for the range
  with nulls where no data exists, and the charts leave those
  stretches unplotted.
- Changed: deploy logs are filed under the bot's logs/ folder
  (logs/<release-id>.deploy.log) instead of releases/. Logs left
  in the old location remain readable.
- Added: a "Save as release" button on the bot's Files tab,
  shown while the live tree differs from the newest archived
  release (or none exists yet). It snapshots current/ into
  releases/ as a manual release that can be rolled back to or
  deleted like any other archive.
- Changed: the file manager's new-folder, new-file and rename
  actions ask for the name in an in-page dialog instead of the
  browser's prompt() popup.
- Fixed: uploads past the 50 MB cap (zip deploy and file-tree
  uploads) cut the connection without a response, because the
  request body was abandoned as soon as the cap was hit. The body
  is now drained (up to a bound) and the client receives the
  intended 413.
- Changed: system-package sysroots now share their files through
  a content-addressed store. Identical files (most of the
  dependency closure) are stored once under pkgstore/ in the data
  root and hardlinked into each bot's sysroot, so a second bot
  installing the same tool costs only its unique files. The store
  is manager-owned and not traversable by bots, the shared files
  carry no bot write permission, and a file is only ever linked
  into a sysroot when that bot's own rebuild extracted
  byte-identical content.
- Changed: release storage is now content-addressed. An archive
  is a manifest of the tree's files (each with its SHA-256) plus
  the environment freeze; the contents live once in a per-bot
  blob store, so a new release costs only the bytes of the files
  that changed instead of a full copy of the tree. Rollbacks
  verify every blob against the manifest while rebuilding.
  Existing full-copy archives can be converted in place with
  scripts/migrate_release_storage.py.
- Removed: releases can no longer be deleted — the panel button,
  the API route and the keep-newest-five collection are gone.
  Every release is kept.
- Added: releases carry an operator comment, editable from the
  bot page. Release names are now content hashes (16 hex
  characters) with the creation time shown separately.
- Fixed: the console's "run a file" picker always reported that
  current/ was empty: it still listed the abolished data/ folder
  after the layout rework. It now lists current/ (skipping the
  .venv subtree).
- Added: the bot list shows each bot's disk usage and, for
  running bots, how long it has been up. Both refresh live with
  the state badges.
- Changed: buttons that cannot do anything are now disabled and
  visibly dimmed — Start for a bot that is already running or
  has no launch command, Stop for a bot that is not running —
  on the bot list and on each bot's page, following live state
  changes.
- Fixed (security): pip no longer runs with the manager's
  privileges. pip builds sdist packages by executing their setup
  code, so a crafted requirements.txt in a guest's deploy could
  run arbitrary code as the manager user and read other bots'
  files and the auth database. All pip execution — deploy builds,
  panel package installs, and the archive freeze — now runs as
  the bot's own OS user through the privileged helper, confining
  build-time code to the bot's account. One visible change: the
  panel's package install log now appears when the install
  finishes instead of streaming live.
- Fixed: running pip as the bot user leaked pip's stderr
  warnings (its cache directory is unwritable because the bot
  user's home does not exist) into captured stdout, which
  corrupted archived packages.txt files and emptied the panel's
  package list. Stdout and stderr are now captured separately,
  with stderr shown only when a command fails.
- Fixed: a git clone whose ssh transport never answered held the
  bot's deploy slot for the full 600-second command timeout. ssh
  now runs with BatchMode and a 15-second connect timeout, and a
  timed-out command's whole process group is killed, so no
  grandchild (such as that ssh) outlives its deploy.
- Fixed: password-policy rejections at setup and password change
  returned an empty error message; they now state the reason (the
  minimum length).
- Changed: the READMEs no longer claim that secret values are
  masked in log views. With the standard systemd-creds backend
  the panel never holds the plaintext, so there is nothing it can
  mask with; the claim did not hold for the standard setup.

- Changed: the per-bot file layout. The split between a writable
  data/ tree and read-only releases/ (with per-release venvs/ and a
  current symlink) is replaced by a single live tree, current/,
  which holds the bot's files and its virtual environment (.venv)
  and is both the bot's working directory and the file manager's
  editable zone. releases/ now archives only previous states: when
  a deploy or rollback replaces current/, the outgoing tree is
  saved there together with a packages.txt freeze of its
  environment. Rollback targets a chosen archive and rebuilds its
  environment from that freeze; archives can be deleted individually
  from the Deploy tab (the newest five are kept automatically).
  Release edit sessions are removed — files are edited in current/
  directly. Existing installations are migrated by moving the bot
  folders by hand; there is no automatic migration.


- Fixed: the web console froze permanently in several ordinary
  flows. Opening a bot's page before starting the bot attached the
  console stream before the tmux session existed; the attach died
  (its error text was mistaken for pane output) and the console
  never recovered. A stream that ended mid-session — the bot
  stopped or restarted — likewise left the websocket open with no
  more output. The stream helper now waits up to 30 seconds for
  the session to appear and otherwise ends without emitting data
  (so the manager degrades to snapshot polling), a stream that
  ends closes its websocket, and the page reconnects both the
  console and the log socket with backoff. Snapshot polling also
  survives transient helper errors instead of freezing.
- Fixed: installing a Python version on selection failed with
  "uv is not available on this host" when the panel ran under the
  systemd unit, which starts the system interpreter with the
  manager venv's site-packages on PYTHONPATH — the uv bundled in
  that venv was invisible to a lookup keyed on the running
  interpreter. uv is now also located through the venv the botmgr
  package itself lives in, or run as a module of the current
  interpreter when the uv package is importable. The managed
  directory is created owned by the manager user, and uv runs
  hermetically (data root as working directory, config discovery
  disabled) so an unrelated uv.toml in the process's working
  directory can neither change nor break the install.
- Added: each bot can pin a Python version (bot creation form, bot
  settings, or `botmgr bot-add --python`). Deploys then build the
  bot's virtualenv with that interpreter instead of the manager's
  own Python. Supported versions that are not installed yet are
  downloaded and installed with uv into a managed directory under
  the data root when the version is chosen; the choice takes
  effect on the next deploy.
- Fixed (security): the panel's databases were world-readable on
  disk. auth.db — which holds live session tokens and password
  hashes — plus botmgr.db and audit.log were created mode 0644, so
  any local user, including a bot's own OS user, could read them; a
  stolen session cookie gave full administrator access. The serve
  process now runs with a private umask and tightens existing files
  to 0600 at startup (manager-only directories to 0700). The helper
  and pip children reset their own umask, since they create files
  the bots must read and sudo preserves the caller's mask.
- Fixed: the web console's mouse wheel could not scroll. The tmux
  server now enables mouse mode, so the attached client turns on
  mouse reporting in the browser terminal and the wheel enters
  copy mode over the pane history. Already-running bots pick this
  up at their next start (the option is read when a bot's tmux
  server starts).
- Fixed: the web console was completely dead (no output, no input)
  in sudo-based installs: the root-owned helper entry script dropped
  its arguments, so the streaming invocation
  (`--console-stream <bot> <cols> <rows>`) silently started the
  helper's request/response mode instead. The entry now forwards
  `"$@"`.
- Fixed: if a console byte stream dies before its first frame, the
  console WebSocket now falls back to snapshot polling instead of
  leaving the operator with a dead console.
- Changed: the interactive console is now a raw terminal stream
  (the helper attaches a tmux client to the bot's pane on a PTY and
  pumps bytes both ways, like a hypervisor web console) instead of
  4-per-second screen snapshots. Scrollback, control keys, paste
  and resize behave like a real terminal. Snapshot polling remains
  as a fallback for transports that cannot stream.
- Fixed: the bot runtime mode (`--bot-runtime`) is now recorded in
  the store and reused on later starts, so restarting the manager
  can no longer silently switch how bots are started (helper vs
  per-bot systemd units). The settings page shows the active mode.
- Fixed: the pane launcher command is built with full shell quoting
  in both start paths; install paths containing spaces or shell
  characters previously broke the pane shell command (and were an
  injection surface into it).
- Fixed: the console log view no longer force-scrolls to the bottom
  on every new line; it follows the tail only while the reader is
  already at the bottom, so earlier output stays readable.
- Fixed: the package install/remove output can now be dismissed
  with a clear button; previously a long pip log stayed on the page
  until the next package operation.
- Added: a bot with no release yet can now start a panel edit
  session from an empty staging area, so its first release can be
  written by hand (for example a minimal `main.py`) instead of
  requiring a zip upload or a git deploy first. The commit is
  refused if a release was deployed while the session was open.
- Added: a per-bot restart policy on the bot page — never restart,
  retry once after 5 seconds (the default), or retry up to three
  times (5s / 15s / 60s) — replacing the fixed backoff schedule and
  the crash-window rules. Independently of the policy, a bot that
  dies within 10 seconds of starting is never restarted: startup
  errors are deterministic and retrying them would only churn the
  log. A run of 60 seconds or more counts as a success and resets
  the retry budget.
- Added: per-bot autostart (default off). Bots with autostart enabled
  are started automatically when BotEnclave itself starts; a bot
  found dead after manager downtime parks in `attention` unless
  autostart brings it back.
- Changed: the default secret backend for new bots is now
  systemd-creds.
- Fixed: saving environment variables with the systemd-creds backend
  failed with `io.systemd.InteractiveAuthenticationRequired` —
  encrypting with the host key is not available to the unprivileged
  manager process. The encryption is now performed by the privileged
  helper.
- Fixed (critical): pip operations inherited the manager's
  PYTHONPATH, so pip treated the manager's own packages as installed
  in a bot's venv. Installing discord.py skipped its idna dependency
  (the manager's environment satisfies it via httpx), the package
  list showed packages that were not in the bot's venv at all, and
  manually "installing" the missing package changed nothing. All pip
  invocations — panel installs and deploy-time venv/requirements
  builds — now run with PYTHONPATH/PYTHONHOME removed. Existing bot
  venvs built while this bug was live may be missing dependencies;
  redeploy the release (or reinstall the packages) to repair them.
- Fixed: deleting a bot could leave its whole file tree behind when
  any bot process was still alive (userdel refuses while the user
  owns processes, and the registration had already been removed, so
  the orphaned releases silently resurfaced in the next bot reusing
  the name). Deletion now terminates the bot user's processes and
  tmux server first, removes files before the user, and drops the
  registration only after the system teardown succeeds — a failure
  leaves the bot visible for a retry instead of orphaning its files.
- Fixed: non-ASCII text (arrows such as ←, Japanese, …) could reach
  the console log garbled on systems whose locale is not UTF-8: tmux
  is now always started with `-u` (forced UTF-8), the manager and bot
  units set LANG=C.UTF-8, helper output is decoded as UTF-8
  explicitly, and the log reader no longer surfaces a dangling
  replacement character when a line or the tail window is cut in the
  middle of a multi-byte character.
- Changed: package installation accepts several specs at once,
  separated by commas or spaces; all are validated before anything is
  installed, then installed and recorded one by one.
- Added: a "Clear view" button on the bot log. It clears only the
  display — the log file itself is untouched, and new lines keep
  arriving.
- Fixed: `systemctl stop botenclave` appeared to hang. Graceful
  shutdown waited indefinitely for the panel's open WebSockets; the
  server now force-closes connections after 5 seconds and the unit
  declares TimeoutStopSec=20 (re-run scripts/install.sh or
  `botmgr systemd install` to pick up the new unit).
- Added: per-bot launch command override. The bot page's Deploy tab
  shows the effective command and lets you pin a custom one (kept
  across deploys and rollbacks, applied from the next start) or reset
  to the release default.
- Changed: the bot page's state, uptime and disk usage now refresh
  every second (state and uptime are exact; disk usage is measured at
  most every 5 seconds).
- Added: a global timezone setting (default: the system timezone).
  Every displayed timestamp — audit log, deploy history, and the rest
  — is formatted in that zone as yyyy-mm-dd hh:mm:ss. The settings
  page shows the live server clock and the NTP synchronization state
  (the clock itself stays disciplined by systemd-timesyncd; the panel
  reports, never adjusts).
- Changed: temporary passwords are no longer issued for admin
  accounts from the panel, so a panel admin cannot take over a peer
  admin's account. Admin password recovery moves to the terminal:
  `botmgr reset-password <email>` (forced change and session
  revocation apply as before).
- Removed: bot deletion's keep-files option (the API's `purge_files`
  parameter and the CLI's `--purge-files` flag). Deleting a bot now
  always removes its registration and its whole file tree together;
  the confirmation prompt says so explicitly.
- Fixed: saving a release edit as a new release failed with
  "Permission denied" on the edited files. Files written through the
  panel are created by the privileged helper and ended up owned by
  the wrong account (root or the bot) with modes the manager's deploy
  worker could not read. Helper-written files now belong to their
  real owner per zone (the bot in `data/`, the manager in the edit
  staging area), and an edit preserves the replaced file's mode.
- Changed: `scripts/install.sh` stops a running manager before
  replacing its package, unit or sudoers files, verifies the stop,
  and starts the new build afterwards. `scripts/uninstall.sh` stops
  the manager first and verifies it stopped before removing anything,
  and refuses a purge while a bot unit is still running. A
  crash-looping unit (systemd state "activating") counts as running
  in both scripts. install.sh also keeps the install directory
  traversable regardless of umask, so the manager and bot users can
  always execute from the venv.
- Changed: the file editor now closes when the operator navigates to
  another directory (with the usual unsaved-changes prompt), and has
  a close button in its header as well as below the editor.
- Added: release edit sessions. The Files tab can stage an editable
  copy of the active release; files may be changed one by one and are
  only published when the operator saves them as a new release (the
  smallest unit of change). The previous release is untouched and
  remains the rollback target. A commit is refused if the active
  release changed since editing began.
- Added: per-bot extra packages. The Environment tab installs pip
  packages into the bot's own per-release virtual environment only
  (fully isolated from other bots), records them, and re-applies them
  on every future deploy and edit commit; they can also be removed
  again from the same panel.
- Changed: the file editor now uses CodeMirror (vendored, no CDN)
  with syntax highlighting for Python, YAML, JSON/JS, HTML, CSS,
  Markdown and shell files, line numbers, a dirty indicator and
  Ctrl/Cmd+S saving. Saving always reports its outcome explicitly:
  a timestamped success mark or the server's error detail.
- Changed: the panel UI was redesigned around a sidebar layout
  (soft slate sidebar in both themes, light by default with a dark
  option). The bot page groups its sections into tabs (Deploy,
  Console, Files, Environment) and shows uptime, the active release
  and disk usage as one compact line under the bot name. The
  settings page is reduced to language and appearance. A new
  Deploys page lists releases across all visible bots.
- Fixed: starting a bot that exits immediately (a crasher, a
  one-shot script) could fail with "pane process vanished during
  start": the helper read the pane's process identity after
  unblocking the launcher, racing the bot's exit and tmux reaping
  the pane. The identity is now captured while the launcher is
  still blocked on its launch FIFO (the identity survives the exec
  into the bot), so instant-exit bots start reliably.
- Fixed: restoring a backup did not restore the OS-side layout.
  Restored files were owned by whoever ran the restore with default
  permissions (a bot's `data/` came back world-readable instead of
  0700), and on a fresh host the per-bot OS users did not exist, so
  no restored bot could start. A restore run as root now re-applies
  users, ownership and permissions for every restored bot and
  reports anything it could not re-apply as a warning.

- Fixed: deploy activation failed with `Permission denied`
  (Errno 13) after a successful build. Switching the `current`
  symlink happens inside the bot-owned folder, which the manager
  may only traverse; the swap now goes through the privileged
  helper (`point_current`), atomically as before.
- Fixed: opening the console of a bot that is not running raised
  an exception (tmux has no server to capture) and logged a
  traceback. A missing tmux server now reads as an empty pane.
- Fixed: Git/ZIP deploys failed with `PermissionError: [Errno 1]`
  when the panel ran with per-bot OS users. The deploy worker
  (running as the manager user) tried to hand the built release to
  the bot's group itself, but a non-owner `chown` is not permitted
  and the manager is not a member of the bot's group. Publishing a
  release now goes through the privileged helper like every other
  root operation; the worker only builds.
- Fixed: the live console could not connect on fresh installs
  (`No supported WebSocket library detected`, console requests
  answered 404). The `websockets` package is now a dependency.
- Changed: the manager's operational logging is unified on Python
  logging to standard error — under systemd, the journal
  (`journalctl -u botenclave`) — covering the server's own messages
  and uvicorn's in one format. The audit trail (`audit.log`) and
  per-bot logs are unchanged.

- Changed: the self-signed TLS certificate is now short-lived —
  31-day validity, renewed roughly monthly. When 7 days or less
  remain (checked at startup and daily while running) a fresh key
  pair replaces both files atomically, with the address list
  recomputed; a failed renewal keeps the old pair serving and is
  retried, never taking the panel down. Under systemd the manager
  restarts itself to apply a renewal (the manager unit is now
  `Restart=always`); elsewhere the new pair applies at the next
  restart. Certificates issued before this change (multi-year
  validity) are replaced once at startup, so existing installs
  converge on the monthly cycle.
- Added: usernames. The first-run setup registers a username next
  to the email address, it can be changed under Account, and it is
  shown in the header and the user list. Email remains the login
  identifier.
- Added: panel languages — English and Japanese. The language is
  chosen at first-run setup and can be changed at any time by an
  administrator under the new Settings page; it applies to the
  whole panel.
- Added: password confirmation on the setup form (a mismatch is an
  error), show/hide buttons on the password fields of the login,
  setup and account forms, a light/dark theme toggle (light by
  default, remembered per browser), and the service name in the
  header of every page, including login and setup.

- Fixed: a malformed `access.toml` (for example an unquoted IP
  address) made the manager exit and systemd restart it in a loop,
  taking the panel down entirely — including on loopback. The
  manager now falls back to the loopback-only policy and logs the
  parse error prominently; the fallback can only be more
  restrictive than intended, never more open. `botmgr access`
  remains strict and is the documented way to validate the file
  before restarting.
- Fixed: re-running the installer silently reused everything. It now
  lists the existing settings and data found in the data root and
  states that nothing is overwritten, replaces a still-unused setup
  token with a fresh one (previously the first token stayed valid
  until setup completed, across any number of reinstalls), and keeps
  a manager bind (`--host`/`--port`) previously set with
  `botmgr systemd install` instead of resetting it to the defaults;
  the health check and the printed URL now use that port.

- Added: panel access control via `<root>/access.toml` (mode 600,
  terminal-edited, applied at restart, fail-closed on malformed
  input). Loopback is always allowed; the `allow` list admits
  further clients by IP address or CIDR range, and admitting
  anything beyond loopback widens the bind to all interfaces while
  the manager enforces the list itself with 403 responses.
  `allow_all = true` disables the restriction. `botmgr access`
  prints the effective policy.
- Added: the panel now serves HTTPS with a self-signed certificate
  generated locally at first start (`tls-cert.pem` / `tls-key.pem`
  in the data root, five-year validity, covering localhost, the
  hostname and the host's current addresses). Plain HTTP is no
  longer served at all — the port refuses non-TLS requests instead
  of redirecting them. This also makes the rebinding option in the
  setup guide fully usable, since `Secure` session cookies now hold
  on any address.

- Added `scripts/install.sh`: one-shot production setup
  (prerequisites, package, manager user, systemd unit, first start).
  Idempotent.
- Removed the quickstart (single-host) layout from the documentation.
  The systemd layout is the one supported setup, and the installer
  script performs it.
- Documentation: the setup guide and both READMEs now state the
  loopback-only bind up front instead of sending the reader to
  `http://<host>:8000/`, present the SSH tunnel as the recommended
  way in, and spell out why rebinding alone is not a working setup
  (login page reachable, but credentials unencrypted and `Secure`
  cookies dropped over plain HTTP at a non-localhost address).
- Fixed a pre-UI-change bug-hunt pass (37 new regression tests):
  supervision now survives one bot's helper failure instead of stopping
  for every bot, and a failed stop stays retryable; the manager group
  is wired into bot directory ownership so the panel can read bot logs
  in the systemd layout; private console mode can no longer be
  overridden by the watchdog's capture repair; process sweeps verify
  start times before SIGKILL; first-run setup is atomic under
  concurrency; short passwords return 400 instead of 500; lockouts
  consume the failure count and second-factor failures count toward
  them; a torn audit line no longer breaks viewing or startup, and a
  full retention purge keeps the hash chain valid across restarts;
  downloads support non-ASCII filenames; bot creation no longer
  confirms other users' bot names; deploy permission publishing never
  follows symlinks; git credentials are stripped from the cloned
  release's `.git/config`; a failed activation restores the previous
  release; the deploy worker timeout exceeds its stage budgets and a
  timeout kills the whole worker tree; panel-written files belong to
  the bot user; secret backend migration cannot strand a bot with an
  empty environment; backup restore sanitizes manifest paths; the
  Fernet key is created atomically; `bot-remove` (CLI) deletes the
  bot's secrets like the web path does; deleting a bot unregisters it
  from the supervisor, so the watchdog stops polling it and its name
  can be reused without restarting the manager; the delete flow now
  offers the file-handling choice PLAN 2.4 calls for (files kept by
  default, `?purge_files=true` / `--purge-files` removes the bot's
  whole directory tree through the helper).

## 0.1.0 — 2026-11-26

First release.

- Web panel: dashboard, bot detail with live log view and an
  interactive console (xterm.js, vendored), user management, audit
  viewer. First-run setup with a one-time setup token.
- Supervision core: per-bot state machine with crash backoff and an
  attention state, process identity verification via `/proc`, graceful
  stop with descendant sweep, reconcile on manager restart, watchdog
  with log-capture self-repair and RSS/disk reporting.
- Isolation: one OS user per bot, a small privileged helper with a
  fixed validated operation set, per-bot tmux servers, strict
  directory permissions.
- Deploys: git clone or zip upload in a worker process, entry-point
  detection and syntax verification, per-release virtualenvs, atomic
  `current` switching, two-generation GC, one-click rollback, and
  per-bot HMAC-signed git webhooks (timestamp replay window).
- Secrets: systemd-creds (standard; helper-decrypted at start, or
  PID 1 via `LoadCredentialEncrypted` under systemd units), Fernet,
  and memory-only backends with a `secret-pending` state; optional
  dotenv compatibility mode; Discord token verification and duplicate
  warnings; log masking at display time.
- Accounts: invite-only admin/guest roles, per-bot ownership enforced
  on every route (IDOR test suite), Argon2id, TOTP with backup codes,
  login lockout and rate limits, temporary passwords, guest quotas,
  CSRF and WebSocket origin checks.
- Operations: hash-chained mirrored audit log with retention purges,
  `botmgr` CLI (serve, unlock, audit verify/purge, backup/restore,
  systemd installers), systemd units for the manager and per bot,
  backup/restore with a hash manifest, and an upgrade procedure that
  keeps bots running.
