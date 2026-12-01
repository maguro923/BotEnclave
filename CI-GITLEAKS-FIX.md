# CI secrets-scan fix (apply via the GitHub Web UI — ci.yml is not
# pushed from the agent side)

## Why

The `secrets-scan` job fails with:

```
🛑 missing gitleaks license. Go grab one at gitleaks.io and store it
as a GitHub Secret named GITLEAKS_LICENSE.
```

`gitleaks/gitleaks-action@v2` looks up the account type through the
unauthenticated GitHub API; when that call is rate-limited (as in the
2026-11-27 runs), it falls back to enforcing a paid license. The
gitleaks CLI itself is MIT-licensed and free — run it directly and
the job no longer depends on that lookup or any license.

## Change

In `.github/workflows/ci.yml`, replace the whole `secrets-scan` job:

```yaml
  secrets-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: gitleaks/gitleaks-action@v2
```

with:

```yaml
  secrets-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - name: Install gitleaks (OSS binary, checksum-verified)
        run: |
          curl -sSfL -o /tmp/gitleaks.tar.gz https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz
          echo "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb  /tmp/gitleaks.tar.gz" | sha256sum -c -
          tar -xzf /tmp/gitleaks.tar.gz -C /tmp gitleaks
      - name: Scan git history for secrets
        run: /tmp/gitleaks git --redact .
```

Version pinned: gitleaks v8.30.1 (latest as of 2026-11-27).
`gitleaks git .` scans the full history (fetch-depth: 0 above) and
exits non-zero when a leak is found, failing the job the same way
the action did.

## Follow-up (2026-11-27, applied and pushed: 8b27efb)

With the action replaced, the scan ran and reported 1 finding: the
`generic-api-key` rule matched `t.FourKeyMap=...` inside the vendored
minified `botmgr/static/vendor/xterm/xterm.js` — a false positive in
pinned third-party code. Fixed by adding `.gitleaks.toml` with a
path allowlist for `botmgr/static/vendor/.*`; everything else is
still scanned across the full history. Verified locally with
gitleaks 8.30.1: history scan and tree scan both report no leaks.
No further ci.yml change is needed.
