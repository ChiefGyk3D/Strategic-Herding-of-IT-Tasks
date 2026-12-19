# Pre-clone repository guard

[The policy library](../shit/clone_guard.py) parses literal commands, repository URLs, Git settings, and scanner reports without starting processes or reading files. [The runner](../scripts/clone_guard_run.py) verifies paths, probes Git configuration in each effective working directory, and runs the configured scanner on explicit request. The runner never executes the command under review.

## Check a command

Keep the runner and configuration outside the checkout being inspected. Have the operator pin the policy path and runner arguments outside the guarded account's control. Use a regular TOML file of at most 64 KiB. Symlinks are forbidden anywhere in the path.

By default, `--hook`, `--command` and `--scan` require root or a separate trusted broker account to own the file and every parent directory up to `/`. Run the guard as the unprivileged account being guarded. The runner rejects any component owned by that account, writable by group or others, or writable with the runner's effective credentials. A file owner can change its permissions, and a writable directory can allow replacement of a read-only policy.

For single-user development only, `--allow-user-owned-config` permits a file owned by the runner's user with mode exactly `0600`. It allows user-controlled directories and sticky temporary directories. Never enable it in an enforcement hook. An agent with that user's permissions could edit the allowlist in one command and clone from the newly allowed source in the next.

```toml
[clone_guard]
trusted_hosts = ["git.example.org"]
trusted_owners = ["example-team"]
git_path = "/usr/bin/git"
scanner_path = "/opt/bouncer/1.1.2/bin/bouncer"
allow_user_owned_binary = false
runtime = "podman"
snyk = false
```

Run from the command's working directory with its actual environment. Use Python isolated mode to exclude caller-supplied module paths.

```sh
python3 -I scripts/clone_guard_run.py --config /etc/shit/guard.toml \
  --command 'git clone https://git.example.org/example-team/app.git'
```

Proceed only on exit 0. A denial or configuration error returns 2. A caller must also deny on startup failure or timeout. The command check covers Git clone, fetch, pull, remote, submodule, ls-remote, remote archive, and GitHub CLI repository acquisition.

Repository URLs must use HTTPS on the default port or explicit port 443 and match both allowlists for acquisition. The guard rejects userinfo, IP literals, ambiguous paths, SSH URLs and SCP syntax. SSH configuration can redirect even a trusted hostname. Unquoted shell parentheses, incomplete quotes and parser errors also cause denial.

Git probes have a five-second deadline and a 64 KiB output limit. The guard blocks URL rewrites, hooks paths, unapproved credential helpers, `core.sshCommand`, `GIT_SSH*`, and TLS overrides. This includes host-specific settings for `http.sslVerify`, `http.sslCAInfo` and `http.sslCAPath`, even if verification is enabled. Leave `GIT_SSL_NO_VERIFY`, `GIT_SSL_CAINFO` and `GIT_SSL_CAPATH` unset.

The check covers the requested URL. A local `gh` configuration can select SSH for repository operations, and HTTP redirects can change the destination after approval. Pin `gh` to HTTPS in operator-controlled settings and enforce allowed destinations at the network boundary, including redirect targets.

## Stage 1 PreToolUse hook

For a host that passes Bash events on stdin and blocks on exit 2, add this entry to its trusted hook configuration. Replace the example paths with absolute paths to the installed runner, Python interpreter and operator configuration.

```json
{
  "hooks": {
    "PreToolUse": [{
      "matcher": "Bash",
      "hooks": [{
        "type": "command",
        "command": "/usr/bin/python3 -I /opt/shit/scripts/clone_guard_run.py --config /etc/shit/guard.toml --hook"
      }]
    }]
  }
}
```

Run the hook in the same directory and environment as the proposed command. The runner reads one JSON event (1 MiB maximum, five seconds) with `hook_event_name` set to `PreToolUse`, `tool_name` set to `Bash`, an exact absolute `cwd` matching the runner and a string `tool_input.command`. It exits silently on allow. Never interpolate command text into the hook command. Enforce denial on timeout or runner failure at the host boundary. A host that continues after a hook failure needs a separate enforcement mechanism.

## Pin the scanner

Set `scanner_path` to a specific release's absolute executable path. The version above is illustrative. Verify the release digest during provisioning and keep that file immutable to the calling user. The runner checks ownership and permissions at execution time. It requires a nonempty report version but does not compare it to the path or verify a digest.

Use root-owned binaries and directories by default. A user-owned scanner or parent requires explicit opt-in with `allow_user_owned_binary = true`. This lets that user replace the scanner and read any token it receives. The older `allow_user_owned_binaries = true` also covers Git, credential helpers and search directories. Keep it off when only the scanner needs an exception. Symlinks, paths under `/tmp` and group or world write access remain prohibited.

## Scan a repository

```sh
python3 -I scripts/clone_guard_run.py --config /etc/shit/guard.toml \
  --scan https://git.example.org/another-team/app.git --ref release/v1
```

The runner passes `--runtime podman --json` to the configured scanner by default. Provision rootless Podman separately. The scanner gets a fixed system search path and receives `SNYK_TOKEN` only with `snyk = true`. Supply credentials through the controlled environment only. Never put secrets in URLs, refs or flags. The runner rejects arguments containing the current Snyk token. The scanner controls its container environment.

A successful scan requires exit 0 and a complete git-bouncer schema 1 pass for the requested target within 300 seconds and 1 MiB of stdout. A full commit ID supplied as the ref must match the report.

## Stage 2 receipt redemption

A scan does not change the allowlists or authorize a later clone. Stage 1 denies a chain such as `bouncer scan URL && git clone URL`. Receipt redemption and broker integration are tracked separately for Stage 2. Keep arbitrary scripts and interpreter code inside a separate execution sandbox because literal command checks cannot predict their runtime behavior.
