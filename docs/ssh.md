# Brokered SSH troubleshooting runner

`shit-ssh` is a standalone, pure-stdlib SSH onboarding wizard and troubleshooting runner kept outside the offline `shit/` package (matching [Worker worktrees](worktree.md) and the local lease broker). It enforces least-privilege defaults, hardware-backed or dedicated keys, pinned host keys, closed read-only diagnostic probes, streaming DLP redaction, and metadata-only audit logging.

## Security model

- **Local-only target config (`0600`):** targets live in `~/.config/shit/ssh-targets.json` (override with `--config` or `SHIT_SSH_CONFIG`). Every config, key, known_hosts, and audit path is verified via step-by-step `dir_fd` traversal from `/` with `O_NOFOLLOW`, owner-only permissions (`0600` files, `0700` parent directories), single hardlink checks, non-Git-repository confinement, and bounded `fcntl.flock` sidecar locking. JSON configs enforce pre-parse nesting depth caps and duplicate-key rejection.
- **No agent hijacking, PATH hijacking, or config injection:** `shit-ssh` resolves `ssh` and `ssh-keygen` from fixed trusted system directories (`/usr/bin`, `/bin`, `/usr/local/bin`), sets a fixed safe `PATH=/usr/bin:/bin`, explicitly strips `SSH_AUTH_SOCK`, `SSH_AGENT_PID`, `SSH_ASKPASS`, and dynamic loader variables from child environments, passes `-F /dev/null`, and enforces `-o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=<pinned> -o ForwardAgent=no -o ForwardX11=no -o ClearAllForwardings=yes -o ConnectTimeout=10` with a strict process-group timeout.
- **Zero `shell=True`:** every `ssh` and `ssh-keygen` call uses argv lists directly.
- **DLP redaction:** captured stdout and stderr pass through `shit.stdout_dlp` (`redact_text`) before printing. Targets with `data_class=private` (the default) emit a warning header on stderr before running.
- **Metadata-only audit log:** every action appends a `0600` JSONL record under a bounded sidecar lock to `~/.local/state/shit/ssh-audit.jsonl` (override with `--audit-log` or `SHIT_SSH_AUDIT_LOG`) containing timestamps, alias, mode, operation name (fixed `"blocked-command"` on denials, never raw untrusted argv), issue/validated 32-hex lease IDs (fixed `"invalid-lease-id"` if malformed), exit code, duration, and redaction counts. For `test`, `diag`, and `exec`, `shit-ssh` records a pre-execution `phase="attempt"` entry and fails closed if writing fails, then always writes `phase="outcome"` in a `finally` block (preserving completed remote output and exit code with a stderr warning if the post-run audit append fails). It never records PINs, passphrases, secrets, or raw command output.

## Key onboarding modes

`shit-ssh init <alias>` supports three key modes:

1. **`fido2-sk` (recommended default):** creates a hardware-backed `ed25519-sk` key via `ssh-keygen -t ed25519-sk -O verify-required -O application=ssh:shit-<alias> -f <key_path> -C shit-<alias>` (add `--resident` for `-O resident`). Before waiting for hardware interaction, `shit-ssh` prints a clear presence prompt to stderr. It never reads, logs, echoes, or caches PINs or passphrases, and fails fast in `--non-interactive` or non-TTY sessions.
2. **`local-ed25519`:** generates a dedicated `0600` `ed25519` key outside any Git repository (default `~/.config/shit/ssh-keys/shit-<alias>`).
3. **`explicit-local`:** validates and binds an explicitly passed `--key-path`. It rejects symlinks, hardlinks, loose permissions, paths inside a Git repository, and shared personal `~/.ssh/id_*` keys. Silent `~/.ssh/id_*` discovery is always disabled.

## Onboarding a target

```sh
shit-ssh init app-prod --host host --user ops-diag --key-mode fido2-sk
```

`shit-ssh init` writes the local target entry and prints copy-paste remote onboarding commands using the placeholder `host`:

1. Create an unprivileged `ops-diag` user with no `sudo` and no `docker` group membership.
2. Install the forced-command `authorized_keys` line with `restrict,no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty,command="/usr/local/libexec/shit-ro-dispatch"` (for `read-only` targets) or `command="/usr/local/libexec/shit-maint-dispatch"` (for `lease-gated-write` targets).
3. Pin the remote host key fail-closed into `~/.config/shit/ssh-known-hosts` (`0600`) only after exact SHA256 fingerprint match against `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`.
4. A one-line revoke and rollback command to remove the key and diagnostic user cleanly.
5. Targets remain staged until `shit-ssh test <alias>` completes end-to-end verification.

## Commands

| Command | Purpose |
| --- | --- |
| `shit-ssh init <alias> --host HOST` | Create or bind a key, save target metadata, and print remote setup/rollback commands |
| `shit-ssh list [--json]` | List configured target aliases and policy metadata |
| `shit-ssh test <alias>` | Validate pinned key and known_hosts, then run the read-only `uptime` probe |
| `shit-ssh diag <alias> <probe> [unit] [--lines N]` | Run a closed-allowlist read-only diagnostic probe |
| `shit-ssh exec <alias> --issue OWNER/REPO#N -- <cmd>` | Run a lease-gated command on a `lease-gated-write` target |

## Read-only diagnostic probes

`shit-ssh diag` accepts only a closed allowlist of read-only probes:

- `uptime`
- `disk` (`df -hP`)
- `memory` (`free -m`)
- `sockets` (`ss -tulpn`)
- `service-status <unit>` (`systemctl status --no-pager -- <unit>`)
- `journal <unit> [--lines N]` (`journalctl --no-pager -u <unit> -n <N>`, bounded `1..500`, default `50`)
- `routes` (`ip route show`)
- `dns` (`resolvectl status`)

Unit names are strictly validated against `^[A-Za-z0-9][A-Za-z0-9@._:-]{0,127}$` with `..` rejected.

## Lease-gated write execution

Targets default to `access_mode=read-only`. Running `shit-ssh exec` against a `read-only` target is denied and prints the operator handoff instruction (`ssh -t host 'sudo ...'`).

On a target explicitly configured with `--access-mode lease-gated-write`:

1. `--issue OWNER/REPO#N` is mandatory.
2. `shit-ssh` verifies a signed approval lease through the local lease broker ([Approvals and task-scoped leases](approval.md)) bound to `--issue` and scope `ssh-write:<alias>`.
3. Even with a valid lease, `shit-ssh exec` enforces a closed allowlist of bounded operational maintenance commands (`systemctl <status|reload|restart> <unit>`, `service <unit> <status|reload|restart>`, `journalctl --vacuum-time=...` or `--vacuum-size=...`, `apt-get update`, `logrotate -f /etc/logrotate.d/<name>`). Service `reload` and `restart` operations additionally require `<unit>` to be explicitly listed in the target's `allowed_units` (`--allowed-unit` on `init`, fail-closed when empty) and never permit units containing `reboot`, `poweroff`, `halt`, `shutdown`, `kexec`, `rescue`, `emergency`, `docker`, `sshd`, or `ssh`. All interpreters (`python3`, `perl`, `node`, `sh`, `bash`), multicall binaries (`busybox`), container/root escalation tools (`docker`, `podman`, `sudo`), destructive commands (`rm`, `dd`, `mkfs`), reboots, firewall tools, path-qualified binaries, and unlisted commands are denied by default.
4. Output capture is incrementally bounded to 1 MiB while reading; if a remote process exceeds the cap, `shit-ssh` kills the process group immediately without buffering unbounded output.
