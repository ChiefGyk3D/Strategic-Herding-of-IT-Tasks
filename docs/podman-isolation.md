# Rootless Podman worker isolation

Tier 1 runs the worker directly under the host account. A separate worktree
separates edits, but the worker still has the account's host access. Tier 2
runs a command inside a rootless Podman container with a dedicated writable
worktree. Stage 1 is opt-in through the standalone script. The Python package
only validates inputs, parses status, and builds arguments. It never launches
a process. A Tier 2 refusal stops the request without retrying at Tier 1.

## Check the host

From a trusted copy of the repository, as the intended non-root worker user,
run either command.

```sh
python3 scripts/podman_run.py --check
python3 scripts/podman_run.py --check --json
```

The launcher rejects real or effective UID 0. It resolves Podman on the
operator's PATH and runs `podman info --format json` with a ten-second
timeout. Exit 0 requires a successful command and a JSON object with
`host.security.rootless` set to boolean `true`. Missing executables, command
errors, timeouts, oversized responses (over 1 MiB), malformed JSON, duplicate
keys, nonfinite numbers, and missing or ambiguous rootless status fail closed
with exit 2. JSON output includes `ready` and either status fields or a fixed
error. The probe reports the cgroup version when available. It does not
exercise image pulls, bind mounts, or enforcement of resource limits.

## Run a worker

Set `IMAGE` to an approved image reference with a SHA-256 digest and `WORKTREE`
to an absolute path to a disposable checkout. For an image that provides
Python and a checkout with a unittest suite, an example invocation is

```sh
python3 scripts/podman_run.py --image "$IMAGE" --require-digest \
  --worktree "$WORKTREE" --timeout 900 --env BUILD_MODE=test \
  -- python3 -m unittest discover -s tests
```

An explicit tag is also accepted without `--require-digest`. The tag
`latest` needs `--allow-latest`. Tags can move. There is no default image.
The worker has no network by default. Enabling it requires both
`--allow-network` and `--network pasta` or `--network slirp4netns`.
Worker network restrictions do not prevent the host client from pulling an image.

Use a caller-owned worktree with mode `0700`. Linux group access is accepted
only for a same-name primary group with no other listed members or primary
users. The directory must have no permissions for others. Each component
is opened relative to a directory descriptor with no symlink following.
Shared writable parents are refused except for system-owned sticky directories
and group writes by a verified user-private group. The filesystem root, the
user's home, parent traversal, commas, and double quotes are refused.
The launcher rechecks the source before use. Podman opens the source by
name, so keep same-account processes that could replace it out of the worker
account. Keep secrets, host sockets, and sensitive files out of the checkout.

## Mandatory controls

| Purpose | Podman arguments |
| --- | --- |
| Lifetime and process handling | `--rm --init` |
| Privileges | `--read-only --cap-drop=ALL --security-opt=no-new-privileges:true --userns=keep-id` |
| Connectivity | `--network=none` by default |
| Resource limits | `--pids-limit=256 --cpus=2 --memory=2048m` by default |
| Temporary storage | `--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=256m` by default |
| Writable checkout | `--mount=type=bind,src=SOURCE,dst=/work,rw --workdir=/work` with both destinations set by `--container-workdir` |
| Environment and arguments | `--env-host=false`, explicit `-e KEY=VAL` pairs, then `--`, image and command arguments |

The CPU range is 0.25 to 16. Memory accepts 128 to 65536 MiB, temporary
storage 16 to 4096 MiB, and the PID limit 16 to 4096. The client timeout
accepts 5 to 7200 seconds and defaults to 900. The launcher passes through
the run exit status and returns 124 on a run timeout. A timeout stops the
client. It does not confirm container removal.

## Security tradeoffs

- **Confidentiality.** The client inherits only PATH, HOME, and XDG_RUNTIME_DIR
  when available. Trust the local executable and account configuration.
  Use `--env` for nonsecret values only. Common credential keys are refused,
  but values appear in process arguments and worker output is passed through.
- **Integrity.** The launcher uses an argument list without a shell and closes
  standard input. The image filesystem is read-only. The worker can change
  every file in its checkout, so review the resulting diff before promotion.
- **Availability.** Tier 2 requires rootless Podman and requests bounded
  resources. Hosts unable to support the flags may reject the run. Verify
  enforcement on the target host. Rootless containers share the host kernel.

## Stage 2 threat model and architecture

Stage 2A (issue `#408`, Part of `#354`, Epic `#95`) documents the living OWASP
Threat Dragon v2 threat model and portable implementation specification for
Phases 2B-2D (hardened OCI image, configurable host auth and egress proxy, and
opt-in `--backend podman` external launcher wiring):

- [Tier-2 Podman worker isolation threat model](podman-threat-model.md)
  (machine-readable Threat Dragon v2 JSON:
  [docs/threat-models/podman-worker-isolation.json](threat-models/podman-worker-isolation.json))
- [Tier-2 Podman Stage 2 architecture specification](podman-stage2-architecture.md)
