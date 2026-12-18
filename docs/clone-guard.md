# Pre-clone repository guard

[The policy library](../shit/clone_guard.py) parses literal commands, repository URLs, Git settings, and scanner reports without starting processes or reading files. [The runner](../scripts/clone_guard_run.py) verifies paths, probes Git configuration in each effective working directory, and runs the configured scanner on explicit request. The runner never executes the command under review.

## Check a command

Keep the runner and configuration outside the checkout being inspected. Use a trusted configuration path supplied by the operator. The TOML file must be a regular file owned by root or the current user, at most 64 KiB, with no group or world write access.

```toml
[clone_guard]
trusted_hosts = ["git.example.org"]
trusted_owners = ["example-team"]
git_path = "/usr/bin/git"
scanner_path = "/usr/local/bin/bouncer"
runtime = "podman"
snyk = false
```

Run from the command's working directory with its actual environment. Use Python isolated mode to exclude caller-supplied module paths.

```sh
python3 -I scripts/clone_guard_run.py --config /etc/shit/guard.toml \
  --command 'git clone https://git.example.org/example-team/app.git'
```

Proceed only on exit 0. A denial or configuration error returns 2. A caller must also deny on startup failure or timeout. The command check covers Git clone, fetch, pull, remote, submodule, ls-remote, remote archive, and GitHub CLI repository acquisition. It checks HTTPS, SSH, and SCP-style targets against both allowlists. Explicit ports must match the transport. IP literals, embedded credentials other than the SSH username `git`, and ambiguous paths fail validation.

Git probes have a five-second deadline and a 64 KiB output limit. Rewrites, hooks paths, and unapproved credential helpers block acquisition. Allowed helpers require a verified executable. Executables and their ancestors must be free of symlinks and group or world write access. User ownership requires `allow_user_owned_binaries = true`. Paths under `/tmp` are excluded.

## Scan a repository

```sh
python3 -I scripts/clone_guard_run.py --config /etc/shit/guard.toml \
  --scan https://git.example.org/another-team/app.git --ref release/v1
```

The runner passes `--runtime podman --json` to the configured scanner by default. Provision rootless Podman separately. The scanner gets a fixed system search path and receives `SNYK_TOKEN` only with `snyk = true`. The scanner controls its container environment.

A successful scan requires exit 0 and a complete git-bouncer schema 1 pass for the requested target within 300 seconds and 1 MiB of stdout. A full commit ID supplied as the ref must match the report. A scan does not change the allowlists or authorize a later clone. Keep arbitrary scripts and interpreter code inside a separate execution sandbox because literal command checks cannot predict their runtime behavior.
