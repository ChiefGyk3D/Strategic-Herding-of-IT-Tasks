# Pre-Clone Repository Guard (`shit.clone_guard`)

`shit.clone_guard` provides a portable, configurable pre-clone security gate designed to pair with a sandboxed repository scanner such as `git-bouncer` running on rootless Podman (`--runtime podman`).

## Key Controls

- **Configurable trust policy:** Organizations specify `trusted_hosts`, `trusted_owners`, `runtime` (default `"podman"`), an explicit verified `scanner_path`, and opt-in `snyk: bool = False`.
- **No `PATH` hijacking:** `verify_executable()` checks absolute regular files with symlink-free ancestors owned by root or the current user (no group/world write, never under `/tmp`), and `build_scanner_env()` pins `PATH` to `/usr/local/bin:/usr/bin:/bin`.
- **Opt-in host-only Snyk scanning:** When `snyk=True`, `build_scanner_argv()` passes `--snyk` and `build_scanner_env()` forwards `SNYK_TOKEN` only to the host scanner process (never inside the sandbox container).
- **Hardened acquisition coverage:** Gates `git clone`, `gh repo clone`, `git submodule` (`add`, `set-url`, `update`, `sync`), `git remote` (`add`, `set-url`, `update`), `git fetch`, `git pull`, `git ls-remote`, and `git archive --remote`; denies recursive submodule clones even on trusted owners; blocks `url.*.insteadOf` rewrites, preceding `git config`, `git -c` shell aliases/dangerous options, `--exec-path`, earlier/ambient `GIT_*` overrides, and indirect shell launchers (`eval`, `watch`, `sh -c`, `python -c`).
