# Approval tier record

The approval commands record an optional no-key acknowledgement in a local chained file. The chain detects accidental damage and naive edits; it is not authentication against a same-user writer. There is no hardware-key support and no enforcement. A terminal check is not an independent channel and does not prove that a human typed the phrase.

- `shit approval status` prints the current tier and any expired, revoked or unverified reason.
- `shit approval acknowledge-no-key` requires terminal stdin and stdout, displays the risks and asks for the exact phrase `I HAVE NO HARDWARE KEY`.
- `shit approval revoke-no-key` revokes an active acknowledgement without requiring a terminal.
- `shit approval enable-key` is unavailable and writes nothing.

## Unattended runs and prompt deadlines

Set `non_interactive = true` in `[approval]` for unattended runs. The default is `false`. For a single run, `SHIT_NON_INTERACTIVE=1` disables the prompt before repository lookup. Neither setting can grant approval. The acknowledgement command also refuses immediately if either terminal or the prompt handler is missing. Status and revocation remain available.

Interactive acknowledgement waits up to `[approval] prompt_timeout_seconds` seconds for the complete phrase (integer 1 to 300, default 60). An unavailable prompt, timeout or refused answer exits 2 without writing an acknowledgement. Standard error contains one JSON object with fixed fields and no request or answer text.

```json
{"decision": "deny", "reason": "non-interactive", "next_action": "retry-interactively"}
```

Other prompt reasons are `no-terminal`, `no-handler`, `timeout` and `refused`. A person can review the request and retry in an interactive session. The handoff never authorizes a retry. The [hook wrapper](failclosed.md) also denies `ask` because it has no prompt handler. At the execution boundary, `Gate.run` still requires the configured tier. Missing approval or acknowledgement raises `GateRefused` with the original reason and a `no-handler` handoff in `.handoff`.

## Status and storage

Status lines are `approval-tier: unset`, `approval-tier: no-key (acknowledged YYYY-MM-DD)`, or `approval-tier: no-key (expired YYYY-MM-DD)`. `shit check` also prints the status and fails verification for a damaged chain. A missing record is fine.

Acknowledgements expire after `[approval] no_key_ack_days` days (default 90, range 1–365). Revocation takes effect immediately. See the [hardware-key gate design](design/hardware-key-gate.md).

Writers hold an exclusive lock while verifying and appending, and sync both files. An incomplete final log record or an unchained final record is ignored and removed by the next writer. The store directory is opened once and child files are opened relative to that directory descriptor without following symlinks.

The future reason-based approval command has a pre-prompt helper, `gate_preflight.require_ready`; it does not yet have a command or enforce approvals. Its caller must provide configuration containing `method`, `key_location`, and `lifetime_seconds` (30–3600), a terminal status, a callable prompt `handler`, and a probe that checks the configured signing method and key or token location. With `non_interactive = true`, no terminal or no callable handler, it raises `PreflightError` with the denial in `.handoff` before probing. The helper refuses before prompting when configuration, the probe, or the terminal is unusable. Its refusal explains setup, says a prompt without a terminal cannot approve, and reports the configured challenge lifetime. The future command must call it before requesting confirmation or a reason and handle refusal as a non-zero exit.

## Enrolled keys and the prompt helper (tools, not the package)

The package never launches a process. Two standalone tools carry the parts that do, and neither depends on any AI assistant: they run on your own terminal or desktop session.

`tools/approval_keys.py` manages the roster of enrolled security keys (`list`, `add LABEL --pubkey FILE [--handle PATH]`, `revoke LABEL`, `remove LABEL`, `doctor`). The roster directory comes from `--dir` or `SHIT_APPROVAL_KEYS_DIR`; there is no default. The roster is one owner-only JSON file of public material: a label, the public key, its SHA256 fingerprint, an optional handle-file path and dates. Only `sk-ssh-ed25519@openssh.com` and `sk-ecdsa-sha2-nistp256@openssh.com` keys are accepted. Create the key yourself with `ssh-keygen -O verify-required` and pass its `.pub` file. A duplicate label or fingerprint is refused and an existing key is never overwritten.

- Every change takes a lock, writes `approval-keys.json.bak` (the roster as it was before the change), replaces the file atomically, reads it back and compares it with what was meant to be written. A failed read-back restores the previous roster and exits non-zero; if even that fails, the message names the backup file. A roster that does not parse is never edited.
- Revoking the last active key is refused. `--confirm-lockout` plus the typed phrase `I ACCEPT LOSING APPROVAL` on a terminal overrides it. `remove` only deletes a key that is already revoked.
- Keys are interchangeable. `sign_with_any` in the same tool tries each active key whose handle file is present, in roster order; the user never names one. A cancel stops the whole attempt and a failure to sign with every key refuses.
- `doctor` is read-only. It exits non-zero when there is no roster, the roster is unsafe or damaged, no key is active, or an active key's recorded handle file is missing; it warns when only one key is active. It also checks the askpass helper (missing, malformed, not importable or untrusted is a problem, and the helper's file and directory are checked before it is imported). It prints labels, never handle paths or secrets.

`tools/approval_askpass.py` is the OpenSSH askpass helper (`SSH_ASKPASS`) for the key PIN and a handle-file passphrase where no terminal is attached. `askpass_env` builds the environment for the signing command (`SSH_ASKPASS`, `SSH_ASKPASS_REQUIRE=prefer` or `force`, and the dialog context that says what is being approved; nothing secret). `askpass_env` refuses a helper that is not an absolute path to a regular, owned, executable file that is not group or other writable, in a directory that is not group or other writable. Linux uses `zenity` or `kdialog` when a display is set; macOS uses `osascript`; Windows uses PowerShell (best effort, second class); otherwise the controlling terminal with echo off. It fails closed: a cancel, a timeout (`SHIT_ASKPASS_TIMEOUT`, 5 to 300 seconds, default 60), a blank, multi-line or oversize answer and any error give exit 1 and no output. The helper never places the PIN or passphrase in an argument, an environment variable, a log or a file; the answer lives briefly in the helper's own process memory and is written to standard output for the signing command to read (it is not scrubbed from memory). The dialog program is never found through `PATH` or the current directory: on Linux and macOS `zenity`, `kdialog` and `osascript` come only from `/usr/bin`, `/bin` and `/usr/local/bin`, and only when the directory and the program are root-owned, not group or other writable, and the program is a regular executable (not a link); on Windows the program is `System32\WindowsPowerShell\v1.0\powershell.exe` under the directory the Windows API (`GetSystemWindowsDirectoryW`) reports, never under `SystemRoot` or any other variable the caller sets, and it must exist. Dialog text is bounded, single line, printable and escaped for the markup-reading dialogs.

Verified 2026-12-14 against OpenSSH_10.6p2: the `ssh(1)` manual documents `SSH_ASKPASS_REQUIRE` as `never`, `prefer` or `force`, and the OpenSSH 8.4 release notes introduce it for `ssh` and `ssh-agent`. That `ssh-keygen` honors it is inferred from shared prompt code and is part of the key hands-on, not yet observed. The graphical dialogs on macOS and Windows and `zenity`/`kdialog` markup behavior are covered by fakes only and are unverified on real machines.

Limits: the dialog context text is supplied by whoever starts the signing command, so a same-user process can show any text; the dialog tells the person what is asked, it does not prove the displayed text matches the signed bytes (the verifier binds those). The roster is a same-user file with owner-only modes, not protection against a same-user writer. `tools/approval_askpass.py` has a `#!/usr/bin/env python3` line, so started directly it takes its interpreter from the user's `PATH`. `SSH_ASKPASS` takes one path and no arguments, so the installer or the user should point it at a small owner-only wrapper script whose first line names an absolute interpreter (for example `#!/usr/bin/python3`) and which runs the helper by absolute path; the helper path is checked for ownership and write permission and its own directory, not every ancestor. Public key files are opened without following a final symlink; the handle presence check is a plain file test that follows links.
