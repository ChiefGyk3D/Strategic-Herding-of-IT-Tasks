# Approval tier record

The approval commands record an optional no-key acknowledgement in a local chained file. The chain detects accidental damage and naive edits; it is not authentication against a same-user writer. There is no hardware-key support and no enforcement. A terminal check is not an independent channel and does not prove that a human typed the phrase.

- `shit approval status` prints the current tier and any expired, revoked or unverified reason.
- `shit approval acknowledge-no-key` requires terminal stdin and stdout, displays the risks and asks for the exact phrase `I HAVE NO HARDWARE KEY`.
- `shit approval revoke-no-key` revokes an active acknowledgement without requiring a terminal.
- `shit approval enable-key` is unavailable and writes nothing.

Status lines are `approval-tier: unset`, `approval-tier: no-key (acknowledged YYYY-MM-DD)`, or `approval-tier: no-key (expired YYYY-MM-DD)`. `shit check` also prints the status and fails verification for a damaged chain. A missing record is fine.

Acknowledgements expire after `[approval] no_key_ack_days` days (default 90, range 1–365). Revocation takes effect immediately. See the [hardware-key gate design](design/hardware-key-gate.md).

Writers hold an exclusive lock while verifying and appending, and sync both files. An incomplete final log record or an unchained final record is ignored and removed by the next writer. The store directory is opened once and child files are opened relative to that directory descriptor without following symlinks.

The future reason-based approval command has a pre-prompt helper, `gate_preflight.require_ready`; it does not yet have a command or enforce approvals. Its caller must provide configuration containing `method`, `key_location`, and `lifetime_seconds` (30–3600), a terminal status, and a probe that checks the configured signing method and key or token location. The helper refuses before prompting when configuration, the probe, or the terminal is unusable. Its refusal explains setup, says a prompt without a terminal cannot approve, and reports the configured challenge lifetime. The future command must call it before requesting confirmation or a reason and handle refusal as a non-zero exit.

## Enrolled keys and the prompt helper (tools, not the package)

The package never launches a process. Two standalone tools carry the parts that do, and neither depends on any AI assistant: they run on your own terminal or desktop session.

`tools/approval_keys.py` manages the roster of enrolled security keys (`list`, `add LABEL --pubkey FILE [--handle PATH]`, `revoke LABEL`, `remove LABEL`, `doctor`). The roster directory comes from `--dir` or `SHIT_APPROVAL_KEYS_DIR`; there is no default. The roster is one owner-only JSON file of public material: a label, the public key, its SHA256 fingerprint, an optional handle-file path and dates. Only `sk-ssh-ed25519@openssh.com` and `sk-ecdsa-sha2-nistp256@openssh.com` keys are accepted. Create the key yourself with `ssh-keygen -O verify-required` and pass its `.pub` file. A duplicate label or fingerprint is refused and an existing key is never overwritten.

- Every change takes a lock, writes `approval-keys.json.bak` (the roster as it was before the change), replaces the file atomically, reads it back and compares it with what was meant to be written. A failed read-back restores the previous roster and exits non-zero; if even that fails, the message names the backup file. A roster that does not parse is never edited.
- Revoking the last active key is refused. `--confirm-lockout` plus the typed phrase `I ACCEPT LOSING APPROVAL` on a terminal overrides it. `remove` only deletes a key that is already revoked.
- Keys are interchangeable. `sign_with_any` in the same tool tries each active key whose handle file is present, in roster order; the user never names one. A cancel stops the whole attempt and a failure to sign with every key refuses.
- `doctor` is read-only. It exits non-zero when there is no roster, the roster is unsafe or damaged, no key is active, or an active key's recorded handle file is missing; it warns when only one key is active. It prints labels, never handle paths or secrets.

`tools/approval_askpass.py` is the OpenSSH askpass helper (`SSH_ASKPASS`) for the key PIN and a handle-file passphrase where no terminal is attached. `askpass_env` builds the environment for the signing command (`SSH_ASKPASS`, `SSH_ASKPASS_REQUIRE=prefer` or `force`, and the dialog context that says what is being approved; nothing secret). Linux uses `zenity` or `kdialog` when a display is set; macOS uses `osascript`; Windows uses PowerShell (best effort, second class); otherwise the controlling terminal with echo off. It fails closed: a cancel, a timeout (`SHIT_ASKPASS_TIMEOUT`, 5 to 300 seconds, default 60), a blank, multi-line or oversize answer and any error give exit 1 and no output. The PIN and passphrase appear only on standard output, never in an argument, variable, log or file. Dialog text is bounded, single line, printable and escaped for the markup-reading dialogs.

Verified 2026-12-14 against OpenSSH_10.6p2: the `ssh(1)` manual documents `SSH_ASKPASS_REQUIRE` as `never`, `prefer` or `force`, and the OpenSSH 8.4 release notes introduce it for `ssh` and `ssh-agent`. That `ssh-keygen` honors it is inferred from shared prompt code and is part of the key hands-on, not yet observed. The graphical dialogs on macOS and Windows and `zenity`/`kdialog` markup behavior are covered by fakes only and are unverified on real machines.

Limits: the dialog context text is supplied by whoever starts the signing command, so a same-user process can show any text; the dialog tells the person what is asked, it does not prove the displayed text matches the signed bytes (the verifier binds those). The roster is a same-user file with owner-only modes, not protection against a same-user writer. `tools/approval_askpass.py` is started through its `#!/usr/bin/env python3` line, so the interpreter comes from the user's `PATH`; the helper path is checked for ownership and write permission and its own directory, not every ancestor. Public key files are opened without following a final symlink; the handle presence check is a plain file test that follows links.
