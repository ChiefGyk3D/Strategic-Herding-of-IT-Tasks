# Hardware-key approvals

Stage 1 adds a standalone receipt workflow for issue #355.
It leaves the existing [approval tier](approval.md) unchanged. Run the launcher from a trusted checkout with Python 3.13 or newer on a POSIX system with directory locks and a trusted OpenSSH installation.
The launcher searches only `/usr/local/bin`, `/usr/bin` and `/bin`. It requires
a regular executable without setuid or setgid bits. The binary and all parent
directories must be root-owned, free of symlinks and protected against group
and other writes.

## What the operator sees

Both `prompt` and `sign` print two lines. Only `sign` requests a signature.

```text
Approve deploy in staging for 120s? Target "release-12"
SHA-256 abababababababababababababababababababababababababababababababab | Touch key within 20s (FIDO2 ssh-keygen)
```

Check the action, scope, lifetime, quoted target and full digest before touching the key.
Action and scope start with an ASCII letter or digit and allow letters, digits, dots, underscores and hyphens up to 128 characters.
The target accepts 1 to 160 printable characters without surrounding whitespace.
The receipt lifetime defaults to 120 seconds and accepts 15 through 900 seconds, measured from creation before signing.
Each OpenSSH invocation has a separate 20-second timeout.

## Choosing a tier

```sh
python3 scripts/key_ux_run.py detect --firmware 5.8.0 --json
python3 scripts/key_ux_run.py detect --firmware 5.7.4
```

For `detect` and `prompt`, firmware 5.8+ selects `ctap23_preview`. Integrations calling
`select_backend` can also supply CTAP version `FIDO_2_3` or extension
`previewSign` to select that tier. Older or unknown firmware without those
hints uses `fido2_ssh_keygen`. Set `prefer_ctap23=False` in Python to force
the FIDO2 fallback.

These hints express a preference. Stage 1 performs no USB discovery or native
CTAP transaction and cannot attest to a hardware display or touch. The `sign` prompt and signed receipt always identify the OpenSSH backend
(`fido2_ssh_keygen` in JSON). Firmware hints stay out of the receipt.
Verification rejects older receipts labeled `ctap23_preview`. Sign a fresh
receipt with `ssh-keygen -Y` through the launcher in namespace `shit-key-ux-v1`.
Use a hardware-backed signing key and restrict the trusted allowed-signers file
to the intended hardware keys and principals. Every active
line must use `sk-ssh-ed25519@openssh.com` or `sk-ecdsa-sha2-nistp256@openssh.com`.
The verifier accepts quoted `namespaces`, `valid-after` and `valid-before`
constraints. It rejects `cert-authority`. Neither signing nor verification permits software keys.

## Sign and consume a receipt

Supply the OpenSSH security-key private key file path in `KEY` and the 64-hex SHA-256 of the intended
operation in `DIGEST`. Choose a fresh output name in a trusted private directory.
The launcher checks the public key with `ssh-keygen -y` before signing.
An encrypted key file may require two passphrase entries. The launcher
creates both files exclusively and checks that the signature contains the
same public key before writing the receipt.

```sh
python3 scripts/key_ux_run.py prompt --action deploy --scope staging \
  --target release-12 --digest "$DIGEST" --firmware 5.8.0
python3 scripts/key_ux_run.py sign --action deploy --scope staging \
  --target release-12 --digest "$DIGEST" --firmware 5.8.0 \
  --key "$KEY" --out receipt.json
```

The verifier must independently determine the expected action, scope and digest
from the operation it will perform. Configure `SIGNERS`, `PRINCIPAL` and
`REPLAY_DIR` in trusted policy. Keep these inputs outside the receipt.
The operator must fix `--replay-dir` outside agent control. Prevent the agent
from choosing another path or modifying the ledger or signer policy.

Both paths are checked from `/` without following symlinks. Each ancestor must
belong to root or the verifier and deny group and other writes, except for
root-owned sticky intermediate directories such as `/tmp`. The signer file
must be a regular file with one link, owned by root or the verifier, with no
group or other write access. The replay directory must belong to the verifier
and have mode 0700.

```sh
python3 scripts/key_ux_run.py verify --receipt receipt.json --sig receipt.json.sig \
  --action deploy --scope staging --digest "$DIGEST" --allowed-signers "$SIGNERS" \
  --principal "$PRINCIPAL" --replay-dir "$REPLAY_DIR" --json
```

Proceed only on exit 0. Successful verification prints `{"verified": true}`
with `--json` and consumes the nonce even if the subsequent action fails.
A refusal exits 2. A second use reports `receipt already used`.

## Implementation and tradeoffs

- **Confidentiality**. Receipt, signature and ledger files use mode 0600.
  The target appears in command arguments, terminal output and the receipt.
  Keep secrets out of it.
- **Integrity**. The standard-library module `shit/approval_ux.py` formats the
  prompt, checks canonical ASCII JSON with sorted keys and compact separators,
  rejects duplicate keys and validates the exact bindings. It permits issuance
  up to 30 seconds ahead and accepts the expiry second. Only
  `scripts/key_ux_run.py` starts OpenSSH. It verifies the same bytes it parsed
  before claiming the random 128-bit nonce.
- **Availability**. All verifiers must share one persistent, owner-controlled
  replay directory under a trusted parent and a reliable clock. The module
  creates the final directory at mode 0700, refuses symlink traversal and
  locks the directory for up to two seconds of waiting. It prunes expired
  entries, syncs a temporary file, atomically renames it to `replay.json`
  and syncs the directory. Corrupt state, unsafe permissions or a full
  1 MiB ledger deny approval. Deleting or rolling back state loses replay
  protection. This fail-closed design can require a fresh signature after
  an interrupted verification.

## Lease signers

The [lease broker](config.md#lease-broker) signs the 32-byte SHA-256 digest
of the canonical lease terms in namespace `shit-lease-v1`. The operator
grants a batch once. Each debit verifies the signature again without another
touch. Only the broker's private configuration selects a signer. Neither
the standalone receipt nor a no-key acknowledgement grants a lease.
Set `signer_timeout_seconds` to adjust the per-process deadline for either
backend (default 20, range 1 through 600). Allow time in the client timeout
for both signing and verification.

### OpenSSH security keys

Use these settings in the broker's `[leases]` table in place of the
external signer and helper.

```toml
signer = "fido2"
key = "/var/lib/lease-broker/keys/primary"
allowed_signers = "/etc/lease-broker/allowed_signers"
principal = "lease-operator"
firmware = "5.8.0"
```

Keep the private handle owner-only and provide its public key in the
sibling file `primary.pub`. Use the hardware-only allowed-signers format
above with the lease namespace. Keep a controlling terminal available to
the broker for PIN or passphrase prompts. Set `ssh_keygen` to an absolute
path to select a particular root-owned OpenSSH executable. Otherwise the
broker searches `/usr/bin`, `/usr/local/bin` and `/bin` in order. The verifier requires the enrolled key,
authorized principal, lease namespace and signed user-presence flag.
User verification by PIN or biometric is optional.

For a mixed 5.7 and 5.8 fleet, enroll both public keys in the allowed-signers
file. Configure one active handle at a time. The signed metadata records
the SHA-256 fingerprint of its public key blob in hexadecimal, principal,
backend and configured firmware (default `unknown`). Both generations use
`fido2_ssh_keygen`. Firmware is an operator hint without device attestation.
To switch to a backup, revoke open leases, change the handle and firmware
together, restart the broker and issue new grants. A different active
key cannot validate the previous key's grants. Removing an allowed key
takes effect at the next verification.

### OS keychain or team signing service

Select `signer = "external"` and set `helper` to an absolute path to a
trusted executable supplied by the organization. The helper and its
ancestors must be owned by root or the broker, protected against other
writers and free of symlinks. The broker invokes the helper directly from
`/` with only `LC_ALL=C` in its environment. Use an absolute interpreter path for a script.

The helper receives one argument and reads one JSON object from stdin
through EOF. All binary fields use standard padded base64.

- `sign` receives `namespace` and `payload`. Sign the decoded digest under
  that namespace after operator approval. Return only a base64 signature
  of at most 16,384 characters, optionally followed by one newline.
- `verify` receives the same fields plus `signature`. Independently check
  the namespace, signature, digest and current trusted signer policy.
  Return exactly `OK` followed by one newline on success.

Both operations require exit zero. On denial or error, exit nonzero.
The helper owns key selection, operator authentication and revocation.
The broker records the backend as `external` and makes no hardware claim.

**Confidentiality.** The helper receives a digest and signature data.
Keep key material and credentials out of configuration and responses.
**Integrity.** The broker trusts the selected helper as an authorization
authority. Never point it at a worker-controlled program.
**Availability.** A missing key, failed verification or timeout denies
the operation. No alternative signer is tried automatically.
