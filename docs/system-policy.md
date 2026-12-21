# System policy

Stage 1 lets you check a policy directory and see which copy of a file takes
precedence. These checks are read-only. Other commands do not yet enforce the
selected policy.

```text
shit system-policy status [--system-dir DIR] [--json]
shit system-policy resolve NAME [--system-dir DIR] [--user-dir DIR] [--json]
```

Use `status` to check the system directory and all its entries. Use `resolve` to check a
specific file. For example, `shit system-policy resolve pools.toml --json`
checks `/etc/shit/pools.toml` first. Only if the system directory or that
file is missing does it check `~/.config/shit/pools.toml`. Before falling back
from an existing system directory, the loader checks every entry. An unsafe
entry stops the lookup even if the user has a valid copy.

The directory options change the lookup locations for that invocation.
`NAME` must be a single filename matching `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`
and cannot contain `..`. Both commands accept `--json` for scripts.

Exit code `0` covers a trusted directory, a resolved file, or absence.
Check the reported result to distinguish a match from absence. Unsafe paths
and invalid arguments return `2`.

## Trust checks

- Neither lookup follows symbolic links. Files must be regular files with
  exactly one hard link and a size of at most 65,536 bytes.
- Root (UID 0) must own every directory component of the system path and
  the system file. The target system policy directory and files must not be
  group- or world-writable. Sticky ancestor directories (such as `/tmp`) are
  permitted only for intermediate path components.
- The effective user must own the user policy directory and file. Use private
  modes such as `0700` for the directory and `0600` for the file. Linux also
  permits group access for a user-private group. These checks inspect standard
  POSIX ownership and mode bits and do not evaluate extended POSIX ACLs.

## Reading JSON policy

Policy consumers must use `read_policy_json()` and validate the returned
object against a closed schema before applying any settings. Reject unknown
keys, missing required fields, incorrect types and out-of-range values.
Use the returned `PolicySource` for provenance only. Never reopen its path.

The reader accepts one UTF-8 JSON object up to 65,536 bytes and 64 levels
deep, counting the outer object. It rejects duplicate keys at any depth,
non-finite numbers (including exponent overflow) and malformed input.
On `SystemPolicyError` or schema failure, stop without applying the policy
or falling back to a user copy.

## Design tradeoffs

- Confidentiality depends on keeping the user copy private. System policy
  files may be readable by other users.
- Integrity depends on checking ownership and permissions before selecting
  a file. An unsafe system copy blocks fallback.
- Availability is preserved when system policy is absent. A permissions
  error requires correction before lookup can succeed.
- The lookup fails closed on unsafe paths. This excludes shared writable
  policy files so another user cannot change the selected policy.
