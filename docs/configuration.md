# Configure a project

The task and record commands work without a configuration file. Run
`shit init` once in the Git checkout, then `shit doctor` and `shit check`.
You can use the local workflow without a model, a provider account or a broker.

## Project settings

For a new configuration, run `shit assets export templates .` and copy
`templates/config.toml` to `config.toml` at the repository root. Replace the
project name, tracker repository and review destination. Keep the required
storage, log and local model settings even if you leave local inference off.
Run `shit check` again. The [configuration reference](config.md) lists the
required fields, defaults and 8192-byte limit.

- **Separate checkouts.** Set `root` under `[worktree]` to an absolute
  directory outside the repository. [`shit-worktree`](worktree.md) creates
  a branch and an owner-only checkout (`mode = "0700"`). Choose `"0750"`
  for group read and traversal. A `0775` ancestor you own needs a verified
  local Linux user private group. The checkout itself cannot use `0775`.
- **Unattended runs.** Set `non_interactive = true` under `[approval]` or export
  `SHIT_NON_INTERACTIVE=1` for the job. A [no-key request](approval.md)
  exits 2 with a JSON denial instead of waiting for input.
- **Long issue and PR text.** Enable [the text guard](text-guard.md) and
  wire its hook. A new session or delegated prompt resets the evidence
  window even when the transcript marks the event as synthetic.

## Routing and capacity

For a local recommendation, save the [router example](router.md) as
`shit.toml` and run `shit router --task-class implementer --file-count 4`.
Use `--config config.toml` if you put `[router]` in the project file instead.
Use the same file for `shit pace`. A recommendation reserves no capacity.
The launch adapter enforces weekly limits and releases reservations on Stop.
Lead advice suggests a model change and leaves the decision with the operator.

For a separate check across worker pools, give [`shit pool-guard`](pool-guard.md)
a standalone policy with `--config FILE` or put `[pool_guard]` in
`.shit/config.toml`. Check the usage snapshot with `--status` before wiring
the hook.

## Approvals and spending

Keep the [lease broker configuration](config.md#lease-broker) outside the
checkout. Give clients a separate file with the socket path and broker UID.
Use explicit absolute paths so a client never reads the router's `shit.toml`
by mistake.

An operator can sign a [task-scoped lease](approval.md#task-scoped-leases)
for an exact issue list, scope, deadline, call count and dollar limit.
For [API overflow](overflow.md), configure repository classes, allowed
providers and prices on the broker. `shit overflow` reserves the maximum
charge against an `api-overflow` lease before the broker reads the key.
Missing classifications default to private and block the request.

## Hook and review checks

Use [doctor preflight](doctor.md) to check hook executables and Git settings.
Use `shit doctor --hooks-e2e` separately to exercise synthetic events.
The [fail-closed wrapper](failclosed.md) reports diagnostic categories
without copying raw guard errors into the response.

Configure the [Stage 2 review gate](review-gate.md) in the launcher.
It checks review evidence including OWASP Agentic coverage where applicable.
It can also track repeated denials and consult a separate
approval broker. The denial breaker defaults to reporting. Choose enforcement
explicitly to stop retries.

The [offline evaluation tools](eval-loop.md) take files and command-line
limits. Use them to score runs, replay guard decisions, run D6 coverage
checks, pack diffs for review and validate handoffs against an issue and commit.
