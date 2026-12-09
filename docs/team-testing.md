# Team testing pilot

This guide is for three coworkers testing whether SHIT is usable for small, ordinary tasks. SHIT is pre-release; the pilot tests the instructions and workflow, not a promise of productivity or security. Follow your organization's policies and use a disposable project or approved data.

## What testers need

- Python 3.11 or later, Git, and an approved user-space installation method. The [install guide](install.md) describes prerequisites, network needs, and removal without administrator rights. Availability on managed devices and the steps on a clean machine are not yet verified.
- A checkout for the [sample task](sample-task.md), and an approved Git repository for a small real task.
- No AI tool is required. An approved assistant is needed only for the optional AI-assisted task. Do not share confidential material with an unapproved tool.

## Test plan

Record pass, fail, or skipped for each row, along with the relevant exit code. Stop on an unexpected failure and follow the reporting instructions below.

1. Follow the [install guide](install.md), including the version and help checks.
2. Update with the same install method, then check the version. A version alone does not identify the installed revision.
3. Uninstall using that method. Check that the command is no longer available from that installation, and note that project data remains.
4. Reinstall, then follow the human-only [sample task](sample-task.md), including cleanup when finished.
5. Choose a small real task in an approved repository. A human performs the work, checks it, records evidence and review, and makes the decision. Use the [task flow](how-it-works.md) as a guide.
6. Optionally repeat a small task with an approved AI assistant. A human inspects the changes, runs the checks, and makes the decision. Record a fresh-session review from the same assistant as SELF-REVIEW.
7. Run `shit check` and `shit privacy-scan` in the test project. Compare results with the documentation and review findings locally before sharing anything.
8. Uninstall again using the original method. Review retained project data separately before removing it.

| Step | Pass criteria | Result: pass / fail / skipped |
|---|---|---|
| Install | Version and help commands run successfully. | |
| Update | Update completes and version command runs; source revision is recorded if available. | |
| Uninstall | The selected installation is removed; retained data is understood. | |
| Sample task | Human completes the documented lifecycle and compares results with the sample. Its `check` and privacy scan both exit 0. | |
| Human-only real task | Human completes, checks, reviews, and records the task and decision. | |
| Optional AI-assisted task | Human verifies the assistant's work and records the decision, or marks this skipped. | |
| Check and privacy-scan | Results match the documented expectations for the project; unexpected findings are reported safely. | |
| Uninstall again | The selected installation is removed and retained data is reviewed. | |

## If something fails

Stop the affected task; do not bypass a denied action or failed check. Consult the [exit code table](exit-codes.md), including the command-specific entries. Report the version (`shit --version`), OS, Python version, install method, step and safe reproduction steps, and expected and actual behavior. Include the command and exit code if the command printed one. Use the test feedback or bug form, or your team's approved private channel if the report cannot safely be public.

**Never paste secrets, internal hostnames, customer data, or private repository names** into a report. Review commands, paths, output, screenshots, and attachments before sharing; replace sensitive details with generic placeholders. A privacy scan reports paths and line numbers, which can themselves be sensitive. Do not paste matched content. Report security problems privately as described in [SECURITY.md](../SECURITY.md).

## Known limitations

- Native Windows installation is not documented as tested on a clean machine. The documented WSL2 path is also untested on a clean machine and may need IT assistance. macOS installation on a managed device has not been verified on a clean machine. See [install](install.md).
- Adapter vendor flags have not been run in this repository. Check the relevant tool's help before relying on them. See [adapters](adapters.md).
- There is no TUI yet. SHIT does not run repository CI or automate merges; teams use their own process. See [how it works](how-it-works.md).
- The privacy scan checks configured rules; a clean result does not prove that material is safe to publish. Human review is still required.

## Three-person pilot

Assign a pilot lead, a human-only tester, and a second tester who can also try the optional assistant path. The lead coordinates and triages; both testers record results independently. One person can review the other's real task where appropriate.

| When | Activity |
|---|---|
| Day 1, date TBD | Lead confirms approved test repositories, install methods, and reporting channel; testers install. |
| Day 2, date TBD | Testers update, uninstall, reinstall, and run the sample. |
| Day 3, date TBD | Testers complete small human-only real tasks. |
| Day 4, date TBD | Run check and privacy scan; second tester may try the AI-assisted task. Uninstall again. |
| Day 5, date TBD | Lead reviews feedback with testers and records decisions and follow-up owners. |

## Triage

The pilot lead reviews each report, removes sensitive information from the sharing path, and proposes labels such as `bug`, `documentation`, `usability`, or `question` and a priority. These are suggested labels, not a claim that they already exist. Stop the affected test and notify the lead for data exposure, unexpected data loss, or a blocked safety check; use the private security reporting path when appropriate. The maintainer decides priority, whether the pilot can resume, and whether to fix, defer, or close each item after consulting the testers. Do not publish sensitive details in a public issue.

## Standalone test modules

Test helpers bootstrap the repository path before importing the package. The standalone module sweep includes dispatch and queue tests by default and runs at most four modules concurrently. Set `SHIT_TEST_EACH_MODULE=all` to sweep all test modules.
