# Weekly security posture

Once a week, `tools/security-posture/posture.py` checks every active repository of the organisation against the
fix-time rule ([security-fix-times.md](security-fix-times.md)). It writes the result to the job summary and to
one issue, "Weekly security posture", and its run fails while a breach remains. It answers two questions from
14 December 2026: how fast a critical or high finding must be fixed, and how anyone will see when that deadline
is missed.

## What it checks

For each repository that is not archived:

| Finding (`fail-on` kind) | Breach when | Fails the run by default |
|---|---|---|
| `deadline` | An open Dependabot alert is past its fix-by date (critical 7 days, high 30, medium 90, counted from when it opened). Low has no date. | yes |
| `exception` | A dismissed alert's exception has ended: its `until` date has passed (an `until` more than 90 days after the dismissal counts as 90 days), or it was dismissed without an `until` date and its fix-by date has passed. | yes |
| `alerts-off` | The repository has code and Dependabot alerts are off. | yes |
| `no-baseline` | The repository has CI and no workflow calls the security baseline, or the caller is disabled. | yes |
| `dependabot-pr` | A Dependabot pull request's CI has failed for more than 7 days. | no, reported |
| `red-default` | The latest commit on the default branch has a failed workflow run. | no, reported |
| `baseline-red` | The latest scheduled run of the security baseline failed. | no, reported |
| `unreadable` | The token could not read something the report needs. A report that cannot see must not come out green. | yes |

The report also lists, without failing the run: open alerts due in the next 7 days, dismissals without an expiry
that are not yet past their fix-by date, exceptions longer than 90 days, dismissals by someone who is not a code
owner, baseline callers without a weekly schedule, and a token that expires within 14 days.

Definitions:

- **Has code:** GitHub detects a programming language in it, or its default branch has a dependency manifest or
  lockfile that Dependabot reads (package.json, requirements*.txt, pyproject.toml, go.mod, Cargo.toml and so on).
  A repository of Markdown, HTML only, data or configuration has no code.
- **Has CI:** its default branch has a workflow file under `.github/workflows/`.
- **Alerts on or off:** `GET /repos/{owner}/{repo}/vulnerability-alerts` (204 on, 404 off), cross-checked with the
  alert list (`403 Dependabot alerts are disabled` means off).
- **Baseline caller:** a workflow on the default branch with a `uses:` line for
  `alliwanlabs/.github/.github/workflows/security-baseline.yml@<ref>`; commented-out lines do not count.
- **Failing:** a workflow run concluded `failure`, `timed_out` or `startup_failure`. The newest run of each
  workflow on the commit counts. A re-run keeps its run's start date, so re-running does not reset the 7 days.
  Checks from outside GitHub Actions (commit statuses of other apps) are not read.

## Who owns a breach

The repository's code owners, read from its CODEOWNERS file (`.github/`, the root or `docs/`). The report names
them as plain text, without an @, so the weekly update does not notify them each time. A repository without a
CODEOWNERS file shows "no CODEOWNERS". The issue's one-line weekly comment notifies whoever follows the issue.

## Where it runs, and why not here

This repository is public. The report names private repositories, their open vulnerabilities and their owners,
so its issue, job summary and logs must not be here. `.github/workflows/security-posture.yml` is therefore a
reusable workflow: one private repository calls it every Monday at 06:00 UTC, after the baseline's 05:30 runs.
It refuses to run in a public repository. The issue lives in that private repository, and is written with that
repository's own `GITHUB_TOKEN` (`issues: write` on that repository only).

## Setting it up (an organisation owner)

1. **Create the token.** GitHub, Settings, Developer settings, Personal access tokens, Fine-grained tokens,
   Generate new token:
   - Resource owner: `alliwanlabs`. Repository access: All repositories.
   - Repository permissions, all **Read-only**: Administration, Contents, Actions, Dependabot alerts,
     Pull requests, Metadata (Metadata is always included). No organisation permissions, nothing with write.
   - Expiry: as long as the organisation's token policy allows. The report warns two weeks before it expires
     (the token's expiry date comes back in every API response).
   - If the organisation requires approval of fine-grained tokens, approve it under the organisation's
     Settings, Personal access tokens, Pending requests.
2. **Pick the private repository** that holds the issue, for example `alliwanlabs/.github-private` (private,
   members only) or `alliwanlabs/labs-control-center`.
3. **Store the token** as the secret `SECURITY_POSTURE_TOKEN` of that repository (or as an organisation secret
   available to it only):
   `gh secret set SECURITY_POSTURE_TOKEN -R alliwanlabs/<repository>` (it asks for the value).
4. **Add the caller**: Actions, New workflow, "Al Liwan Labs security posture (private repository only)", or copy
   `workflow-templates/security-posture.yml` to `.github/workflows/security-posture.yml` there.
5. **Run it once** by hand (Actions, Security posture, Run workflow) and read the issue it opens.

Without the secret, the run fails with a message that says who creates it and with which permissions.

## Phasing in

The variable `SECURITY_POSTURE_FAIL_ON` (organisation or repository) sets which kinds fail the run, without a
change to any workflow. Empty means the default: `deadline, exception, alerts-off, no-baseline, unreadable`.

| Value | Effect |
|---|---|
| empty or `default` | The default above. |
| `default,dependabot-pr` | Also fail on Dependabot pull requests failing for more than 7 days. |
| `default,-alerts-off` | The default without `alerts-off`, while alerts are being switched on. |
| `all` / `none` | Every kind / report only, never fail. |

```bash
gh variable set SECURITY_POSTURE_FAIL_ON -R alliwanlabs/<repository> --body 'default,dependabot-pr'
gh variable delete SECURITY_POSTURE_FAIL_ON -R alliwanlabs/<repository>   # back to the default
```

## Running it by hand

Read-only (GET requests only), about a minute for 61 repositories and about 600 API calls:

```bash
GH_TOKEN="$(gh auth token)" python3 tools/security-posture/posture.py --org alliwanlabs \
  --markdown posture.md --json posture.json            # add --repo <name> for one repository
```

Exit codes: 0 nothing in fail-on, 1 at least one finding in fail-on, 2 the report could not be made.

A member's `gh` token reads what that member can see. On 14 December 2026, Rohaim's token (a member with write
access to every repository) read every field for all 61 active repositories. A member with read-only access to
a repository cannot list its Dependabot alerts: the report shows that repository as "could not read".

## Tests

```bash
python3 -m unittest discover -s tests/security-posture -v
```

Fake API responses, no network or token. They cover each kind of finding, the expiry parsing (`until 2027-03-14`,
`until 14 Mar 2027`, invalid dates), archived repositories skipped, pagination, rate limits, and a 403 on one
repository reported as "could not read" while the others are still reported. `security-posture-tests.yml` runs
them on every change to these files.

## Cost

One job a week in the private repository, on GitHub-hosted `ubuntu-latest`: about a minute and a half (60 seconds
of API reads on 14 December 2026, plus setup). The tests run here, in a public repository, where GitHub-hosted
minutes are free.
