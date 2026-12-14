# Fix times for security findings

How fast a security finding in an Al Liwan Labs repository is fixed, and how a missed deadline shows.

Written on 14 December 2026, after a repository was found with critical and high findings that nobody had seen,
because its Dependabot alerts were off and it did not run the security baseline, and after Dependabot pull
requests had been failing CI for up to two weeks.

## Scope

Every active (not archived) repository of the alliwanlabs organisation.

- Every repository with code has Dependabot alerts on.
- Every repository with CI (a workflow under `.github/workflows/`) runs the security baseline
  (`alliwanlabs/.github/.github/workflows/security-baseline.yml`, with its weekly schedule).

## Fix-by deadlines

Counted from the day the Dependabot alert, or the scanner finding, first opens:

| Severity | Fixed within |
|---|---|
| Critical | 7 days |
| High | 30 days |
| Medium | 90 days |
| Low | at the next routine dependency update |

Fixed means the alert closes as fixed (the dependency is updated or removed), or the scanner no longer reports
the finding.

## The only exception

A dismissal of the alert that has all three:

1. a reason: Dependabot's dismissal reason, and a comment that says why;
2. an expiry date in that comment, written `until YYYY-MM-DD`, at most 90 days after the dismissal;
3. a code owner's approval: a code owner of the repository dismisses it, or approves the pull request that
   records it.

When the expiry date passes, the exception has ended: the alert is fixed, or a code owner renews the exception
with a new date, again at most 90 days ahead. A dismissal without an expiry date is not an exception, so the
alert's own deadline still applies.

The model is a dated exception in one of our private repositories, for a test-time dependency that cannot be
updated yet: dismissed as a tolerable risk on 14 December 2026, with the reason and "until 14 Mar 2027" in the
comment, and recorded with the same date in that repository's `osv-scanner.toml`.

A finding of a baseline scanner is excepted in the scanner's own ignore file, with the same reason, expiry and
approval: `reason` and `ignoreUntil` in `osv-scanner.toml`, or `exp:YYYY-MM-DD` and a comment in `.trivyignore`.

## Dependabot pull requests

A Dependabot pull request whose CI has failed for more than 7 days is triaged. It is either:

- fixed, so that CI passes and it can merge;
- ignored by rule: an `ignore` entry in `.github/dependabot.yml`, with the reason in a comment beside it; or
- closed, with a comment that says why.

## Owners

A repository's code owners (its CODEOWNERS file) own its findings, its exceptions and its breaches.

## How a miss shows

The weekly security posture report ([security-posture.md](security-posture.md)) checks this rule for every
active repository every Monday at 06:00 UTC. It names each breach with its repository and owners in the issue
"Weekly security posture", and its run stays red while a breach remains.
