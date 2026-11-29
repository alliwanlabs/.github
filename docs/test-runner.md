# The test runners: Spark first, GitHub-hosted when Spark is offline

`.github/workflows/choose-runner.yml` decides where a repository's test jobs run. Since 29 November 2026 Labs
Control Center (alliwanlabs/labs-control-center) and Rihla (alliwanlabs/travelai-azure) run their unit and browser
tests on the self-hosted Spark test runners when one is online, and on GitHub-hosted when none is. Image builds and
deploys never use these runners. The reason is cost: the organisation's Actions budget ran out on 25 November 2026,
and the test jobs were most of the Linux minutes.

## How the placement is decided

The caller's first job calls `choose-runner.yml` on GitHub-hosted (a few seconds). With the runner-status App
(variable `LABS_SCAN_STATUS_APP_ID`, secret `LABS_SCAN_STATUS_APP_KEY`, the same App as the image scan in
[scan-runner.md](scan-runner.md)) it looks for a runner carrying `self-hosted`, `spark` and `test` that is online in a
runner group serving the repository. It looks three times, ten seconds apart, because the runners re-register
between jobs. Busy runners count: the job waits for the next free one.

- Found: every test job gets `runs-on: ["self-hosted","spark","test"]`.
- No such runner online, no credentials, or an API error: every test job gets `ubuntu-latest`.
- `pull_request_target`, or a pull request from a fork or a deleted fork: always `ubuntu-latest`.

The check names do not change with the placement, so required checks see the same names either way.

What the fallback does not cover: Spark going offline after the choice was made. The jobs then wait in the queue
(GitHub fails them after 24 hours). Bring the runners back (below), or set `LABS_TEST_RUNNER=hosted` for the
repository and use **Re-run all jobs**: the choice is made again for the new attempt.

## Override: `LABS_TEST_RUNNER`

| Value | Effect |
|---|---|
| empty or `auto` | The automatic placement above. The normal setting. |
| `spark` | Spark without the runner check. |
| `hosted` | GitHub-hosted for every test job. |

```bash
gh variable set LABS_TEST_RUNNER -R alliwanlabs/<repo> --body hosted   # one repository
gh variable delete LABS_TEST_RUNNER -R alliwanlabs/<repo>              # back to auto
```

## The runners on the Spark

- Four runners, `spark-test-1` to `spark-test-4`, labels `self-hosted,Linux,ARM64,spark,test`, in the runner group
  `labs-spark-test` (selected repositories: labs-control-center, travelai-azure; no public repositories).
- System user `ghtest` (no login shell, home `/var/lib/ghtest`), rootless podman, systemd user units
  `ghtest-runner@1` to `ghtest-runner@4` (lingering, so they start at boot).
- Each job runs in a fresh container of `localhost/ghtest-runner:<runner version>` (`run.sh --once`). The container
  is removed after the job, and systemd starts a new one. Nothing is shared between jobs but the read-only
  registration volume `ghtest-runner-<n>-cfg`. Each container has its own network namespace and is capped at
  4 CPUs, 8 GB of memory and 4,096 processes, at `Nice=10`, so the Spark's other work keeps its share. There is no
  container engine inside: these runners cannot build images.
- The image (`/var/lib/ghtest/image/Containerfile`) is Ubuntu 24.04 arm64 with build tools, sudo and Playwright's
  Chromium system libraries. Python and Node come from `actions/setup-python` and `actions/setup-node` in each job.

Restart one runner: `sudo -u ghtest XDG_RUNTIME_DIR=/run/user/$(id -u ghtest) systemctl --user restart ghtest-runner@1`.

The runners do not update themselves (`--disableupdate`). When GitHub stops accepting the runner version, rebuild
the image with the new `RUNNER_VERSION` and `RUNNER_SHA256`, change `IMAGE` in the unit, and restart the units.
