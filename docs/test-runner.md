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

## A Spark that cannot reach GitHub counts as offline

On 1 December 2026, from 03:33 to 05:33 UTC, the Spark could not download from codeload.github.com, but the runners
kept their connection to GitHub's job service. They stayed "online", the choice kept placing runs on them, and every
Spark job failed in "Set up job" after three 100-second download attempts.

The choice job runs on GitHub-hosted and cannot test the Spark's own route to GitHub, so the Spark tests it and
reports the result through the runners' status. `spark/test-runner-probe.sh` runs every minute as `ghtest`
(`ghtest-probe.timer`). It downloads an action tarball from codeload.github.com and calls api.github.com. A probe
fails when a transfer stalls (under 1 KB a second for 20 seconds) or takes more than 60 seconds. A slow transfer
that keeps moving passes, because four jobs sharing the Spark's line make downloads slow without any outage.

- Two failed probes in a row: it stops every test runner unit that is idle and marks it. It never stops a runner
  that is running a job (a `Runner.Worker` process in its container): that job finishes or fails on its own, the
  runner comes back idle, and the next failed probe stops it. GitHub reports stopped runners offline within about a
  minute, and the next run's choice goes to GitHub-hosted.
- Two good probes in a row: it starts the units it stopped. A unit an operator stopped stays stopped.

The first version also stopped busy runners and used a 20-second limit on the whole download. On 1 December 2026 at
09:17 UTC it ended two healthy e2e jobs in labs-control-center run 46608560220 ("The self-hosted runner lost
communication with the server").

So a download outage moves new runs to GitHub-hosted within about three minutes, and back to the Spark about three
minutes after it ends. A job already running on the Spark when the outage starts can still fail; use **Re-run all
jobs** for it, so that the choice is made again. The choice job itself is unchanged and still takes well under a
minute.

GitHub's cache storage is the slow path from the Spark: on 1 December 2026 an npm cache restore crawled at
0.6 MB/s, aborted, and left setup-node hanging until the job timeout. Jobs that can run on the Spark therefore use
the `cache:` input of setup-node and setup-python only on GitHub-hosted
(`cache: ${{ runner.environment == 'github-hosted' && 'npm' || '' }}`), as with the Playwright cache.

Install or update (on the Spark, from a checkout of this repository):

```bash
sudo install -o ghtest -g ghtest -m 755 -D spark/test-runner-probe.sh /var/lib/ghtest/bin/test-runner-probe.sh
sudo install -o ghtest -g ghtest -m 644 spark/ghtest-probe.service spark/ghtest-probe.timer /var/lib/ghtest/.config/systemd/user/
sudo -u ghtest XDG_RUNTIME_DIR=/run/user/$(id -u ghtest) systemctl --user daemon-reload
sudo -u ghtest XDG_RUNTIME_DIR=/run/user/$(id -u ghtest) systemctl --user enable --now ghtest-probe.timer
```

To stop the runners for maintenance, also stop `ghtest-probe.timer`, or the probe may start runners it stopped
earlier. The probe log is `journalctl _UID=$(id -u ghtest)` (lines starting `probe:`). `tests/test-runner-probe/run.sh`
in self-check proves the stop and start rules.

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
- The job runs as the container user `runner` (uid 1001) with passwordless sudo inside the container, as on
  GitHub-hosted. Running jobs as root broke tests that expect `chmod 0` to refuse a read (Rihla, 29 November 2026).
  The container is rootless, so its root and its `runner` are both unprivileged uids of `ghtest` on the host.
- The image (`/var/lib/ghtest/image/Containerfile`) is Ubuntu 24.04 arm64 with build tools, sudo and python3. The
  Spark's download bandwidth is the slow part of a job (a 293 MB cache restore took 87 seconds on 29 November
  2026), so the image carries Node 22 and 26.13.1 and Python 3.12 and 3.14 in the runner tool cache, where
  `actions/setup-node` and `actions/setup-python` find them, and Playwright 1.65.1's Chromium. Another version is
  downloaded in the job, as on GitHub-hosted.
- Callers key a Playwright browser cache on `runner.arch` as well as `runner.os` (an ARM64 job must never restore
  or save x64 browsers) and skip it with `if: runner.environment == 'github-hosted'`, since the image has them.

Stop or restart the runners with `systemctl --user stop` or `restart` as user `ghtest`, for example
`sudo -u ghtest XDG_RUNTIME_DIR=/run/user/$(id -u ghtest) systemctl --user restart ghtest-runner@1`. After a stop,
GitHub reported all four offline within about a minute, and the next run's choice went to GitHub-hosted. A restart
can leave GitHub holding the old session for a few minutes ("A session for this runner already exists"): the runner
reconnects on its own, and jobs wait for it in the meantime.

The runners do not update themselves (`--disableupdate`). When GitHub stops accepting the runner version, rebuild
the image with the new `RUNNER_VERSION` and `RUNNER_SHA256`, change `IMAGE` in the unit, and restart the units.
