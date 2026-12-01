#!/usr/bin/env bash
# The Spark test runners' GitHub reachability probe (docs/test-runner.md). Runs on the Spark every minute as user
# ghtest (ghtest-probe.timer). It downloads what a job downloads first, an action tarball from codeload.github.com,
# plus one api.github.com call, each with a short timeout.
#
# - PROBE_FAILS consecutive failures (default 2): stop every running test runner unit. GitHub then reports the
#   runners offline within about a minute, and choose-runner.yml places the next runs on GitHub-hosted. The probe
#   marks the units it stopped.
# - PROBE_OKS consecutive successes (default 2): start the units the probe stopped, and only those. A unit an
#   operator stopped stays stopped.
#
# A runner keeps its connection to GitHub's job service through an outage of the download hosts, so without this
# it stays "online" and takes jobs that fail in "Set up job" (1 December 2026, 03:33 to 05:33 UTC).
#
# Overrides, for the self-check test: PROBE_URLS (space-separated), PROBE_TIMEOUT (seconds per URL), PROBE_STATE
# (state directory), PROBE_UNITS (space-separated unit names), SYSTEMCTL (the command that stands for
# `systemctl --user`).
set -euo pipefail

urls="${PROBE_URLS:-https://codeload.github.com/actions/checkout/tar.gz/3d3c42e5aac5ba805825da76410c181273ba90b1 https://api.github.com/zen}"
timeout="${PROBE_TIMEOUT:-20}"
fails_needed="${PROBE_FAILS:-2}"
oks_needed="${PROBE_OKS:-2}"
state="${PROBE_STATE:-$HOME/.local/state/ghtest-probe}"
units="${PROBE_UNITS:-ghtest-runner@1 ghtest-runner@2 ghtest-runner@3 ghtest-runner@4}"
read -r -a systemctl <<< "${SYSTEMCTL:-systemctl --user}"

mkdir -p "$state"
count() { cat "$state/$1" 2>/dev/null || echo 0; }

reachable=yes
for url in $urls; do
  if ! curl -fsS -o /dev/null --max-time "$timeout" "$url" 2>/dev/null; then
    reachable=no
    echo "probe: $url failed or took more than ${timeout}s"
    break
  fi
done

if [ "$reachable" = yes ]; then
  oks=$(( $(count oks) + 1 )); echo "$oks" > "$state/oks"; echo 0 > "$state/fails"
  if [ "$oks" -ge "$oks_needed" ]; then
    for unit in $units; do
      if [ -e "$state/stopped-$unit" ]; then
        "${systemctl[@]}" start "$unit"
        rm -f "$state/stopped-$unit"
        echo "probe: GitHub reachable again, started $unit"
      fi
    done
  fi
else
  fails=$(( $(count fails) + 1 )); echo "$fails" > "$state/fails"; echo 0 > "$state/oks"
  if [ "$fails" -ge "$fails_needed" ]; then
    for unit in $units; do
      if "${systemctl[@]}" is-active --quiet "$unit"; then
        touch "$state/stopped-$unit"
        "${systemctl[@]}" stop "$unit"
        echo "probe: GitHub unreachable $fails times in a row, stopped $unit"
      fi
    done
  fi
fi
