"""Unit tests for tools/security-posture/posture.py, against fake GitHub API responses (no network).

Run from the repository root:

  python3 -m unittest discover -s tests/security-posture -v
"""
import base64
import io
import json
import os
import sys
import tempfile
import unittest
import urllib.error
import urllib.parse
from datetime import date

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tools", "security-posture"))
import posture  # noqa: E402

ORG = "acme"
NOW = "2026-12-14T12:00:00Z"
API = "https://api.example.test"
BASELINE_CALLER = """name: Security baseline
on:
  pull_request:
  schedule:
    - cron: '30 5 * * 1'
jobs:
  baseline:
    uses: acme/.github/.github/workflows/security-baseline.yml@main
"""
PLAIN_CI = "name: ci\non: [push]\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: true\n"


def b64(text):
    return base64.b64encode(text.encode()).decode()


class FakeResponse:
    def __init__(self, status, headers, body):
        self.status, self.headers, self._body = status, headers, body

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeGitHub:
    """Serves registered GET routes. A route matches when its path is equal and its query is a subset of the
    request's; the most specific match wins, and of equals the one added last. Anything else is a 404."""

    def __init__(self):
        self.routes = []
        self.calls = []

    def add(self, path, body=None, status=200, headers=None, query=None, sequence=None):
        self.routes.append({"path": path, "query": query or {}, "status": status, "headers": headers or {},
                            "body": body, "sequence": list(sequence or [])})

    def __call__(self, req, timeout=None):
        assert req.get_method() == "GET", "the report must only read"
        u = urllib.parse.urlsplit(req.full_url)
        path = u.path.lstrip("/")
        query = dict(urllib.parse.parse_qsl(u.query))
        self.calls.append((path, query))
        best = None
        for r in self.routes:
            if r["path"] == path and all(query.get(k) == v for k, v in r["query"].items()):
                if best is None or len(r["query"]) >= len(best["query"]):  # later routes override
                    best = r
        if best is None:
            status, headers, body = 404, {}, {"message": "Not Found"}
        elif best["sequence"]:
            status, headers, body = best["sequence"].pop(0)
        else:
            status, headers, body = best["status"], best["headers"], best["body"]
        raw = b"" if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode())
        if status >= 400:
            raise urllib.error.HTTPError(req.full_url, status, "error", headers, io.BytesIO(raw))
        return FakeResponse(status, headers, raw)

    def called(self, fragment):
        return [c for c in self.calls if fragment in c[0]]


def repo_json(name, archived=False, language="Python"):
    return {"name": name, "archived": archived, "disabled": False, "fork": False, "private": True,
            "visibility": "private", "language": language, "default_branch": "main", "size": 10,
            "html_url": f"https://github.com/{ORG}/{name}", "pushed_at": "2026-12-10T00:00:00Z"}


def alert(number, severity, created, state="open", dismissed_at=None, comment=None, by="owner1",
          package="requests"):
    return {"number": number, "state": state, "created_at": created, "dismissed_at": dismissed_at,
            "dismissed_comment": comment, "dismissed_reason": "tolerable_risk" if state == "dismissed" else None,
            "dismissed_by": {"login": by} if state == "dismissed" else None,
            "html_url": f"https://github.com/{ORG}/x/security/dependabot/{number}",
            "security_advisory": {"severity": severity, "ghsa_id": f"GHSA-{number}", "cve_id": None, "summary": "s"},
            "security_vulnerability": {"severity": severity, "package": {"name": package, "ecosystem": "pip"},
                                       "first_patched_version": {"identifier": "9.9"}},
            "dependency": {"package": {"name": package, "ecosystem": "pip"}, "manifest_path": "requirements.txt"}}


def run(rid, name, conclusion, created, branch="main", event="push", status="completed", wid=None):
    return {"id": rid, "name": name, "path": f".github/workflows/{name}.yml", "workflow_id": wid or hash(name) % 1000,
            "event": event, "status": status, "conclusion": conclusion, "created_at": created, "head_branch": branch,
            "html_url": f"https://github.com/{ORG}/x/actions/runs/{rid}"}


def add_repo(gh, name, *, alerts_on=True, alerts=None, files=None, workflows=None, codeowners="* @owner1 @owner2\n",
             head_runs=None, pulls=None, pr_runs=None, scheduled=None, workflow_state="active", language="Python"):
    """Register a repository. Defaults: a clean repository with code, CI that calls the baseline, alerts on."""
    base = f"repos/{ORG}/{name}"
    sha = f"sha-{name}"
    workflows = {"security-baseline.yml": BASELINE_CALLER} if workflows is None else workflows
    files = ["requirements.txt", "app.py"] if files is None else files
    tree = [{"path": p, "type": "blob"} for p in files]
    tree += [{"path": f".github/workflows/{w}", "type": "blob"} for w in workflows]
    if codeowners is not None:
        tree.append({"path": ".github/CODEOWNERS", "type": "blob"})
        gh.add(f"{base}/contents/.github/CODEOWNERS", {"encoding": "base64", "content": b64(codeowners)})
    gh.add(f"{base}/git/ref/heads/main", {"object": {"sha": sha}})
    gh.add(f"{base}/git/trees/{sha}", {"tree": tree, "truncated": False})
    if alerts_on:
        gh.add(f"{base}/vulnerability-alerts", None, status=204)
        gh.add(f"{base}/dependabot/alerts", alerts or [])
    else:
        gh.add(f"{base}/vulnerability-alerts", {"message": "Vulnerability alerts are disabled."}, status=404)
        gh.add(f"{base}/dependabot/alerts", {"message": "Dependabot alerts are disabled for this repository."},
               status=403)
    for w, text in workflows.items():
        gh.add(f"{base}/contents/.github/workflows/{w}", {"encoding": "base64", "content": b64(text)})
        gh.add(f"{base}/actions/workflows/{w}", {"state": workflow_state, "path": f".github/workflows/{w}"})
        gh.add(f"{base}/actions/workflows/{w}/runs", {"workflow_runs": scheduled or []}, query={"event": "schedule"})
    gh.add(f"{base}/actions/runs", {"workflow_runs": head_runs or []}, query={"head_sha": sha})
    gh.add(f"{base}/pulls", pulls or [], query={"state": "open"})
    for pr_sha, runs in (pr_runs or {}).items():
        gh.add(f"{base}/actions/runs", {"workflow_runs": runs}, query={"head_sha": pr_sha})


def run_report(gh, repos, fail_on="", extra=None):
    gh.add(f"orgs/{ORG}/repos", repos)
    with tempfile.TemporaryDirectory() as tmp:
        md_path, json_path = os.path.join(tmp, "r.md"), os.path.join(tmp, "r.json")
        argv = ["--org", ORG, "--markdown", md_path, "--json", json_path, "--now", NOW, "--api-url", API,
                "--max-rps", "0", "--workers", "1"]
        if fail_on:
            argv += ["--fail-on", fail_on]
        rc = posture.main(argv + (extra or []), opener=gh, environ={"SECURITY_POSTURE_TOKEN": "t"},
                          sleep=lambda s: None)
        with open(md_path, encoding="utf-8") as fh:
            md = fh.read()
        with open(json_path, encoding="utf-8") as fh:
            report = json.load(fh)
    return rc, md, report


def kinds(report, kind):
    return [f for f in report["findings"] if f["kind"] == kind]


class ExpiryParsing(unittest.TestCase):
    def test_iso_date(self):
        self.assertEqual(posture.parse_expiry("Test-only dependency, until 2027-03-14."), date(2027, 3, 14))

    def test_colon_and_case(self):
        self.assertEqual(posture.parse_expiry("Until: 2027-3-4"), date(2027, 3, 4))

    def test_day_month_name_as_in_the_first_exception(self):
        comment = ("A test-time dependency that cannot be updated yet. Recorded as a dated exception "
                   "(until 14 Mar 2027) in osv-scanner.toml, PR #1.")
        self.assertEqual(posture.parse_expiry(comment), date(2027, 3, 14))

    def test_full_month_names(self):
        self.assertEqual(posture.parse_expiry("until 14 March 2027"), date(2027, 3, 14))
        self.assertEqual(posture.parse_expiry("until March 14, 2027"), date(2027, 3, 14))
        self.assertEqual(posture.parse_expiry("until 1st Sept 2027"), date(2027, 9, 1))

    def test_earliest_of_several(self):
        self.assertEqual(posture.parse_expiry("until 2027-05-01, or until 2027-02-01 if x"), date(2027, 2, 1))

    def test_no_date(self):
        for c in (None, "", "tolerable risk", "until further notice", "valid till 2027-01-01",
                  "until 2027-02-30", "until 32 Jan 2027", "until 14 Foo 2027"):
            self.assertIsNone(posture.parse_expiry(c), c)


class Parsing(unittest.TestCase):
    def test_codeowners_default_and_every(self):
        text = "# comment\n* @davidorban @sjorsbogers\n/.github/workflows/ @davidorban  # ci\n/x @acme/sec\n"
        default, every = posture.parse_codeowners(text)
        self.assertEqual(default, ["davidorban", "sjorsbogers"])
        self.assertEqual(every, ["davidorban", "sjorsbogers", "acme/sec"])

    def test_codeowners_without_star_line(self):
        self.assertEqual(posture.parse_codeowners("/src/ @a\n/docs/ @b\n"), (["a", "b"], ["a", "b"]))

    def test_baseline_refs(self):
        text = ("jobs:\n  a:\n    uses: acme/.github/.github/workflows/security-baseline.yml@main\n"
                "  b:\n    uses: 'acme/.github/.github/workflows/security-baseline.yml@0123abc' # pinned\n"
                "  c:\n    # uses: acme/.github/.github/workflows/security-baseline.yml@old\n"
                "  d:\n    uses: other/.github/.github/workflows/security-baseline.yml@main\n")
        self.assertEqual(posture.baseline_refs(text, ORG, "app"), ["main", "0123abc"])

    def test_local_baseline_only_in_dot_github(self):
        text = "jobs:\n  a:\n    uses: ./.github/workflows/security-baseline.yml\n"
        self.assertEqual(posture.baseline_refs(text, ORG, ".github"), ["local"])
        self.assertEqual(posture.baseline_refs(text, ORG, "app"), [])

    def test_fail_on(self):
        self.assertEqual(posture.parse_fail_on(""), list(posture.DEFAULT_FAIL_ON))
        self.assertEqual(posture.parse_fail_on("none"), [])
        self.assertEqual(posture.parse_fail_on("all"), list(posture.GATES))
        self.assertIn("dependabot-pr", posture.parse_fail_on("default,dependabot-pr"))
        self.assertNotIn("unreadable", posture.parse_fail_on("default,-unreadable"))
        self.assertEqual(posture.parse_fail_on("deadline alerts-off"), ["deadline", "alerts-off"])
        with self.assertRaises(ValueError):
            posture.parse_fail_on("deadlines")


class Breaches(unittest.TestCase):
    def test_clean_repository_passes(self):
        gh = FakeGitHub()
        add_repo(gh, "app", scheduled=[run(1, "Security baseline", "success", "2026-12-07T05:30:00Z",
                                           event="schedule")],
                 head_runs=[run(2, "ci", "success", "2026-12-13T00:00:00Z")])
        rc, md, report = run_report(gh, [repo_json("app")])
        self.assertEqual(rc, 0, md)
        self.assertEqual(report["findings"], [])
        self.assertIn("No finding fails this run", md)

    def test_open_alerts_past_deadline(self):
        gh = FakeGitHub()
        add_repo(gh, "app", alerts=[
            alert(1, "critical", "2026-12-06T09:00:00Z"),   # due 12-13: 1 day late
            alert(2, "critical", "2026-12-07T09:00:00Z"),   # due 12-14: due today, not late
            alert(3, "high", "2026-11-13T09:00:00Z"),       # due 12-13: late
            alert(4, "high", "2026-11-20T09:00:00Z"),       # due 12-20: not late
            alert(5, "medium", "2026-09-14T09:00:00Z"),     # due 12-13: late
            alert(6, "low", "2025-01-01T09:00:00Z"),        # low: never a breach
        ])
        rc, md, report = run_report(gh, [repo_json("app")])
        self.assertEqual(rc, 1)
        late = {f["alert"]["number"]: f["days_late"] for f in kinds(report, "deadline")}
        self.assertEqual(late, {1: 1, 3: 1, 5: 1})
        due_soon = {n["alert"]["number"] for n in report["notes"] if n["kind"] == "due-soon"}
        self.assertEqual(due_soon, {2, 4})
        self.assertIn("Open alerts past their fix-by date: 3 (fails the run)", md)

    def test_expired_exception(self):
        gh = FakeGitHub()
        add_repo(gh, "app", alerts=[
            alert(1, "high", "2026-09-01T00:00:00Z", state="dismissed", dismissed_at="2026-09-10T00:00:00Z",
                  comment="Not reachable. until 2026-12-01"),                           # ended: breach
            alert(2, "high", "2026-12-01T00:00:00Z", state="dismissed", dismissed_at="2026-12-14T08:14:53Z",
                  comment="Recorded as a dated exception (until 14 Mar 2027)"),         # valid: no breach
            alert(3, "critical", "2026-11-01T00:00:00Z", state="dismissed", dismissed_at="2026-11-02T00:00:00Z",
                  comment="tolerable"),                                                 # no expiry, past due
            alert(4, "medium", "2026-12-10T00:00:00Z", state="dismissed", dismissed_at="2026-12-11T00:00:00Z",
                  comment="later"),                                                     # no expiry, not yet due
            alert(5, "high", "2026-06-01T00:00:00Z", state="dismissed", dismissed_at="2026-06-02T00:00:00Z",
                  comment="until 2027-06-01"),                                          # longer than 90 days
        ])
        rc, md, report = run_report(gh, [repo_json("app")])
        self.assertEqual(rc, 1)
        why = {f["alert"]["number"]: f["why"] for f in kinds(report, "exception")}
        self.assertEqual(why, {1: "expired", 3: "no expiry", 5: "expired"})
        five = [f for f in kinds(report, "exception") if f["alert"]["number"] == 5][0]
        self.assertEqual(five["ends"], "2026-08-31")
        note_kinds = {(n["kind"], n["alert"]["number"]) for n in report["notes"]}
        self.assertIn(("no-expiry", 4), note_kinds)
        self.assertIn(("exception-too-long", 5), note_kinds)

    def test_dismissed_by_someone_who_is_not_a_code_owner(self):
        gh = FakeGitHub()
        add_repo(gh, "app", alerts=[alert(1, "high", "2026-12-01T00:00:00Z", state="dismissed",
                                          dismissed_at="2026-12-02T00:00:00Z", comment="until 2027-01-01",
                                          by="someone")])
        rc, md, report = run_report(gh, [repo_json("app")])
        self.assertEqual(rc, 0)
        self.assertEqual([n["by"] for n in report["notes"] if n["kind"] == "not-code-owner"], ["someone"])

    def test_alerts_off_with_code(self):
        gh = FakeGitHub()
        add_repo(gh, "app", alerts_on=False)
        add_repo(gh, "notes", alerts_on=False, files=["README.md"], workflows={}, language=None)
        add_repo(gh, "lockonly", alerts_on=False, files=["package-lock.json"], workflows={}, language=None)
        rc, md, report = run_report(gh, [repo_json("app"), repo_json("notes", language=None),
                                         repo_json("lockonly", language=None)])
        self.assertEqual(rc, 1)
        self.assertEqual(sorted(f["repo"] for f in kinds(report, "alerts-off")), ["app", "lockonly"])
        self.assertIn("off (no code)", md)

    def test_ci_without_baseline(self):
        gh = FakeGitHub()
        add_repo(gh, "plain", workflows={"ci.yml": PLAIN_CI})
        add_repo(gh, "disabled", workflow_state="disabled_manually")
        add_repo(gh, "nocode", workflows={}, files=["README.md"], language=None)
        rc, md, report = run_report(gh, [repo_json("plain"), repo_json("disabled"), repo_json("nocode", language=None)])
        self.assertEqual(rc, 1)
        reasons = {f["repo"]: f["reason"] for f in kinds(report, "no-baseline")}
        self.assertEqual(reasons, {"plain": "no workflow calls it", "disabled": "its baseline caller is disabled"})

    def test_baseline_without_schedule_is_a_note(self):
        gh = FakeGitHub()
        add_repo(gh, "app", workflows={"ci.yml": "on: [pull_request]\njobs:\n  b:\n"
                                                 "    uses: acme/.github/.github/workflows/security-baseline.yml@main\n"})
        rc, md, report = run_report(gh, [repo_json("app")])
        self.assertEqual(rc, 0)
        self.assertEqual([n["kind"] for n in report["notes"]], ["no-schedule"])

    def test_dependabot_pr_failing_more_than_7_days(self):
        gh = FakeGitHub()
        dep = lambda n, sha, ref: {"number": n, "title": f"Bump @types/node {n}", "user": {"login": "dependabot[bot]"},
                                   "created_at": "2026-11-20T00:00:00Z", "html_url": f"https://x/pull/{n}",
                                   "head": {"sha": sha, "ref": ref}}
        human = {"number": 9, "title": "feature", "user": {"login": "someone"}, "created_at": "2026-11-01T00:00:00Z",
                 "html_url": "https://x/pull/9", "head": {"sha": "h9", "ref": "feature"}}
        add_repo(gh, "app", pulls=[dep(1, "p1", "dependabot/pip/a"), dep(2, "p2", "dependabot/pip/b"),
                                   dep(3, "p3", "dependabot/pip/c"), human],
                 pr_runs={
                     # failing since 12-05 (a re-run keeps its created_at): 9 days, a breach
                     "p1": [run(10, "test", "failure", "2026-12-05T00:00:00Z", branch="dependabot/pip/a",
                                event="pull_request")],
                     # failing since 12-10: 4 days, not yet
                     "p2": [run(11, "test", "failure", "2026-12-10T00:00:00Z", branch="dependabot/pip/b",
                                event="pull_request")],
                     # failed long ago, newer run passed: not failing
                     "p3": [run(12, "test", "failure", "2026-11-20T00:00:00Z", branch="dependabot/pip/c",
                                event="pull_request"),
                            run(13, "test", "success", "2026-11-21T00:00:00Z", branch="dependabot/pip/c",
                                event="pull_request")],
                 })
        rc, md, report = run_report(gh, [repo_json("app")])
        self.assertEqual(rc, 0, "reported only by default")
        found = kinds(report, "dependabot-pr")
        self.assertEqual([(f["pr"]["number"], f["days_failing"]) for f in found], [(1, 9)])
        self.assertIn("`Bump @types/node 1`", md, "titles stay in code spans, so @types never mentions anyone")
        self.assertFalse(gh.called("h9"), "a human's pull request is not checked")
        rc, _, _ = run_report(gh, [repo_json("app")], fail_on="default,dependabot-pr")
        self.assertEqual(rc, 1)

    def test_red_default_branch(self):
        gh = FakeGitHub()
        add_repo(gh, "app", head_runs=[
            run(1, "ci", "failure", "2026-12-13T00:00:00Z", wid=1),
            run(2, "deploy", "success", "2026-12-13T00:00:00Z", wid=2),
            run(3, "ci", "failure", "2026-12-13T00:00:00Z", branch="feature", event="pull_request", wid=1),
            {**run(4, "Dependabot Updates", "failure", "2026-12-13T00:00:00Z", wid=3),
             "path": "dynamic/dependabot/dependabot-updates"},
        ])
        rc, md, report = run_report(gh, [repo_json("app")])
        self.assertEqual(rc, 0)
        self.assertEqual([f["failing"] for f in kinds(report, "red-default")], [["ci"]])
        rc, _, _ = run_report(gh, [repo_json("app")], fail_on="red-default")
        self.assertEqual(rc, 1)

    def test_latest_scheduled_baseline_failed(self):
        gh = FakeGitHub()
        add_repo(gh, "app", scheduled=[
            run(3, "Security baseline", None, "2026-12-14T05:30:00Z", event="schedule", status="in_progress"),
            run(2, "Security baseline", "failure", "2026-12-07T05:30:00Z", event="schedule"),
            run(1, "Security baseline", "failure", "2026-11-30T05:30:00Z", event="schedule"),
            run(0, "Security baseline", "success", "2026-11-23T05:30:00Z", event="schedule"),
        ])
        rc, md, report = run_report(gh, [repo_json("app")], fail_on="default,baseline-red")
        self.assertEqual(rc, 1)
        (f,) = kinds(report, "baseline-red")
        self.assertEqual((f["run"]["red_runs"], f["run"]["red_since"][:10]), (2, "2026-11-30"))
        self.assertTrue(f["run"]["newer_in_progress"])


class Robustness(unittest.TestCase):
    def test_archived_repositories_are_skipped(self):
        gh = FakeGitHub()
        add_repo(gh, "app")
        rc, md, report = run_report(gh, [repo_json("app"), repo_json("old", archived=True)])
        self.assertEqual(rc, 0)
        self.assertEqual(report["skipped_archived"], ["old"])
        self.assertFalse(gh.called(f"repos/{ORG}/old"), "no call is made for an archived repository")
        self.assertNotIn("[old]", md)

    def test_pagination(self):
        gh = FakeGitHub()
        page2 = f"{API}/orgs/{ORG}/repos?per_page=100&page=2"
        gh.add(f"orgs/{ORG}/repos", [repo_json("a")], headers={"Link": f'<{page2}>; rel="next"'})
        gh.add(f"orgs/{ORG}/repos", [repo_json("b")], query={"page": "2"})
        nxt = f"{API}/repos/{ORG}/a/dependabot/alerts?per_page=100&after=CURSOR"
        add_repo(gh, "a")
        add_repo(gh, "b")
        gh.add(f"repos/{ORG}/a/dependabot/alerts", [alert(1, "critical", "2026-11-01T00:00:00Z")],
               headers={"Link": f'<{nxt}>; rel="next"'})
        gh.add(f"repos/{ORG}/a/dependabot/alerts", [alert(2, "high", "2026-10-01T00:00:00Z")],
               query={"after": "CURSOR"})
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "r.json")
            rc = posture.main(["--org", ORG, "--json", out, "--now", NOW, "--api-url", API, "--max-rps", "0"],
                              opener=gh, environ={"GH_TOKEN": "t"}, sleep=lambda s: None)
            with open(out, encoding="utf-8") as fh:
                report = json.load(fh)
        self.assertEqual(rc, 1)
        self.assertEqual(sorted(r["name"] for r in report["repos"]), ["a", "b"])
        self.assertEqual(sorted(f["alert"]["number"] for f in kinds(report, "deadline")), [1, 2])

    def test_403_on_one_repository_is_reported_not_fatal(self):
        gh = FakeGitHub()
        add_repo(gh, "app")
        add_repo(gh, "secret")
        denied = {"message": "Resource not accessible by personal access token"}
        gh.add(f"repos/{ORG}/secret/vulnerability-alerts", denied, status=403)
        gh.add(f"repos/{ORG}/secret/dependabot/alerts", denied, status=403)
        gh.add(f"repos/{ORG}/secret/git/trees/sha-secret", denied, status=403)
        rc, md, report = run_report(gh, [repo_json("app"), repo_json("secret")])
        self.assertEqual(rc, 1, "unreadable fails the run by default")
        fields = sorted(f["field"] for f in kinds(report, "unreadable") if f["repo"] == "secret")
        self.assertEqual(fields, ["Dependabot alerts", "Dependabot alerts setting", "files"])
        self.assertEqual({f["status"] for f in kinds(report, "unreadable")}, {403})
        self.assertEqual([f["repo"] for f in report["findings"] if f["kind"] != "unreadable"], [])
        self.assertIn("What the token could not read: 3 (fails the run)", md)
        table = md[md.index("## All repositories"):]
        row = [l for l in table.splitlines() if l.startswith("| [secret]")][0]
        # Code is known from the language; CI and alerts could not be seen.
        self.assertEqual(row.split(" | ")[1:4], ["yes", "?", "?"])
        rc, _, _ = run_report(gh, [repo_json("app"), repo_json("secret")], fail_on="default,-unreadable")
        self.assertEqual(rc, 0)

    def test_unexpected_data_in_one_repository_is_reported_not_fatal(self):
        gh = FakeGitHub()
        add_repo(gh, "app")
        add_repo(gh, "odd")
        add_repo(gh, "odder")
        gh.add(f"repos/{ORG}/odd/dependabot/alerts", ["not an alert"])
        gh.add(f"repos/{ORG}/odder/dependabot/alerts", [{"number": 7, "state": "open", "created_at": 42,
                                                         "security_advisory": {"severity": "high"}}])
        rc, md, report = run_report(gh, [repo_json("app"), repo_json("odd"), repo_json("odder")])
        self.assertEqual(rc, 1)
        found = {f["repo"]: f["message"] for f in kinds(report, "unreadable")}
        self.assertEqual(sorted(found), ["odd", "odder"])
        self.assertIn("report error", found["odd"])
        self.assertEqual(found["odder"], "no opening date")

    def test_rate_limit_is_waited_out(self):
        gh = FakeGitHub()
        add_repo(gh, "app")
        gh.add(f"orgs/{ORG}/repos", sequence=[
            (403, {"x-ratelimit-remaining": "0", "x-ratelimit-reset": "0", "retry-after": "3"},
             {"message": "API rate limit exceeded"}),
            (200, {}, [repo_json("app")]),
        ])
        waits = []
        with tempfile.TemporaryDirectory() as tmp:
            rc = posture.main(["--org", ORG, "--json", os.path.join(tmp, "r.json"), "--now", NOW, "--api-url", API,
                               "--max-rps", "0"], opener=gh, environ={"GH_TOKEN": "t"}, sleep=waits.append)
        self.assertEqual(rc, 0)
        self.assertIn(3, waits)

    def test_organisation_not_listable_exits_2(self):
        gh = FakeGitHub()
        gh.add(f"orgs/{ORG}/repos", {"message": "Bad credentials"}, status=401)
        rc = posture.main(["--org", ORG, "--api-url", API, "--max-rps", "0"], opener=gh,
                          environ={"GH_TOKEN": "t"}, sleep=lambda s: None)
        self.assertEqual(rc, 2)

    def test_missing_token_exits_2(self):
        rc = posture.main(["--org", ORG, "--api-url", API], opener=FakeGitHub(), environ={})
        self.assertEqual(rc, 2)

    def test_unknown_fail_on_exits_2(self):
        rc = posture.main(["--org", ORG, "--fail-on", "everything"], opener=FakeGitHub(), environ={"GH_TOKEN": "t"})
        self.assertEqual(rc, 2)

    def test_markdown_order_owners_and_cut(self):
        gh = FakeGitHub()
        add_repo(gh, "app", alerts_on=False)
        rc, md, report = run_report(gh, [repo_json("app")], extra=["--run-url", "https://github.com/acme/s/actions/runs/7"])
        self.assertLess(md.index("## Breaches"), md.index("## Other findings"))
        self.assertLess(md.index("## Other findings"), md.index("## All repositories"))
        self.assertIn("owner1, owner2", md)
        self.assertNotIn("@owner1", md, "owners are named without notifying them")
        self.assertEqual(report["result"]["exit_code"], 1)
        self.assertIn("1 finding fails the run (alerts-off 1)", report["result"]["summary"])
        rc, cut, _ = run_report(gh, [repo_json("app")], extra=["--max-chars", "900"])
        self.assertLessEqual(len(cut), 900)
        self.assertIn("Cut at 900 characters", cut)

    def test_only_get_requests_and_paced(self):
        api = posture.Api("t", base=API, opener=FakeGitHub(), max_rps=2, sleep=lambda s: None,
                          clock=lambda: 100.0)
        api.get("x")
        api.get("y")
        self.assertEqual(api.calls, 2)
        self.assertAlmostEqual(api._next, 101.0)


if __name__ == "__main__":
    unittest.main()
