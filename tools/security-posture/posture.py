#!/usr/bin/env python3
"""Weekly security posture report for a GitHub organisation.

Checks every active (not archived) repository against the fix-time rule in docs/security-fix-times.md and
writes a Markdown report (breaches first, then one row per repository) and a JSON file. For each repository it
reads, with GET requests only:

  - whether Dependabot alerts are on, and its open and dismissed alerts;
  - whether a workflow calls the shared security baseline, and how its latest scheduled run ended;
  - open Dependabot pull requests whose CI has failed for more than 7 days;
  - whether the latest commit of the default branch is red;
  - the owners named in CODEOWNERS, who own the repository's breaches.

Exit codes: 0 when no finding is of a kind the --fail-on list names, 1 when at least one is, 2 when the report
could not be made (no token, bad arguments, the organisation's repositories could not be listed).

Standard library only. The token comes from SECURITY_POSTURE_TOKEN, else GH_TOKEN, else GITHUB_TOKEN:

  GH_TOKEN="$(gh auth token)" python3 tools/security-posture/posture.py --org alliwanlabs \\
      --markdown posture.md --json posture.json

docs/security-posture.md has what each finding means, the token's permissions and the workflow that runs this.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timedelta, timezone

API_URL = "https://api.github.com"
USER_AGENT = "alliwanlabs-security-posture"

# The fix-time rule (docs/security-fix-times.md). Low has no fixed date: it is fixed at the next routine update.
DEADLINE_DAYS = {"critical": 7, "high": 30, "medium": 90}
SEVERITIES = ("critical", "high", "medium", "low")
EXCEPTION_MAX_DAYS = 90
DEPENDABOT_PR_DAYS = 7
DUE_SOON_DAYS = 7
TOKEN_WARN_DAYS = 14

FAILING = frozenset({"failure", "timed_out", "startup_failure"})
DISABLED_WORKFLOW_STATES = frozenset({"disabled_manually", "disabled_inactivity", "disabled_fork"})
DEPENDABOT_LOGIN = "dependabot[bot]"
BASELINE_FILE = ".github/workflows/security-baseline.yml"
CODEOWNERS_PATHS = (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS")
MAX_RETRY_WAIT = 120

# Every kind of finding, in report order, with its heading. --fail-on picks the kinds that fail the run.
GATES = {
    "deadline": "Open alerts past their fix-by date",
    "exception": "Dismissed alerts whose exception has ended",
    "alerts-off": "Repositories with code and Dependabot alerts off",
    "no-baseline": "Repositories with CI that do not run the security baseline",
    "dependabot-pr": "Dependabot pull requests failing CI for more than 7 days",
    "red-default": "Default branch red",
    "baseline-red": "Latest scheduled security baseline run failed",
    "unreadable": "What the token could not read",
}
RULE_KINDS = ("deadline", "exception", "alerts-off", "no-baseline", "dependabot-pr")
OTHER_KINDS = ("red-default", "baseline-red", "unreadable")
DEFAULT_FAIL_ON = ("deadline", "exception", "alerts-off", "no-baseline", "unreadable")

NOTE_TITLES = {
    "due-soon": "Open alerts due in the next 7 days",
    "no-expiry": "Dismissed without an expiry date (a breach once the fix-by date passes)",
    "exception-too-long": "Exceptions longer than 90 days (counted as ending 90 days after the dismissal)",
    "not-code-owner": "Dismissed by someone who is not a code owner",
    "no-schedule": "Baseline callers without a weekly schedule",
    "token": "Token",
}

_WORKFLOW_RE = re.compile(r"^\.github/workflows/[^/]+\.ya?ml$")
_MANIFEST_RE = re.compile(
    r"(?:^|/)(?:package(?:-lock)?\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|"
    r"requirements[^/]*\.(?:txt|in)|Pipfile(?:\.lock)?|pyproject\.toml|poetry\.lock|uv\.lock|pdm\.lock|setup\.py|"
    r"setup\.cfg|go\.mod|go\.sum|Cargo\.(?:toml|lock)|Gemfile(?:\.lock)?|[^/]+\.gemspec|composer\.(?:json|lock)|"
    r"pom\.xml|build\.gradle(?:\.kts)?|gradle\.lockfile|[^/]+\.csproj|packages\.config|packages\.lock\.json|"
    r"Directory\.Packages\.props|pubspec\.(?:yaml|lock)|mix\.(?:exs|lock)|Package\.(?:swift|resolved))$"
)
_USES_RE = re.compile(r"""^\s*(?:-\s+)?uses\s*:\s*["']?([^\s"'#]+)""")
_SCHEDULE_RE = re.compile(r"^\s*schedule\s*:", re.M)
_CRON_RE = re.compile(r"^\s*-?\s*cron\s*:", re.M)


# --- Parsing -------------------------------------------------------------------------------------------------

_MONTHS = ("january", "february", "march", "april", "may", "june", "july", "august", "september", "october",
           "november", "december")
_UNTIL_RE = re.compile(r"\buntil\b[\s:]*", re.I)
_ISO_RE = re.compile(r"(\d{4})-(\d{1,2})-(\d{1,2})(?!\d)")
_DMY_RE = re.compile(r"(\d{1,2})(?:st|nd|rd|th)?\s+([A-Za-z]{3,9})\.?,?\s+(\d{4})(?!\d)")
_MDY_RE = re.compile(r"([A-Za-z]{3,9})\.?\s+(\d{1,2})(?:st|nd|rd|th)?,?\s+(\d{4})(?!\d)")


def _month(name):
    n = name.lower()
    if n == "sept":
        return 9
    for i, full in enumerate(_MONTHS, 1):
        if len(n) >= 3 and full.startswith(n):
            return i
    return None


def parse_expiry(comment):
    """The expiry date of an exception: the earliest valid "until <date>" in a dismissal comment, else None.

    The rule asks for "until YYYY-MM-DD"; "until 14 Mar 2027", "until 14 March 2027" and "until March 14, 2027"
    are read too, since the first exception (alliwan-dashboards, 14 December 2026) was written that way.
    """
    if not comment:
        return None
    found = []
    for m in _UNTIL_RE.finditer(comment):
        rest = comment[m.end():m.end() + 40]
        d = None
        try:
            iso = _ISO_RE.match(rest)
            dmy = _DMY_RE.match(rest)
            mdy = _MDY_RE.match(rest)
            if iso:
                d = date(int(iso.group(1)), int(iso.group(2)), int(iso.group(3)))
            elif dmy and _month(dmy.group(2)):
                d = date(int(dmy.group(3)), _month(dmy.group(2)), int(dmy.group(1)))
            elif mdy and _month(mdy.group(1)):
                d = date(int(mdy.group(3)), _month(mdy.group(1)), int(mdy.group(2)))
        except ValueError:  # 30 February and the like: not a date, so no expiry
            d = None
        if d:
            found.append(d)
    return min(found) if found else None


def parse_codeowners(text):
    """(default owners, every owner) from a CODEOWNERS file, without the @.

    Default owners are those on the last "*" line, or every owner the file names when it has none.
    """
    default, every = None, []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        line = re.split(r"\s#", line, maxsplit=1)[0]
        parts = line.split()
        owners = [p[1:] if p.startswith("@") else p for p in parts[1:] if "@" in p]
        if parts[0] in ("*", "/*", "**", "/**"):
            default = owners
        for o in owners:
            if o not in every:
                every.append(o)
    return (default if default else every), every


def baseline_refs(text, org, repo):
    """Refs at which a workflow file calls the shared security baseline. Commented-out lines do not count."""
    remote = f"{org}/.github/{BASELINE_FILE}@".lower()
    refs = []
    for line in text.splitlines():
        m = _USES_RE.match(line)
        if not m:
            continue
        target = m.group(1)
        if target.lower().startswith(remote):
            refs.append(target[len(remote):])
        elif repo.lower() == ".github" and target == "./" + BASELINE_FILE:
            refs.append("local")  # the baseline's own repository calls it by path
    return refs


def has_schedule(text):
    return bool(_SCHEDULE_RE.search(text) and _CRON_RE.search(text))


def parse_fail_on(value):
    """The kinds of finding that fail the run, from a list such as "default,dependabot-pr" or "default,-unreadable".

    Empty means default. "all" is every kind, "none" is no kind, "-kind" removes one.
    """
    value = (value or "").strip()
    if not value:
        return list(DEFAULT_FAIL_ON)
    keys = []
    for tok in re.split(r"[\s,]+", value.lower()):
        if not tok or tok == "none":
            continue
        remove = tok.startswith("-")
        tok = tok.lstrip("-")
        if tok == "default":
            group = DEFAULT_FAIL_ON
        elif tok == "all":
            group = tuple(GATES)
        elif tok in GATES:
            group = (tok,)
        else:
            raise ValueError(f"unknown fail-on kind '{tok}' (known: default, all, none, {', '.join(GATES)})")
        for k in group:
            if remove and k in keys:
                keys.remove(k)
            elif not remove and k not in keys:
                keys.append(k)
    return [k for k in GATES if k in keys]


def parse_ts(s):
    if not s or not isinstance(s, str):
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None


def to_date(s):
    t = parse_ts(s)
    return t.astimezone(timezone.utc).date() if t else None


def next_link(header):
    for part in (header or "").split(","):
        m = re.match(r'\s*<([^>]+)>\s*;\s*rel="next"', part)
        if m:
            return m.group(1)
    return None


# --- API -----------------------------------------------------------------------------------------------------

class Response:
    def __init__(self, status, headers, body):
        self.status = status
        self.headers = headers
        self.body = body
        self._json = ...

    def json(self):
        if self._json is ...:
            try:
                self._json = json.loads(self.body.decode("utf-8")) if self.body else None
            except (ValueError, UnicodeDecodeError):
                self._json = None
        return self._json

    @property
    def message(self):
        j = self.json()
        if isinstance(j, dict) and j.get("message"):
            return str(j["message"])
        return self.body.decode("utf-8", "replace")[:200] if self.status != 200 else ""


class Api:
    """GET-only GitHub REST client. Paces requests under GitHub's secondary rate limit (900 a minute) and waits out
    rate limits and server errors a few times before giving up."""

    def __init__(self, token, base=API_URL, opener=None, max_rps=12.0, sleep=time.sleep, clock=time.monotonic,
                 wall=time.time):
        self.token = token
        self.base = base.rstrip("/")
        self._open = opener or urllib.request.urlopen
        self._sleep = sleep
        self._clock = clock
        self._wall = wall
        self._interval = 1.0 / max_rps if max_rps and max_rps > 0 else 0.0
        self._next = 0.0
        self._lock = threading.Lock()
        self.calls = 0
        self.token_expires = None
        self.min_remaining = None

    def _pace(self):
        if not self._interval:
            return
        with self._lock:
            now = self._clock()
            start = max(now, self._next)
            self._next = start + self._interval
        if start > now:
            self._sleep(start - now)

    def _note(self, headers):
        with self._lock:
            exp = headers.get("github-authentication-token-expiration")
            if exp and not self.token_expires:
                self.token_expires = exp
            rem = headers.get("x-ratelimit-remaining")
            if rem and rem.isdigit() and (self.min_remaining is None or int(rem) < self.min_remaining):
                self.min_remaining = int(rem)

    def _retry_wait(self, resp):
        h = resp.headers
        limited = resp.status == 429 or (resp.status == 403 and (
            "rate limit" in resp.message.lower() or h.get("x-ratelimit-remaining") == "0"))
        if not limited:
            return None
        retry_after = h.get("retry-after", "")
        if retry_after.isdigit():
            return min(int(retry_after), MAX_RETRY_WAIT)
        reset = h.get("x-ratelimit-reset", "")
        if h.get("x-ratelimit-remaining") == "0" and reset.isdigit():
            wait = int(reset) - int(self._wall()) + 1
            return max(wait, 1) if wait <= MAX_RETRY_WAIT else None
        return 60

    def get(self, path, params=None, accept="application/vnd.github+json"):
        url = path if path.startswith("http") else f"{self.base}/{path.lstrip('/')}"
        if params:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(params)
        headers = {"Accept": accept, "Authorization": f"Bearer {self.token}", "User-Agent": USER_AGENT,
                   "X-GitHub-Api-Version": "2022-11-28"}
        resp = None
        for attempt in range(4):
            self._pace()
            with self._lock:
                self.calls += 1
            req = urllib.request.Request(url, headers=headers, method="GET")
            try:
                with self._open(req, timeout=30) as r:
                    resp = Response(r.status, {k.lower(): v for k, v in r.headers.items()}, r.read())
            except urllib.error.HTTPError as e:
                hdrs = {k.lower(): v for k, v in e.headers.items()} if e.headers else {}
                try:
                    body = e.read() or b""
                except Exception:  # a closed or missing body
                    body = b""
                finally:
                    e.close()
                resp = Response(e.code, hdrs, body)
            except (urllib.error.URLError, TimeoutError, OSError) as e:
                resp = Response(0, {}, f"network error: {e}".encode())
                if attempt < 3:
                    self._sleep(2 ** attempt)
                    continue
                return resp
            self._note(resp.headers)
            wait = self._retry_wait(resp)
            if wait is not None and attempt < 3:
                self._sleep(wait)
                continue
            if resp.status in (500, 502, 503, 504) and attempt < 3:
                self._sleep(2 ** attempt)
                continue
            return resp
        return resp

    def get_all(self, path, params=None, key=None, max_pages=50):
        """Every item of a list endpoint, following Link: rel="next". Returns (items, None) or (None, failed response)."""
        p = dict(params or {})
        p.setdefault("per_page", 100)
        resp = self.get(path, p)
        items = []
        for _ in range(max_pages):
            if resp.status != 200:
                return None, resp
            data = resp.json()
            page = data.get(key) if (key and isinstance(data, dict)) else data
            if not isinstance(page, list):
                return None, resp
            items.extend(page)
            nxt = next_link(resp.headers.get("link"))
            if not nxt:
                break
            resp = self.get(nxt)
        return items, None


def decode_content(resp):
    """Text of a file from the contents API, or None when it could not be read."""
    if resp.status != 200:
        return None
    j = resp.json()
    if not isinstance(j, dict) or j.get("encoding") != "base64":
        return None
    try:
        return base64.b64decode(j.get("content") or "").decode("utf-8", "replace")
    except ValueError:
        return None


# --- Reading one repository ----------------------------------------------------------------------------------

def slim_alert(a):
    adv = a.get("security_advisory") or {}
    vul = a.get("security_vulnerability") or {}
    dep = a.get("dependency") or {}
    pkg = dep.get("package") or vul.get("package") or {}
    sev = (vul.get("severity") or adv.get("severity") or "").lower()
    return {
        "number": a.get("number"),
        "state": a.get("state"),
        "severity": "medium" if sev == "moderate" else sev,
        "package": pkg.get("name"),
        "ecosystem": pkg.get("ecosystem"),
        "manifest": dep.get("manifest_path"),
        "ghsa": adv.get("ghsa_id"),
        "cve": adv.get("cve_id"),
        "summary": adv.get("summary"),
        "fixed_in": (vul.get("first_patched_version") or {}).get("identifier"),
        "created_at": a.get("created_at"),
        "dismissed_at": a.get("dismissed_at"),
        "dismissed_by": (a.get("dismissed_by") or {}).get("login"),
        "dismissed_reason": a.get("dismissed_reason"),
        "dismissed_comment": a.get("dismissed_comment"),
        "url": a.get("html_url"),
    }


def slim_run(x):
    return {"id": x.get("id"), "name": x.get("name"), "path": x.get("path"), "workflow_id": x.get("workflow_id"),
            "event": x.get("event"), "status": x.get("status"), "conclusion": x.get("conclusion"),
            "created_at": x.get("created_at"), "head_branch": x.get("head_branch"), "url": x.get("html_url")}


def judge_runs(runs):
    """(state, failing workflow names, failing since) for the Actions runs of one commit.

    Runs are grouped by workflow and event, and the newest run of each group counts. A re-run keeps its run's
    created_at, so "failing since" is when the first of the failing runs in a row was created.
    """
    groups = {}
    for x in runs:
        groups.setdefault((x.get("workflow_id") or x.get("path") or x.get("name"), x.get("event")), []).append(x)
    failing, since, pending, done = [], None, False, False
    for group in groups.values():
        group.sort(key=lambda x: (x.get("created_at") or "", x.get("id") or 0), reverse=True)
        newest = group[0]
        if newest.get("status") != "completed":
            pending = True
            continue
        done = True
        if (newest.get("conclusion") or "") in FAILING:
            failing.append(newest.get("name") or newest.get("path") or "?")
            first = newest
            for x in group[1:]:
                if x.get("status") == "completed" and (x.get("conclusion") or "") in FAILING:
                    first = x
                else:
                    break
            ts = first.get("created_at")
            if ts and (since is None or ts < since):
                since = ts
    state = "red" if failing else "pending" if pending else "green" if done else "no runs"
    return state, sorted(set(failing)), since


def own_runs(runs, branch):
    return [x for x in runs if x.get("head_branch") == branch and not (x.get("path") or "").startswith("dynamic/")]


def read_repo(api, org, r):
    name = r["name"]
    base = f"repos/{org}/{urllib.parse.quote(name, safe='')}"
    branch = r.get("default_branch") or ""
    f = {
        "name": name,
        "url": r.get("html_url") or f"https://github.com/{org}/{name}",
        "visibility": r.get("visibility") or ("private" if r.get("private") else "public"),
        "fork": bool(r.get("fork")),
        "language": r.get("language"),
        "default_branch": branch,
        "pushed_at": r.get("pushed_at"),
        "empty": False,
        "head_sha": None,
        "has_code": None,
        "has_ci": None,
        "manifests": 0,
        "workflows": [],
        "alerts": None,
        "alerts_list": None,
        "baseline": None,
        "scheduled_baseline": None,
        "default_branch_state": None,
        "default_branch_failing": [],
        "default_branch_red_since": None,
        "dependabot_prs": None,
        "codeowners": None,
        "unreadable": [],
    }

    def cant(field, resp):
        f["unreadable"].append({"field": field, "status": resp.status, "message": (resp.message or "")[:200]})

    qbranch = urllib.parse.quote(branch, safe="/")

    # Default branch head, then its files: workflows, dependency manifests, CODEOWNERS.
    resp = api.get(f"{base}/git/ref/heads/{qbranch}")
    if resp.status == 409:
        f["empty"] = True
    elif resp.status == 200 and isinstance(resp.json(), dict):
        f["head_sha"] = (resp.json().get("object") or {}).get("sha")
    else:
        cant("default branch", resp)
    ref = f["head_sha"] or branch

    paths = None
    if not f["empty"]:
        tree = api.get(f"{base}/git/trees/{f['head_sha'] or qbranch}", {"recursive": "1"})
        data = tree.json() if tree.status == 200 else None
        if isinstance(data, dict):
            paths = {t.get("path", "") for t in data.get("tree", []) if t.get("type") == "blob"}
            if data.get("truncated"):
                # A very large repository: look up the few paths that matter directly.
                f["tree_truncated"] = True
                listing = api.get(f"{base}/contents/.github/workflows", {"ref": ref})
                if listing.status == 200 and isinstance(listing.json(), list):
                    paths |= {x.get("path", "") for x in listing.json() if x.get("type") == "file"}
                elif listing.status != 404:
                    cant("workflow files", listing)
                for p in CODEOWNERS_PATHS:
                    if p not in paths and api.get(f"{base}/contents/{p}", {"ref": ref}).status == 200:
                        paths.add(p)
        elif tree.status == 409:
            f["empty"] = True
        else:
            cant("files", tree)

    if paths is not None:
        f["workflows"] = sorted(p for p in paths if _WORKFLOW_RE.match(p))
        f["manifests"] = sum(1 for p in paths if _MANIFEST_RE.search(p))
        f["has_ci"] = bool(f["workflows"])
        f["has_code"] = bool(f["language"]) or f["manifests"] > 0
    elif f["empty"]:
        f["has_ci"] = False
        f["has_code"] = False
    elif f["language"]:
        f["has_code"] = True

    # Dependabot alerts: the setting, cross-checked with the alert list.
    va = api.get(f"{base}/vulnerability-alerts")
    alerts, lresp = api.get_all(f"{base}/dependabot/alerts", {"state": "open,dismissed"})
    if alerts is not None:
        f["alerts"] = "on"
        f["alerts_list"] = [slim_alert(a) for a in alerts]
    elif lresp.status == 403 and "disabled" in lresp.message.lower():
        f["alerts"] = "off"
    elif va.status == 204:
        f["alerts"] = "on"
        cant("Dependabot alerts", lresp)
    elif va.status == 404 and "disabled" in va.message.lower():
        f["alerts"] = "off"
    else:
        cant("Dependabot alerts setting", va)
        cant("Dependabot alerts", lresp)

    # The baseline callers, whether GitHub has them enabled, and their latest scheduled runs.
    callers, unread_workflows = [], 0
    for path in f["workflows"]:
        resp = api.get(f"{base}/contents/{urllib.parse.quote(path)}", {"ref": ref})
        text = decode_content(resp)
        if text is None:
            cant(f"workflow {path}", resp)
            unread_workflows += 1
            continue
        refs = baseline_refs(text, org, name)
        if refs:
            callers.append({"path": path, "refs": refs, "schedule": has_schedule(text), "state": None,
                            "scheduled_runs": None})
    for c in callers:
        wf = urllib.parse.quote(c["path"].rsplit("/", 1)[1])
        resp = api.get(f"{base}/actions/workflows/{wf}")
        if resp.status == 200 and isinstance(resp.json(), dict):
            c["state"] = resp.json().get("state")
        elif resp.status == 404:
            c["state"] = "not registered"
        else:
            cant(f"workflow state of {c['path']}", resp)
        if c["schedule"]:
            resp = api.get(f"{base}/actions/workflows/{wf}/runs", {"event": "schedule", "per_page": 10})
            if resp.status == 200 and isinstance(resp.json(), dict):
                c["scheduled_runs"] = [slim_run(x) for x in resp.json().get("workflow_runs") or []]
            elif resp.status == 404:
                c["scheduled_runs"] = []
            else:
                cant(f"scheduled runs of {c['path']}", resp)
    if paths is not None and (callers or not unread_workflows):
        f["baseline"] = {"callers": callers,
                         "active": any(c["state"] not in DISABLED_WORKFLOW_STATES for c in callers)}
        f["scheduled_baseline"] = scheduled_summary(callers)

    # Default branch: red when the newest run of any workflow on its latest commit failed.
    if f["has_ci"] and f["head_sha"]:
        runs, failed = api.get_all(f"{base}/actions/runs", {"head_sha": f["head_sha"]}, key="workflow_runs",
                                   max_pages=3)
        if runs is None:
            cant("default branch runs", failed)
        else:
            state, failing, since = judge_runs(own_runs(runs, branch))
            f["default_branch_state"], f["default_branch_failing"], f["default_branch_red_since"] = state, failing, since
    elif f["has_ci"] is False:
        f["default_branch_state"] = "no CI"

    # Open Dependabot pull requests and their CI.
    pulls, failed = api.get_all(f"{base}/pulls", {"state": "open"})
    if pulls is None:
        cant("pull requests", failed)
    else:
        prs = []
        for p in pulls:
            if (p.get("user") or {}).get("login") != DEPENDABOT_LOGIN:
                continue
            head = p.get("head") or {}
            pr = {"number": p.get("number"), "title": p.get("title"), "url": p.get("html_url"),
                  "created_at": p.get("created_at"), "head_sha": head.get("sha"), "head_ref": head.get("ref"),
                  "state": None, "failing": [], "failing_since": None}
            if f["has_ci"] is not False and pr["head_sha"]:
                runs, rf = api.get_all(f"{base}/actions/runs", {"head_sha": pr["head_sha"]}, key="workflow_runs",
                                       max_pages=2)
                if runs is None:
                    cant(f"CI of pull request #{pr['number']}", rf)
                else:
                    pr["state"], pr["failing"], pr["failing_since"] = judge_runs(own_runs(runs, pr["head_ref"]))
            prs.append(pr)
        f["dependabot_prs"] = prs

    # Owners.
    owners_path = next((p for p in CODEOWNERS_PATHS if paths and p in paths), None)
    if owners_path:
        resp = api.get(f"{base}/contents/{urllib.parse.quote(owners_path)}", {"ref": ref})
        text = decode_content(resp)
        if text is None:
            cant("CODEOWNERS", resp)
        else:
            default, every = parse_codeowners(text)
            f["codeowners"] = {"path": owners_path, "default": default, "every": every}
    elif paths is not None or f["empty"]:
        f["codeowners"] = {"path": None, "default": [], "every": []}
    return f


def scheduled_summary(callers):
    """The latest completed scheduled run of the baseline callers, and how many runs in a row have failed."""
    if not callers:
        return None
    if not any(c["schedule"] for c in callers):
        return {"conclusion": None, "note": "no schedule"}
    runs = [x for c in callers for x in (c["scheduled_runs"] or [])]
    if not runs and all(c["scheduled_runs"] is None for c in callers if c["schedule"]):
        return None  # unreadable, already recorded
    runs.sort(key=lambda x: (x.get("created_at") or "", x.get("id") or 0), reverse=True)
    completed = [x for x in runs if x.get("status") == "completed"]
    if not completed:
        return {"conclusion": None, "note": "in progress" if runs else "none yet"}
    latest = completed[0]
    streak, since = 0, None
    for x in completed:
        if (x.get("conclusion") or "") in FAILING:
            streak += 1
            since = x.get("created_at")
        else:
            break
    return {"conclusion": latest.get("conclusion"), "created_at": latest.get("created_at"), "url": latest.get("url"),
            "red_runs": streak, "red_since": since, "newer_in_progress": runs[0] is not latest}


def read_repo_safe(api, org, r):
    try:
        return read_repo(api, org, r)
    except Exception as e:  # one repository's surprise must not stop the report; it shows as unreadable
        return {"name": r.get("name"), "url": r.get("html_url"), "language": r.get("language"),
                "default_branch": r.get("default_branch"), "has_code": None, "has_ci": None, "alerts": None,
                "alerts_list": None, "baseline": None, "scheduled_baseline": None, "default_branch_state": None,
                "default_branch_failing": [], "dependabot_prs": None, "codeowners": None, "workflows": [],
                "manifests": 0, "unreadable": [{"field": "repository", "status": None,
                                                "message": f"report error: {type(e).__name__}: {e}"[:200]}]}


# --- Rule -----------------------------------------------------------------------------------------------------

def owners_of(f):
    co = f.get("codeowners")
    return None if co is None else list(co.get("default") or [])


def evaluate(repos, now, token_expires=None):
    """(findings, notes). Findings have a kind from GATES; notes never fail the run."""
    today = now.astimezone(timezone.utc).date()
    findings, notes = [], []
    for f in repos:
        found, noted = [], []
        try:
            _evaluate_repo(f, today, found, noted)
        except Exception as e:  # shows as unreadable instead of stopping the report
            found = [{"kind": "unreadable", "repo": f.get("name"), "url": f.get("url"), "owners": owners_of(f),
                      "field": "repository", "status": None,
                      "message": f"report error: {type(e).__name__}: {e}"[:200]}]
            noted = []
        findings += found
        notes += noted

    exp = parse_token_expiry(token_expires)
    if exp is not None:
        left = (exp.date() - today).days
        if left <= TOKEN_WARN_DAYS:
            notes.append({"kind": "token", "repo": None, "url": None, "owners": None,
                          "text": f"The token expires on {exp.date().isoformat()} ({left} days). An organisation "
                                  f"owner renews it and updates the secret SECURITY_POSTURE_TOKEN."})
    return findings, notes


def _evaluate_repo(f, today, findings, notes):
    name, owners = f["name"], owners_of(f)

    def add(kind, **detail):
        findings.append({"kind": kind, "repo": name, "url": f.get("url"), "owners": owners, **detail})

    def note(kind, **detail):
        notes.append({"kind": kind, "repo": name, "url": f.get("url"), "owners": owners, **detail})

    if f.get("has_code") and f.get("alerts") == "off":
        add("alerts-off", language=f.get("language"), manifests=f.get("manifests"))

    b = f.get("baseline")
    if f.get("has_ci") and b is not None:
        if not b["active"]:
            add("no-baseline", workflows=len(f.get("workflows") or []),
                reason="its baseline caller is disabled" if b["callers"] else "no workflow calls it")
        elif not any(c["schedule"] for c in b["callers"]):
            note("no-schedule", callers=[c["path"] for c in b["callers"]])

    every = (f.get("codeowners") or {}).get("every")
    for a in f.get("alerts_list") or []:
        days = DEADLINE_DAYS.get(a["severity"])
        if days is None:
            continue  # low: fixed at the next routine update, no date to miss
        opened = to_date(a["created_at"])
        if opened is None:
            add("unreadable", field=f"alert #{a.get('number')}", status=None, message="no opening date")
            continue
        due = opened + timedelta(days=days)
        if a["state"] == "open":
            if today > due:
                add("deadline", alert=a, opened=opened.isoformat(), due=due.isoformat(),
                    days_open=(today - opened).days, days_late=(today - due).days)
            elif (due - today).days < DUE_SOON_DAYS:
                note("due-soon", alert=a, due=due.isoformat(), days_left=(due - today).days)
        elif a["state"] == "dismissed":
            dismissed = to_date(a["dismissed_at"]) or today
            until = parse_expiry(a["dismissed_comment"])
            if until:
                cap = dismissed + timedelta(days=EXCEPTION_MAX_DAYS)
                ends = min(until, cap)
                if until > cap:
                    note("exception-too-long", alert=a, until=until.isoformat(), ends=cap.isoformat())
                if today > ends:
                    add("exception", alert=a, why="expired", ends=ends.isoformat(), days_late=(today - ends).days)
            elif today > due:
                add("exception", alert=a, why="no expiry", due=due.isoformat(), days_late=(today - due).days)
            else:
                note("no-expiry", alert=a, due=due.isoformat())
            by = a.get("dismissed_by")
            if every is not None and by and by not in every and not any("/" in o for o in every):
                note("not-code-owner", alert=a, by=by, no_codeowners=not every)

    for pr in f.get("dependabot_prs") or []:
        since = to_date(pr.get("failing_since"))
        if pr.get("failing") and since and (today - since).days > DEPENDABOT_PR_DAYS:
            add("dependabot-pr", pr=pr, since=since.isoformat(), days_failing=(today - since).days)

    if f.get("default_branch_state") == "red":
        add("red-default", failing=f.get("default_branch_failing") or [],
            since=(to_date(f.get("default_branch_red_since")) or today).isoformat())

    sb = f.get("scheduled_baseline") or {}
    if (sb.get("conclusion") or "") in FAILING:
        add("baseline-red", run=sb)

    for u in f.get("unreadable") or []:
        add("unreadable", field=u["field"], status=u["status"], message=u["message"])


def parse_token_expiry(value):
    """GitHub sends e.g. "2027-03-14 10:00:00 UTC" (fine-grained tokens) or "2027-03-14 10:00:00 +0000"."""
    if not value:
        return None
    m = re.match(r"(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})", value)
    return datetime.fromisoformat(f"{m.group(1)}T{m.group(2)}+00:00") if m else None


# --- Markdown -------------------------------------------------------------------------------------------------

def cell(s):
    return str(s if s is not None else "").replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ").strip()


def code(s, limit=90):
    """A code span: keeps untrusted text (package names such as @types/node, titles) from mentioning anyone."""
    s = str(s or "").replace("`", "'").replace("\n", " ")
    if len(s) > limit:
        s = s[:limit - 1] + "…"
    return "`" + s.replace("|", "\\|") + "`" if s else ""


def link(text, url):
    return f"[{cell(text)}]({url})" if url else cell(text)


def owners_text(owners):
    # Plain names, no @: the weekly report names owners without notifying them on every update.
    if owners is None:
        return "?"
    return ", ".join(owners) if owners else "no CODEOWNERS"


def alert_text(a):
    return link(f"{a['severity']} #{a['number']}", a.get("url"))


def package_text(a):
    eco = f" ({cell(a.get('ecosystem'))})" if a.get("ecosystem") else ""
    ident = a.get("cve") or a.get("ghsa") or ""
    return f"{code(a.get('package'))}{eco}" + (f" {cell(ident)}" if ident else "")


def plural(n, one, many=None):
    return f"{n} {one if n == 1 else (many or one + 's')}"


_SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}


def _sort_key(x):
    a = x.get("alert") or {}
    return (_SEV_RANK.get(a.get("severity"), 9), -(x.get("days_late") or x.get("days_failing") or 0), x["repo"] or "")


def table(header, rows):
    out = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    out += ["| " + " | ".join(r) + " |" for r in rows]
    return out


def finding_rows(kind, items):
    items = sorted(items, key=_sort_key)
    if kind == "deadline":
        return table(["Repository", "Alert", "Package", "Opened", "Due", "Late", "Owners"], [
            [link(x["repo"], x["url"]), alert_text(x["alert"]), package_text(x["alert"]),
             f"{x['opened']} ({x['days_open']} days)", x["due"], plural(x["days_late"], "day"),
             owners_text(x["owners"])] for x in items])
    if kind == "exception":
        rows = []
        for x in items:
            a = x["alert"]
            why = (f"exception ended {x['ends']}" if x["why"] == "expired"
                   else f"dismissed without an expiry; fix-by date was {x['due']}")
            rows.append([link(x["repo"], x["url"]), alert_text(a), package_text(a),
                         f"{(a.get('dismissed_at') or '')[:10]} by {cell(a.get('dismissed_by'))}",
                         f"{why} ({plural(x['days_late'], 'day')} ago)", owners_text(x["owners"])])
        return table(["Repository", "Alert", "Package", "Dismissed", "Why it breaches", "Owners"], rows)
    if kind == "alerts-off":
        return table(["Repository", "Code", "Owners"], [
            [link(x["repo"], x["url"]),
             ", ".join(filter(None, [cell(x.get("language")),
                                     plural(x["manifests"], "dependency manifest") if x.get("manifests") else ""])),
             owners_text(x["owners"])] for x in items])
    if kind == "no-baseline":
        return table(["Repository", "Workflows", "Why", "Owners"], [
            [link(x["repo"], x["url"]), str(x["workflows"]), x["reason"], owners_text(x["owners"])] for x in items])
    if kind == "dependabot-pr":
        return table(["Repository", "Pull request", "Failing since", "Days", "Failing workflows", "Owners"], [
            [link(x["repo"], x["url"]), link(f"#{x['pr']['number']}", x["pr"].get("url")) + " " + code(x["pr"]["title"], 70),
             x["since"], str(x["days_failing"]), cell(", ".join(x["pr"]["failing"])), owners_text(x["owners"])]
            for x in items])
    if kind == "red-default":
        return table(["Repository", "Failing workflows", "Since", "Owners"], [
            [link(x["repo"], x["url"]), cell(", ".join(x["failing"])), x["since"], owners_text(x["owners"])]
            for x in items])
    if kind == "baseline-red":
        return table(["Repository", "Latest scheduled run", "Failed in a row since", "Owners"], [
            [link(x["repo"], x["url"]),
             link(f"{x['run'].get('conclusion')} {(x['run'].get('created_at') or '')[:10]}", x["run"].get("url")),
             f"{(x['run'].get('red_since') or '')[:10]} ({plural(x['run'].get('red_runs') or 0, 'run')})",
             owners_text(x["owners"])] for x in items])
    if kind == "unreadable":
        return table(["Repository", "What", "HTTP status", "Message"], [
            [link(x["repo"], x["url"]), cell(x["field"]), cell(x["status"]), code(x["message"], 120)] for x in items])
    return []


def note_line(n):
    a = n.get("alert") or {}
    where = link(n["repo"], n["url"]) if n.get("repo") else ""
    if n["kind"] == "due-soon":
        return (f"- {where} {alert_text(a)} {package_text(a)}: due {n['due']} "
                f"({'today' if n['days_left'] == 0 else 'in ' + plural(n['days_left'], 'day')}). "
                f"Owners: {owners_text(n['owners'])}.")
    if n["kind"] == "no-expiry":
        return (f"- {where} {alert_text(a)} {package_text(a)}: dismissed as {cell(a.get('dismissed_reason'))} "
                f"without \"until YYYY-MM-DD\"; a breach after {n['due']}.")
    if n["kind"] == "exception-too-long":
        return (f"- {where} {alert_text(a)}: \"until {n['until']}\" is more than {EXCEPTION_MAX_DAYS} days after the "
                f"dismissal; the exception ends {n['ends']}.")
    if n["kind"] == "not-code-owner":
        extra = " (the repository has no CODEOWNERS)" if n.get("no_codeowners") else ""
        return f"- {where} {alert_text(a)}: dismissed by {cell(n['by'])}, not a code owner{extra}."
    if n["kind"] == "no-schedule":
        return f"- {where}: {cell(', '.join(n['callers']))} has no schedule, so advisories published after a merge are not caught."
    return f"- {cell(n.get('text'))}"


def repo_row(f, counts):
    def yn(v):
        return "?" if v is None else "yes" if v else "no"

    alerts = f.get("alerts") or "?"
    if alerts == "off" and f.get("has_code") is False:
        alerts = "off (no code)"
    b = f.get("baseline")
    if not f.get("has_ci") and not (b and b["callers"]):
        base = "–" if f.get("has_ci") is False else "?"
    elif b is None:
        base = "?"
    elif not b["callers"]:
        base = "**no**"
    elif not b["active"]:
        base = "**disabled**"
    else:
        base = "yes (" + ", ".join(sorted({r for c in b["callers"] for r in c["refs"]})) + ")"
    sb = f.get("scheduled_baseline")
    if not sb:
        sched = "–" if not (b and b["callers"]) else "?"
    elif sb.get("conclusion"):
        sched = link(f"{sb['conclusion']} {(sb.get('created_at') or '')[:10]}", sb.get("url"))
        if sb["conclusion"] in FAILING:
            sched = f"**{sched}**"
    else:
        sched = sb.get("note") or "?"
    if f.get("alerts_list") is not None:
        open_ = [a for a in f["alerts_list"] if a["state"] == "open"]
        sev = "/".join(str(sum(1 for a in open_ if a["severity"] == s)) for s in SEVERITIES)
    else:
        sev = "–" if f.get("alerts") == "off" else "?"
    prs = f.get("dependabot_prs")
    pr_text = "?" if prs is None else (f"{counts.get('dependabot-pr', 0)} of {len(prs)}" if prs else "0")
    state = f.get("default_branch_state") or "?"
    if state == "red":
        state = "**red**"
    past = counts.get("deadline", 0) + counts.get("exception", 0)
    return [link(f["name"], f.get("url")), yn(f.get("has_code")), yn(f.get("has_ci")),
            f"**{alerts}**" if alerts == "off" and f.get("has_code") else alerts, base, sched, sev,
            f"**{past}**" if past else "0", pr_text, state, owners_text(owners_of(f))]


def render_markdown(org, now, repos, skipped, findings, notes, fail_on, run_url=None, max_chars=None):
    gated = [x for x in findings if x["kind"] in fail_on]
    reported = [x for x in findings if x["kind"] not in fail_on]
    by_kind = {k: [x for x in findings if x["kind"] == k] for k in GATES}
    rule = f"https://github.com/{org}/.github/blob/main/docs/security-fix-times.md"
    howto = f"https://github.com/{org}/.github/blob/main/docs/security-posture.md"
    lines = [f"# Weekly security posture: {org}", ""]
    lines.append(f"{now.astimezone(timezone.utc).strftime('%Y-%m-%d %H:%M')} UTC. "
                 f"{plural(len(repos), 'active repository', 'active repositories')} checked"
                 f"{f', {len(skipped)} archived skipped' if skipped else ''}. "
                 f"Rule: [fix times]({rule}). How to read this: [security posture]({howto})."
                 + (f" Run: [{run_url.rsplit('/', 1)[-1]}]({run_url})." if run_url else ""))
    lines.append("")
    if gated:
        parts = ", ".join(f"{k} {len(by_kind[k])}" for k in fail_on if by_kind[k])
        lines.append(f"**{plural(len(gated), 'finding')} {'fails' if len(gated) == 1 else 'fail'} this run** ({parts}). "
                     f"{plural(len(reported), 'more finding')} reported only.")
    else:
        lines.append(f"**No finding fails this run.** {plural(len(reported), 'finding')} reported only.")
    lines.append("")
    lines.append("Fails the run: " + (", ".join(f"`{k}`" for k in fail_on) or "nothing") +
                 " (variable `SECURITY_POSTURE_FAIL_ON`).")

    def section(kind, level="###"):
        items = by_kind[kind]
        mark = "fails the run" if kind in fail_on else "reported only"
        lines.extend(["", f"{level} {GATES[kind]}: {len(items)} ({mark})", ""])
        lines.extend(finding_rows(kind, items) if items else ["None."])

    lines.extend(["", "## Breaches"])
    for k in RULE_KINDS:
        section(k)
    lines.extend(["", "## Other findings"])
    for k in OTHER_KINDS:
        section(k)

    lines.extend(["", "## Coming up and notes", ""])
    if notes:
        for kind, title in NOTE_TITLES.items():
            items = [n for n in notes if n["kind"] == kind]
            if items:
                lines.extend([f"**{title}: {len(items)}**", ""])
                lines.extend(note_line(n) for n in sorted(items, key=lambda n: (n.get("due") or "", n["repo"] or "")))
                lines.append("")
    else:
        lines.extend(["None.", ""])

    lines.extend(["## All repositories", "",
                  "Open C/H/M/L: open Dependabot alerts by severity. Past due: open alerts past their fix-by date "
                  "and ended exceptions. Dependabot PRs: failing CI for more than 7 days, of those open.", ""])
    rows = []
    for f in sorted(repos, key=lambda f: f["name"].lower()):
        counts = {}
        for x in findings:
            if x["repo"] == f["name"]:
                counts[x["kind"]] = counts.get(x["kind"], 0) + 1
        rows.append(repo_row(f, counts))
    lines.extend(table(["Repository", "Code", "CI", "Alerts", "Baseline", "Scheduled baseline", "Open C/H/M/L",
                        "Past due", "Dependabot PRs", "Default branch", "Owners"], rows))
    lines.append("")
    md = "\n".join(lines)
    if max_chars and len(md) > max_chars:
        tail = (f"\n\n_Cut at {max_chars} characters. The whole report is the JSON file of "
                f"{('[this run](' + run_url + ')') if run_url else 'this run'}._\n")
        cut = md.rfind("\n", 0, max_chars - len(tail))
        md = md[:cut if cut > 0 else max_chars - len(tail)] + tail
    return md


# --- Main -----------------------------------------------------------------------------------------------------

def parse_args(argv):
    p = argparse.ArgumentParser(description="Weekly security posture report (docs/security-posture.md).")
    p.add_argument("--org", required=True, help="GitHub organisation")
    p.add_argument("--markdown", help="write the Markdown report here")
    p.add_argument("--json", dest="json_path", help="write the JSON report here")
    p.add_argument("--fail-on", default="", help="kinds of finding that fail the run, e.g. 'default,dependabot-pr' "
                                                 f"(default: {','.join(DEFAULT_FAIL_ON)}; also all, none, -kind)")
    p.add_argument("--repo", action="append", default=[], help="only this repository (repeatable)")
    p.add_argument("--run-url", help="link to the workflow run, shown in the report")
    p.add_argument("--max-chars", type=int, default=0, help="cut the Markdown at this many characters (0: no cut)")
    p.add_argument("--workers", type=int, default=4, help="repositories read at once")
    p.add_argument("--max-rps", type=float, default=12.0, help="API requests a second at most")
    p.add_argument("--now", help="ISO time to judge deadlines against (default: now)")
    p.add_argument("--api-url", help="REST API base (default: GITHUB_API_URL or https://api.github.com)")
    return p.parse_args(argv)


def main(argv=None, opener=None, environ=None, sleep=time.sleep):
    args = parse_args(argv)
    env = os.environ if environ is None else environ
    try:
        fail_on = parse_fail_on(args.fail_on)
    except ValueError as e:
        print(f"posture: {e}", file=sys.stderr)
        return 2
    token = env.get("SECURITY_POSTURE_TOKEN") or env.get("GH_TOKEN") or env.get("GITHUB_TOKEN")
    if not token:
        print("posture: no token. Set SECURITY_POSTURE_TOKEN (or GH_TOKEN) to a read-only token "
              "(docs/security-posture.md).", file=sys.stderr)
        return 2
    now = parse_ts(args.now) if args.now else datetime.now(timezone.utc)
    if now is None:
        print(f"posture: --now '{args.now}' is not an ISO time", file=sys.stderr)
        return 2
    started = time.time()
    api = Api(token, base=args.api_url or env.get("GITHUB_API_URL") or API_URL, opener=opener,
              max_rps=args.max_rps, sleep=sleep)
    org = args.org
    listed, failed = api.get_all(f"orgs/{urllib.parse.quote(org, safe='')}/repos", {"type": "all", "sort": "full_name"})
    if listed is None:
        print(f"posture: cannot list the repositories of {org}: HTTP {failed.status} {failed.message}", file=sys.stderr)
        return 2
    skipped = sorted(r["name"] for r in listed if r.get("archived") or r.get("disabled"))
    active = [r for r in listed if not (r.get("archived") or r.get("disabled"))]
    if args.repo:
        active = [r for r in active if r["name"] in set(args.repo)]
    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as ex:
        repos = list(ex.map(lambda r: read_repo_safe(api, org, r), active))

    findings, notes = evaluate(repos, now, api.token_expires)
    gated = [x for x in findings if x["kind"] in fail_on]
    code_ = 1 if gated else 0
    counts = {k: sum(1 for x in findings if x["kind"] == k) for k in GATES}
    gated_parts = ", ".join(f"{k} {counts[k]}" for k in fail_on if counts[k])
    summary = (f"{now.astimezone(timezone.utc).date().isoformat()}: "
               + (f"{plural(len(gated), 'finding')} {'fails' if len(gated) == 1 else 'fail'} the run ({gated_parts})" if gated
                  else "no finding fails the run")
               + f"; {plural(len(findings) - len(gated), 'finding')} reported only."
               + (f" Run: {args.run_url}" if args.run_url else ""))

    md = render_markdown(org, now, repos, skipped, findings, notes, fail_on, args.run_url, args.max_chars or None)
    if args.markdown:
        with open(args.markdown, "w", encoding="utf-8") as fh:
            fh.write(md)
    if args.json_path:
        report = {
            "org": org,
            "generated_at": now.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
            "rule": {"deadline_days": DEADLINE_DAYS, "exception_max_days": EXCEPTION_MAX_DAYS,
                     "dependabot_pr_days": DEPENDABOT_PR_DAYS},
            "fail_on": fail_on,
            "result": {"exit_code": code_, "failing": len(gated), "reported_only": len(findings) - len(gated),
                       "by_kind": counts, "summary": summary},
            "api": {"calls": api.calls, "seconds": round(time.time() - started, 1),
                    "token_expires": api.token_expires, "rate_limit_remaining_min": api.min_remaining},
            "skipped_archived": skipped,
            "findings": findings,
            "notes": notes,
            "repos": repos,
        }
        with open(args.json_path, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=1, default=str)
            fh.write("\n")
    print(summary)
    return code_


if __name__ == "__main__":
    sys.exit(main())
