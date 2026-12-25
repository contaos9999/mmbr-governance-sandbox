#!/usr/bin/env python3
"""Criticality and CI evidence computed from GitHub data, never from reviewer or implementer text."""
import hashlib
import json
import re
from urllib.parse import quote

from verify_ai_review import REPO, require

ACTIONS_APP_ID = 15368


def tree(get, sha):
    data = get(f"repos/{REPO}/git/trees/{sha}?recursive=1")
    require(data.get("truncated") is False, "Truncated tree cannot be classified")
    return {e["path"]: (e["mode"], e["sha"]) for e in data["tree"] if e["type"] != "tree"}


def changed(before, after):
    """Renames appear as one removed and one added path; mode changes count."""
    return {path: (before.get(path), after.get(path))
            for path in set(before) | set(after) if before.get(path) != after.get(path)}


def classify(policy, delta):
    """(tier, paths). Sensitive or unmatched is governance; app code is security; the rest ordinary."""
    ordinary = [re.compile(p) for p in policy["ordinary_paths"]]
    security = [re.compile(p) for p in policy["security_paths"]]
    sensitive = re.compile(policy["sensitive_name"])
    ranks = ("ordinary", "security", "governance")
    worst, paths = 0, []
    for path, sides in delta.items():
        if any(side and side[0] != "100644" for side in sides) or sensitive.search(path):
            rank = 2
        elif any(p.fullmatch(path) for p in ordinary):
            rank = 0
        else:
            rank = 1 if any(p.fullmatch(path) for p in security) else 2
        worst = max(worst, rank)
        if rank:
            paths.append(path)
    return ranks[worst], sorted(paths)


def listing(get, path):
    """A plain array endpoint, read completely or not at all."""
    rows = []
    for page in range(1, 51):
        part = get(f"{path}{'&' if '?' in path else '?'}per_page=100&page={page}")
        rows += part
        if len(part) < 100:
            return rows
    raise ValueError("Too many results to inspect")


def counted(get, path, field):
    """An endpoint with total_count: duplicates or gaps between pages refuse."""
    rows, total = [], None
    for page in range(1, 11):
        data = get(f"{path}{'&' if '?' in path else '?'}per_page=100&page={page}")
        rows += data[field]
        total = data["total_count"]
        if len(data[field]) < 100:
            break
    else:
        raise ValueError("Too many results to inspect")
    require(len(rows) == total and len({r["id"] for r in rows}) == total, "Incomplete or duplicated results")
    return rows


def one_clean_pull(get, pull):
    """A run for another base executes another branch's workflow file but reports the same commit."""
    owner, branch = REPO.split("/")[0], pull["head"]["ref"]
    others = listing(get, f"repos/{REPO}/pulls?state=all&head={owner}:{quote(branch, safe='')}")
    require([p["number"] for p in others] == [pull["number"]], "Head branch was used by another pull request")
    events = listing(get, f"repos/{REPO}/issues/{pull['number']}/timeline")
    require(not any(str(e.get("event")).startswith(("base_ref", "automatic_base_change")) for e in events),
            "Base of the pull request was changed")


def jobs_of(get, run, expected):
    """Every expected job of one run, with its essential steps really executed."""
    jobs = counted(get, f"repos/{REPO}/actions/runs/{run['id']}/jobs?filter=latest", "jobs")
    require(run["status"] == "completed", "Unfinished run")
    for job in jobs:
        require(job["conclusion"] in ("success", "skipped"), f"Not successful: {job['name']} {job['conclusion']}")
    result = {}
    for name, rule in expected.items():
        found = [j for j in jobs if j["name"] == name]
        require(len(found) == 1, f"Missing or repeated job: {name}")
        require(found[0]["conclusion"] == "success", f"Job did not execute: {name}")
        for step in rule["steps"]:
            outcomes = [s["conclusion"] for s in found[0].get("steps") or [] if s["name"] == step]
            require(outcomes == ["success"], f"Essential step did not execute: {name} / {step}")
        result[name] = found[0]["id"]
    return result


def artifacts_of(get, run, expected):
    found = {}
    for a in counted(get, f"repos/{REPO}/actions/runs/{run['id']}/artifacts", "artifacts"):
        require(a["name"] not in found, "Repeated artifact name")
        found[a["name"]] = a
    result = []
    for name in sorted(n for rule in expected.values() for n in rule["artifacts"]):
        require(name in found, f"Missing artifact: {name}")
        a = found[name]
        require(not a["expired"] and str(a.get("digest", "")).startswith("sha256:"),
                "Artifact expired or without digest")
        result.append([name, a["digest"]])
    return result


def record(run, jobs, artifacts):
    return {"run_id": run["id"], "attempt": run["run_attempt"], "event": run["event"],
            "head_sha": run["head_sha"], "jobs": jobs, "artifacts": artifacts}


def execution_evidence(get, policy, pull, base_files):
    """Tests run by the gate's own workflow, whose definition at the run equals the one on main."""
    rule = policy["execution"]
    path, commit = rule["workflow"], pull["head"]["sha"]
    require(path in base_files, "Evidence workflow absent")
    name = path.rsplit("/", 1)[1]
    since = pull["created_at"][:10]
    runs = counted(get, f"repos/{REPO}/actions/workflows/{name}/runs?event=workflow_dispatch&created=%3E%3D{since}",
                   "workflow_runs")
    trusted, found = {}, []
    for run in sorted(runs, key=lambda r: r["id"], reverse=True):
        if (run["display_title"] != f"gate-tests {commit}" or run["path"] != path or run["head_branch"] == "main"
                or (run.get("head_repository") or {}).get("full_name") != REPO):
            continue
        if run["head_sha"] not in trusted:
            trusted[run["head_sha"]] = tree(get, run["head_sha"]).get(path) == base_files[path]
        if trusted[run["head_sha"]]:
            found.append(run)
    require(found, "No trusted test run for this commit")
    # every trusted run of this commit must have passed: a later failure is not hidden by rerunning elsewhere
    for run in found:
        require(run["status"] == "completed", "Unfinished run")
        require(run["conclusion"] == "success", "A test run of this commit did not succeed")
    newest = found[0]
    return record(newest, jobs_of(get, newest, rule["jobs"]), artifacts_of(get, newest, rule["jobs"]))


def material_evidence(get, policy, pull, base_files, head_files):
    """The signed private media receipt, checked by the pull request run of the material workflow."""
    rule = policy["material"]
    path, commit = rule["workflow"], pull["head"]["sha"]
    require(path in base_files and path in head_files, "Material workflow absent")
    runs = counted(get, f"repos/{REPO}/actions/runs?head_sha={commit}&event=pull_request", "workflow_runs")
    runs = [r for r in runs if r["path"] == path]
    require(runs, "No material run for this commit")
    run = max(runs, key=lambda r: r["id"])
    require(run["head_sha"] == commit and run["event"] == "pull_request", "Run belongs to another object")
    require(run["head_branch"] == pull["head"]["ref"], "Run belongs to another branch")
    require((run.get("head_repository") or {}).get("full_name") == REPO, "Run belongs to another repository")
    linked = run.get("pull_requests") or []
    require(linked and all(p["number"] == pull["number"] and p["base"]["ref"] == "main" for p in linked),
            "Run belongs to another pull request")
    return dict(record(run, jobs_of(get, run, rule["jobs"]), artifacts_of(get, run, rule["jobs"])),
                workflow_changed=base_files[path] != head_files[path])


def is_material(policy, delta):
    """Material unless every changed path provably stays out of the application package."""
    outside = [re.compile(p) for p in policy["nonmaterial_paths"]]
    return any(not any(p.fullmatch(path) for p in outside) for path in delta)


def ci_manifest(get, policy, pull, base_files, head_files, delta):
    one_clean_pull(get, pull)
    material = is_material(policy, delta)
    return {"commit": pull["head"]["sha"], "material": material,
            "execution": execution_evidence(get, policy, pull, base_files),
            "receipt": material_evidence(get, policy, pull, base_files, head_files) if material else None}


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
