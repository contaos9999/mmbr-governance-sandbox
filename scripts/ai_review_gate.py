#!/usr/bin/env python3
"""The only admission path into main: records verdicts, revalidates everything, then merges.

Runs from the default branch only and never executes pull request content. A published
check is a signal; the decision is taken again here at the moment of integration.
Without the application key, or while the policy says inactive, nothing is written.
"""
import argparse
import base64
import hashlib
import json
import os
import subprocess
import tempfile
import time
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
import governance_evidence as evidence
import verdict_ledger as ledger
import verify_ai_review as ai

CHECK = "mmbr/ai-review"
POLICY = ".github/mmbr-governance-policy.json"


def acknowledged(comments, subject, owner_pem, anchor):
    """The owner can clear one unexplained event with an offline signature, without any merge."""
    try:
        return ai.verify_signoff(comments, ai.REPO, subject, "none", "none", "acknowledge", owner_pem, anchor)
    except ValueError:
        return False


def unexplained(entries, comments, deletions, baseline, owner_pem, anchor):
    """Nothing the owner account wrote may be erased or rewritten without a specific acknowledgement.

    GitHub does not say which comment a deletion event removed, so deletions are never matched by
    count: each one needs the owner's signature over that event.
    """
    since = ai.stamp(baseline)
    originals = {e["id"] for e in entries if e["action"] != "deleted" and e["created_at"] == e["updated_at"]}
    for comment in comments:
        if (ledger.relevant(comment) and comment["created_at"] != comment["updated_at"]
                and ai.stamp(comment["updated_at"]) >= since and comment["id"] not in originals):
            subject = f"comment-{comment['id']}-{comment['updated_at']}"
            ai.require(acknowledged(comments, subject, owner_pem, anchor),
                       f"The original of an edited comment was never recorded: {subject}")
    pending = sorted({identifier for identifier, when in deletions if ai.stamp(when) >= since
                      and not acknowledged(comments, f"deletion-{identifier}", owner_pem, anchor)})
    ai.require(not pending, f"Unacknowledged comment deletion: {', '.join(pending)}")


def all_comments(get):
    """Every comment, confirmed against the issue's own counter: pages can shift while being read."""
    for _ in range(3):
        issue = get(f"repos/{ai.REPO}/issues/{ai.ISSUE}")
        ai.require(issue.get("locked") is True, "The governance issue is open to outsiders")
        comments = ai.fetch_comments(ai.REPO, get)
        if len(comments) == issue["comments"] and len({c["id"] for c in comments}) == len(comments):
            return comments
    raise ValueError("Incomplete comment list")


def key_is_confined(get):
    """The application key must be reachable only by workflows running on main."""
    base = f"repos/{ai.REPO}/environments/ai-review-gate"
    ai.require(get(base).get("deployment_branch_policy") == {"protected_branches": False,
                                                            "custom_branch_policies": True},
               "The gate environment accepts other branches")
    policies = get(f"{base}/deployment-branch-policies?per_page=100")
    ai.require([(p["name"], p.get("type", "branch")) for p in policies["branch_policies"]] == [("main", "branch")],
               "The gate environment accepts other branches")
    secrets = get(f"repos/{ai.REPO}/actions/secrets?per_page=100")
    ai.require(secrets["total_count"] == len(secrets["secrets"]), "Too many secrets to inspect")
    ai.require("MMB_GATE_APP_KEY" not in [x["name"] for x in secrets["secrets"]],
               "The application key is also a repository secret")


def protections(get, get_ruleset, app_id, owner=False):
    """Every ruleset in force on main and on the ledger. Returns the digest of what both sides can see.

    GitHub shows bypass actors only to who may edit the ruleset, and the gate must not be able to.
    So the owner (owner=True) checks the actors with an administrator credential and signs the digest;
    the gate requires that signature over what it reads, including the last change time.
    """
    gate_only = [{"actor_id": app_id, "actor_type": "Integration", "bypass_mode": "always"}]
    ai.require(type(app_id) is int and app_id > 0 and app_id != 15368, "Not a gate application")
    snapshot = []

    def effective(branch):
        identifiers = sorted({r["ruleset_id"] for r in
                              evidence.listing(get, f"repos/{ai.REPO}/rules/branches/{branch}")})
        for identifier in identifiers:
            data = get_ruleset(f"repos/{ai.REPO}/rulesets/{identifier}")
            ai.require(data.get("enforcement") == "active", f"Ruleset {identifier} is not enforced")
            names = (data.get("conditions") or {}).get("ref_name") or {}
            allowed = [[f"refs/heads/{branch}"]] + ([["~DEFAULT_BRANCH"]] if branch == "main" else [])
            ai.require(names.get("include") in allowed and names.get("exclude") == [],
                       f"Ruleset {identifier} has another scope")
            ai.require(data.get("updated_at"), f"Ruleset {identifier} has no change time")
            snapshot.append({k: data.get(k) for k in ("id", "target", "enforcement", "conditions", "rules",
                                                      "updated_at")})
            yield data

    def split(branch):
        """Restrictions bypassed only by the gate, and everything else bypassed by nobody."""
        restricting, others = [], []
        for data in effective(branch):
            kinds = [r["type"] for r in data["rules"]]
            restriction = "update" in kinds
            expected = gate_only if restriction else []
            error = (f"An actor other than the gate can update {branch}" if restriction
                     else f"A protection of {branch} can be bypassed")
            if owner:
                ai.require(data.get("bypass_actors") == expected, error)
            else:
                ai.require(data.get("current_user_can_bypass") == ("always" if restriction else "never"), error)
            if restriction:
                ai.require(kinds == ["update"], error)
                restricting.append(data)
            else:
                others += data["rules"]
        ai.require(restricting, f"{branch} is not restricted to the gate")
        ai.require({"deletion", "non_fast_forward"} <= {r["type"] for r in others},
                   f"{branch} can be deleted or rewritten")
        return others

    checks = [r["parameters"] for r in split("main") if r["type"] == "required_status_checks"]
    strict = [c for c in checks if c.get("strict_required_status_checks_policy") is True]
    ai.require(strict, "main does not require an up to date head")
    ai.require(any({"context": CHECK, "integration_id": app_id} in c["required_status_checks"] for c in strict),
               "The gate check is not pinned to the gate application")
    split(ledger.BRANCH)
    return evidence.digest({"app": app_id, "rulesets": snapshot})


def attested(comments, digest, owner_pem, anchor):
    """The owner signed exactly this state of the rulesets."""
    ai.verify_signoff(comments, ai.REPO, digest, "none", "none", "rulesets", owner_pem, anchor)


def open_pull(get, number):
    pull = get(f"repos/{ai.REPO}/pulls/{number}")
    ai.require(pull["state"] == "open" and not pull["draft"], "Pull request is not open and ready")
    ai.require(pull["base"]["ref"] == "main", "Base is not main")
    ai.require((pull["head"].get("repo") or {}).get("full_name") == ai.REPO, "Head from another repository")
    return pull


def expected_bindings(get, number, policy_bytes, verifier=None):
    """Recomputes the exact object under review from GitHub and the trusted checkout."""
    policy = json.loads(policy_bytes)
    pull = open_pull(get, number)
    commit = pull["head"]["sha"]
    base = get(f"repos/{ai.REPO}/git/ref/heads/main")["object"]["sha"]
    compare = get(f"repos/{ai.REPO}/compare/{base}...{commit}")
    ai.require(compare["behind_by"] == 0 and compare["ahead_by"] > 0, "Head is not up to date with main")
    head_tree = get(f"repos/{ai.REPO}/git/commits/{commit}")["tree"]["sha"]
    base_files, head_files = evidence.tree(get, base), evidence.tree(get, commit)
    delta = evidence.changed(base_files, head_files)
    tier = evidence.classify(policy, delta)[0]
    manifest = evidence.ci_manifest(get, policy, pull, base_files, head_files, delta)
    common = {"scope": "code", "repo": ai.REPO, "pr": str(number), "commit": commit, "tree": head_tree,
              "base": base, "candidate": "none", "candidate_tree": "none", "lock_sha256": "none",
              "evidence_sha256": evidence.digest(manifest),
              "policy_sha256": hashlib.sha256(policy_bytes).hexdigest(),
              "verifier_sha256": verifier or ai.verifier_digest()}
    roles = ("primary",) if tier == "ordinary" else ai.ROLES
    return [dict(common, role=role) for role in roles], tier, manifest


def evaluate(get, number, policy_bytes, history, owner_pem, anchor, now=None, verifier=None):
    """Raises unless this pull request may be integrated right now.

    history() is called after the slow CI queries, so verdicts and refusals are the freshest read.
    """
    policy = json.loads(policy_bytes)
    bindings, tier, manifest = expected_bindings(get, number, policy_bytes, verifier)
    entries, comments = history()
    ai.require(policy["ledger_anchor"], "Ledger has no anchor")
    ledger.verify_chain(entries, policy["ledger_anchor"])
    lifetime = min(policy["lifetime_seconds"], ai.LIFETIME)
    for binding in bindings:
        found = [c["id"] for c in comments if ai.from_reviewer(c)
                 and (ai.parse(c.get("body")) or (None,))[0] == binding]
        ai.require(found, f"No {binding['role']} verdict")
        ai.require(any(e["id"] == max(found) and e["action"] == "created" for e in entries),
                   "Verdict was never recorded in the ledger")
        ai.verify(comments, max(found), binding, now, history=entries, lifetime=lifetime)
    first = bindings[0]
    if (manifest["receipt"] or {}).get("workflow_changed"):
        # the pull request ran its own version of the receipt check: the owner must have read it
        ai.verify_signoff(comments, ai.REPO, first["commit"], first["tree"], first["base"],
                          "material-workflow", owner_pem, anchor)
    if tier == "governance":
        ai.verify_signoff(comments, ai.REPO, first["commit"], first["tree"], first["base"],
                          "governance", owner_pem, anchor)
    return first


def integrate(get, write, graphql, get_as_gate, number, policy_bytes, owner_pem, anchor, app_id, now=None,
              verifier=None):
    """Evaluate twice, publish, evaluate a last time, then merge guarded by the head sha.

    Base is guarded by GitHub itself: a ruleset without bypass requires an up to date branch.
    """
    policy = json.loads(policy_bytes)
    ai.require(policy["active"] is True, "Governance is not active")

    def history():
        live = all_comments(get)
        attested(live, protections(get, get_as_gate, app_id), owner_pem, anchor)
        ledger.store(get, write, [ledger.record(c, "created") for c in live
                                  if ledger.relevant(c) and c["created_at"] == c["updated_at"]])
        entries = ledger.verify_history(get)
        unexplained(entries, live, ledger.deletion_events(graphql), policy["baseline"], owner_pem, anchor)
        return entries, live

    def once():
        return evaluate(get, number, policy_bytes, history, owner_pem, anchor, now, verifier)

    first = once()
    ai.require(once() == first, "State changed during integration")

    def publish(conclusion, summary):
        write(f"repos/{ai.REPO}/check-runs", method="POST", payload={
            "name": CHECK, "head_sha": first["commit"], "status": "completed", "conclusion": conclusion,
            "output": {"title": CHECK, "summary": summary}})

    try:
        publish("success", "AI technical review; not a human approval")
        ai.require(once() == first, "State changed during integration")
        return write(f"repos/{ai.REPO}/pulls/{number}/merge", method="PUT",
                     payload={"sha": first["commit"], "merge_method": "merge"})
    except Exception:
        publish("failure", "Integration refused")
        raise


def app_token(app_id, key_pem, api=ai.api):
    encode = lambda raw: base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
    now = int(time.time())
    unsigned = ".".join(encode(json.dumps(part).encode()) for part in
                        ({"alg": "RS256", "typ": "JWT"}, {"iat": now - 30, "exp": now + 300, "iss": app_id}))
    with tempfile.TemporaryDirectory() as folder:
        key = Path(folder) / "key"
        key.touch(mode=0o600)
        key.write_text(key_pem)
        signature = subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(key)], input=unsigned.encode(),
                                   capture_output=True, check=True).stdout
    jwt = unsigned + "." + encode(signature)
    installation = api(f"repos/{ai.REPO}/installation", jwt)["id"]
    return api(f"app/installations/{installation}/access_tokens", jwt, "POST", {
        "repositories": [ai.REPO.split("/")[1]],
        "permissions": {"checks": "write", "contents": "write", "pull_requests": "write",
                        "workflows": "write"}})["token"]


def app_permissions(app_id, key_pem):
    """Sandbox only: what the gate token really carries. The token is revoked at once."""
    seen = {}

    def api(path, token=None, method="GET", payload=None):
        data = ai.api(path, token, method, payload)
        if method == "POST":
            seen.update(data["permissions"])
        return data

    ai.api("installation/token", app_token(app_id, key_pem, api), "DELETE")
    return seen


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("genesis", "rulesets", "record", "show", "integrate"))
    parser.add_argument("--pr", type=int)
    parser.add_argument("--app", type=int, help="gate application id, for rulesets")
    args = parser.parse_args()
    policy_bytes = (Path(__file__).resolve().parents[1] / POLICY).read_bytes()
    if args.mode == "genesis":
        print(json.dumps(ledger.genesis(json.loads(policy_bytes)["baseline"]), sort_keys=True))
        return
    if args.mode == "rulesets":
        # run by the owner, offline key at hand, with an administrator credential in GH_TOKEN
        key_is_confined(ai.api)
        digest = protections(ai.api, ai.api, args.app, owner=True)
        print(f"{ai.SIGNOFF}\nrepo={ai.REPO}\ncommit={digest}\ntree=none\nbase=none\npurpose=rulesets")
        return
    if args.mode == "show":
        bindings, tier, manifest = expected_bindings(ai.api, args.pr, policy_bytes)
        print(json.dumps({"tier": tier, "evidence": manifest}, indent=2, sort_keys=True))
        for binding in bindings:
            print("\n" + ai.header(binding))
        return
    app_id, key = os.environ.get("MMB_GATE_APP_ID"), os.environ.get("MMB_GATE_APP_KEY")
    if not (app_id and key):
        print("MMBR_AI_GATE_SHADOW_MODE: nothing written")
        return
    token = app_token(app_id, key)
    print("::add-mask::" + token)
    get = lambda path: ai.api(path)
    write = lambda path, method, payload: ai.api(path, token, method, payload)
    try:
        if args.mode == "record":
            event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())
            records = ledger.event_records(event) if "comment" in event else []
            records += [ledger.record(c, "created") for c in ai.fetch_comments(ai.REPO, get)
                        if ledger.relevant(c) and c["created_at"] == c["updated_at"]]
            print("MMBR_LEDGER_ENTRIES", len(ledger.store(get, write, records)))
        else:
            graphql = lambda query, variables: ai.api("graphql", method="POST",
                                                      payload={"query": query, "variables": variables})
            as_gate = lambda path: ai.api(path, token)
            result = integrate(get, write, graphql, as_gate, args.pr, policy_bytes,
                               os.environ.get("MMB_PRIVATE_MEDIA_PRODUCER_PEM", "").encode(),
                               os.environ["MMB_OWNER_KEY_SHA256"], int(app_id))
            print("MMBR_INTEGRATED", result.get("sha"))
    finally:
        ai.api("installation/token", token, "DELETE")


if __name__ == "__main__":
    main()
