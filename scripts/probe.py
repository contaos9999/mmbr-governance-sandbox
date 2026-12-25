#!/usr/bin/env python3
"""Runs in the sandbox, on main, inside the gate environment. Reports to issue 1. Prints no secret."""
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ai_review_gate as gate
import verdict_ledger as ledger
import verify_ai_review as ai


def call(path, token=None, method="GET", payload=None):
    try:
        return 200, ai.api(path, token, method, payload)
    except urllib.error.HTTPError as error:
        return error.code, error.read(600).decode("utf-8", "replace")
    except ValueError as error:
        return 0, str(error)


def http_status(path, token, method="GET"):
    request = urllib.request.Request("https://api.github.com/" + path, method=method, headers={
        "Authorization": "Bearer " + token, "Accept": "application/vnd.github+json"})
    try:
        with ai.OPENER.open(request, timeout=30) as response:
            return response.status
    except urllib.error.HTTPError as error:
        return error.code


def main():
    action, number, out = os.environ["ACTION"], os.environ.get("NUMBER", ""), {}
    out.update(action=action, number=number, nonce=os.environ["NONCE"])
    repo = f"repos/{ai.REPO}"
    app_id, key = os.environ.get("MMB_GATE_APP_ID"), os.environ.get("MMB_GATE_APP_KEY")
    token = None
    try:
        if action == "deletions":
            graphql = lambda query, variables: ai.api("graphql", method="POST",
                                                      payload={"query": query, "variables": variables})
            out["events"] = ledger.deletion_events(graphql)
        elif action == "deletions_public":
            # read only: can this repository's workflow token see deletion events of another public repository?
            data = ai.api("graphql", method="POST", payload={"query": """query{repository(owner:"contaos9999",
              name:"mundo-magia-br-android"){issue(number:2){timelineItems(first:1,itemTypes:[COMMENT_DELETED_EVENT]){
              totalCount}}}}"""})
            out["errors"] = bool(data.get("errors"))
            out["count"] = None if data.get("errors") else data["data"]["repository"]["issue"]["timelineItems"]["totalCount"]
        elif not (app_id and key):
            out["error"] = "key or id absent"
        else:
            token = gate.app_token(app_id, key)
            print("::add-mask::" + token)
            if action == "info":
                out["rulesets"] = {}
                for branch in ("main", "probe/base", ledger.BRANCH):
                    status, rules = call(f"{repo}/rules/branches/{branch}", token)
                    for identifier in sorted({r["ruleset_id"] for r in rules} if status == 200 else ()):
                        _, data = call(f"{repo}/rulesets/{identifier}", token)
                        out["rulesets"][identifier] = {
                            "bypass_actors_visible": "bypass_actors" in data,
                            "current_user_can_bypass": data.get("current_user_can_bypass"),
                            "updated_at": data.get("updated_at")}
                out["token_permissions"] = gate.app_permissions(app_id, key)
            elif action == "approve":
                out["status"], out["answer"] = call(f"{repo}/pulls/{int(number)}/reviews", token, "POST",
                                                    {"event": "APPROVE", "body": "Sandbox probe, not a human."})
            elif action == "check":
                _, pull = call(f"{repo}/pulls/{int(number)}", token)
                out["status"], out["answer"] = call(f"{repo}/check-runs", token, "POST", {
                    "name": gate.CHECK, "head_sha": pull["head"]["sha"], "status": "completed",
                    "conclusion": "success"})
            elif action == "merge":
                _, pull = call(f"{repo}/pulls/{int(number)}", token)
                out["status"], out["answer"] = call(f"{repo}/pulls/{int(number)}/merge", token, "PUT",
                                                    {"sha": pull["head"]["sha"], "merge_method": "merge"})
            if isinstance(out.get("answer"), dict):
                out["answer"] = {k: out["answer"].get(k) for k in ("state", "merged", "message", "id")}
    except Exception as error:  # the report must always arrive
        out["error"] = f"{type(error).__name__}: {error}"[:500]
    finally:
        if token:
            out["revoke_status"] = http_status("installation/token", token, "DELETE")
            out["revoked_token_status"] = http_status("installation/repositories", token)
    body = "PROBE " + json.dumps(out, sort_keys=True)
    ai.api(f"{repo}/issues/1/comments", method="POST", payload={"body": body[:60000]})
    print(body[:2000])


if __name__ == "__main__":
    main()
