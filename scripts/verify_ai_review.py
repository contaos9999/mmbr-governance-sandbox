#!/usr/bin/env python3
"""Verdict format and admission rules for AI technical reviews.

The GitHub field performed_via_github_app proves which application published a comment.
It does not prove intellectual independence, which session wrote it, or that the reviewer
read anything. A verdict is a software review: not a human approval, and it authorizes
nothing by itself. Test results come from governance_evidence, never from verdict text.
"""
import base64
import hashlib
import json
import os
import re
import subprocess
import tempfile
import time
import urllib.request
from datetime import datetime
from pathlib import Path

HEADER = "MMBR_AI_REVIEW_V2"
SIGNOFF = "MMBR_GOVERNANCE_SIGNOFF_V2"
REVOKE = "MMBR_REVOKE_V1"
REPO = "contaos9999/mmbr-governance-sandbox"  # sandbox copy
ISSUE = 2
OWNER_ID = 351214136
REVIEWER_APP_ID = 1144995  # chatgpt-codex-connector, owner openai
IMPLEMENTER_APP_ID = 1236702  # claude, owner anthropics
BINDING = ("scope", "repo", "pr", "commit", "tree", "base", "candidate", "candidate_tree",
           "lock_sha256", "evidence_sha256", "policy_sha256", "verifier_sha256", "role")
SCOPES = ("code", "validation", "capture", "certify", "equivalence")
ROLES = ("primary", "security")
LIFETIME = 3 * 24 * 3600
MAX_BODY = 32768
PLACEHOLDER = re.compile(r"\[(descrever|informar|APPROVE|ACCEPT|preencher)|PREENCHER", re.I)
TRUSTED_MODULES = ("verify_ai_review.py", "verdict_ledger.py", "governance_evidence.py", "ai_review_gate.py")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def verifier_digest(folder=None):
    folder = Path(folder or Path(__file__).resolve().parent)
    digest = hashlib.sha256()
    for name in TRUSTED_MODULES:
        path = folder / name
        if path.exists():
            digest.update(name.encode() + b"\0" + hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def header(binding, decision="APPROVE"):
    require(set(binding) == set(BINDING), "Binding fields")
    require(binding["scope"] in SCOPES and binding["role"] in ROLES, "Unknown scope or role")
    require(decision in ("APPROVE", "REJECT", "REVOKE"), "Unknown decision")
    require(all(isinstance(v, str) and re.fullmatch(r"[A-Za-z0-9_./-]+", v) for v in binding.values()),
            "Binding value")
    lines = [HEADER] + [f"{name}={binding[name]}" for name in BINDING]
    return "\n".join(lines + ["implementer=claude", "reviewer=chatgpt", f"decision={decision}"])


def normal(body):
    return body.replace("\r\n", "\n") if isinstance(body, str) else ""


def parse(body):
    """(binding, decision, notes) for an exactly formed verdict, otherwise None."""
    body = normal(body)
    if len(body) > MAX_BODY or not body.startswith(HEADER + "\n"):
        return None
    head, _, notes = body.partition("\n\n")
    values = {name: value for name, _, value in (line.partition("=") for line in head.split("\n")[1:])}
    try:
        binding = {name: values[name] for name in BINDING}
        if head != header(binding, values["decision"]):
            return None
    except (KeyError, ValueError):
        return None
    return binding, values["decision"], notes


def from_reviewer(comment, repo=REPO):
    return ((comment.get("performed_via_github_app") or {}).get("id") == REVIEWER_APP_ID
            and (comment.get("user") or {}).get("id") == OWNER_ID
            and comment.get("issue_url") == f"https://api.github.com/repos/{repo}/issues/{ISSUE}")


def refuses(comment, commit, tree):
    """Lenient on purpose: anything that looks like a refusal of this object refuses it."""
    body = normal(comment.get("body"))
    owner = (comment.get("user") or {}).get("id") == OWNER_ID
    names = re.compile(rf"(?m)^\s*(commit|tree)\s*=\s*({re.escape(commit)}|{re.escape(tree)})\s*$")
    if owner and body.lstrip().startswith(REVOKE) and names.search(body):
        return True
    if not (from_reviewer(comment) and body.lstrip().startswith("MMBR_AI_REVIEW") and names.search(body)):
        return False
    return bool(re.search(r"(?im)^\s*decision\s*=\s*(REJECT|REVOKE)|^\s*-\s*blocking\s*:", body))


def stamp(text):
    return int(datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp())


def verify(comments, comment_id, binding, now=None, history=(), lifetime=LIFETIME):
    """The chosen live comment approves exactly this binding and nothing ever refused it.

    history holds every recorded version of past comments, including deleted and edited ones.
    """
    expected = header(binding)
    chosen = [c for c in comments if c.get("id") == comment_id]
    require(len(chosen) == 1, "Verdict not found")
    comment = chosen[0]
    require(from_reviewer(comment), "Not published by the reviewer application")
    require(comment.get("created_at") == comment.get("updated_at"), "Edited verdict")
    parsed = parse(comment.get("body"))
    require(parsed, "Malformed verdict")
    got, decision, notes = parsed
    require(got == binding, "Verdict belongs to another scope")
    require(decision == "APPROVE", "Not approved")
    require(normal(comment["body"]).startswith(expected + "\n\n"), "Unexpected text in the header")
    require("checks:\n- " in notes and "findings:\n- " in notes and not PLACEHOLDER.search(notes),
            "Review text is empty or still the template")
    require(not re.search(r"(?m)^\s*-\s*blocking\s*:", notes), "Blocking finding")
    now = int(time.time()) if now is None else now
    require(0 <= now - stamp(comment["created_at"]) <= lifetime, "Expired or future verdict")
    for other in list(history) + list(comments):
        require(not refuses(other, binding["commit"], binding["tree"]), "This object was rejected or revoked")
        if other.get("id") == comment_id:
            require(normal(other.get("body")) == normal(comment["body"]), "Verdict history differs")
    return True


def verify_signoff(comments, repo, commit, tree, base, purpose, public_pem, anchor_sha256):
    """The owner's offline Ed25519 signature over one exact object. Who posts it is irrelevant."""
    message = f"{SIGNOFF}\nrepo={repo}\ncommit={commit}\ntree={tree}\nbase={base}\npurpose={purpose}"
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        (root / "key").write_bytes(public_pem)
        (root / "msg").write_bytes(message.encode("ascii"))
        der = subprocess.run(["openssl", "pkey", "-pubin", "-in", str(root / "key"), "-outform", "DER"],
                             capture_output=True)
        require(der.returncode == 0 and hashlib.sha256(der.stdout).hexdigest() == anchor_sha256,
                "Untrusted owner key")
        prefix = message + "\nsignature="
        for comment in comments:
            text = normal(comment.get("body")).strip()
            if not text.startswith(prefix):
                continue
            try:
                raw = base64.b64decode(text[len(prefix):], validate=True)
            except ValueError:
                continue
            (root / "sig").write_bytes(raw)
            if not subprocess.run(["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey",
                                   str(root / "key"), "-in", str(root / "msg"), "-sigfile",
                                   str(root / "sig")], capture_output=True).returncode:
                return True
    raise ValueError("Owner signature absent or invalid")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None  # a redirect would carry the token to another address


OPENER = urllib.request.build_opener(NoRedirect)


def api(path, token=None, method="GET", payload=None):
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    token = token or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = "Bearer " + token
    data = None if payload is None else json.dumps(payload).encode()
    request = urllib.request.Request("https://api.github.com/" + path, headers=headers, data=data, method=method)
    with OPENER.open(request, timeout=30) as response:
        raw = response.read(64 * 1048576 + 1)
    require(len(raw) <= 64 * 1048576, "Oversized response")  # the ledger and a page of huge comments fit
    return json.loads(raw) if raw else {}


def fetch_comments(repo=REPO, get=api):
    comments = []
    for page in range(1, 201):
        rows = get(f"repos/{repo}/issues/{ISSUE}/comments?per_page=100&page={page}")
        comments += rows
        if len(rows) < 100:
            return comments
    raise ValueError("Too many comments to search for refusals")
