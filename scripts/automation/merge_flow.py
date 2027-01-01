#!/usr/bin/env python3
"""The trusted merge flow: verify, approve, merge, bump, dispatch, verify.

Runs only trusted main logic (the workflow checks out nothing from the PR).
Every mutating step is bound to a SHA read immediately before it, and every
step stops on drift or upstream refusal. Cargo merges advance the package
patch version exactly once through a temporary version-bump pull request;
Actions-only merges end at the merge.

Interruption recovery uses durable markers on GitHub itself: the bump branch
name and the bump pull request are deterministic functions of the dependency
merge commit, so a rerun resumes instead of duplicating.
"""

from __future__ import annotations

import re
import time

import eligibility
from github_api import ApiError, GitHubApi

CARGO_TOML_VERSION = re.compile(r'^(?P<prefix>version\s*=\s*")(?P<version>\d+\.\d+\.\d+)(?P<suffix>")', re.MULTILINE)
LOCK_OWN_VERSION = re.compile(r'(?P<block>\[\[package\]\]\nname\s*=\s*"[^"]+"\nversion\s*=\s*")(?P<version>\d+\.\d+\.\d+)(")')

REQUIRED_JOBS = ["checks", "windows-tests", "windows-build", "macos-build"]


class FlowError(Exception):
    """The flow stopped; the message states the blocker."""


def bump_branch_for(merge_sha: str) -> str:
    return f"automation/version-bump-{merge_sha[:12]}"


def find_open_pr_by_head(api: GitHubApi, head_branch: str) -> int | None:
    owner, _, _ = api.repo.partition("/")
    for pr in api.get(f"/pulls?head={owner}:{head_branch}&state=open"):
        if (pr.get("head") or {}).get("ref") == head_branch and pr.get("state") == "open":
            return pr["number"]
    return None


def _ensure_branch(api: GitHubApi, branch: str, merge_sha: str) -> None:
    """Create the temp bump branch, rebuilding any interrupted leftover.

    Only a confirmed already-exists conflict (the durable marker of a
    previous attempt) may trigger the delete-and-recreate; any other 422
    stops the flow rather than deleting an unknown ref.
    """
    try:
        api.post("/git/refs", {"ref": f"refs/heads/{branch}", "sha": merge_sha})
    except ApiError as error:
        if error.status != 422 or "already exists" not in error.message:
            raise
        api.delete(f"/git/refs/heads/{branch}")
        api.post("/git/refs", {"ref": f"refs/heads/{branch}", "sha": merge_sha})


def bump_version(version: str) -> str:
    major, minor, patch = (int(part) for part in version.split("."))
    return f"{major}.{minor}.{patch + 1}"


def bump_payloads(toml: str, lock: str) -> tuple[str, str, str]:
    """Version-only bump of the package's own manifest and lock entries."""
    match = CARGO_TOML_VERSION.search(toml)
    if match is None:
        raise FlowError("could not locate the package version in Cargo.toml")
    old_version = match.group("version")
    new_version = bump_version(old_version)
    new_toml = CARGO_TOML_VERSION.sub(lambda m: f"{m.group('prefix')}{new_version}{m.group('suffix')}", toml, count=1)
    name_match = re.search(r'^name\s*=\s*"([^"]+)"', toml, re.MULTILINE)
    if name_match is None:
        raise FlowError("could not locate the package name in Cargo.toml")
    package = name_match.group(1)
    own_block = re.compile(
        r'(\[\[package\]\]\nname\s*=\s*"' + re.escape(package) + r'"\nversion\s*=\s*")(\d+\.\d+\.\d+)(")'
    )
    new_lock, count = own_block.subn(
        lambda m: f"{m.group(1)}{new_version}{m.group(3)}", lock
    )
    # Exactly the package's own block may move.
    if count != 1:
        raise FlowError(f"Cargo.lock version substitution touched {count} blocks, expected 1")
    return new_toml, new_lock, new_version


def wait_for_checks(api: GitHubApi, sha: str, *, attempts: int = 60, delay_seconds: float = 10.0) -> None:
    """Poll until every required check run on sha is green, or stop.

    Pending (missing or queued/in-progress) runs keep the wait bounded;
    a completed non-success conclusion fails immediately, and the whole
    wait gives up after `attempts` polls.
    """
    missing: list[str] = []
    for _ in range(attempts):
        runs = api.get(f"/commits/{sha}/check-runs")
        by_name = {run["name"]: run for run in runs.get("check_runs", [])}
        missing = [job for job in REQUIRED_JOBS if job not in by_name]
        pending = [
            f"{job}={by_name[job].get('status')!r}"
            for job in REQUIRED_JOBS
            if job in by_name and by_name[job].get("status") != "completed"
        ]
        if not missing and not pending:
            bad = [
                f"{job}={by_name[job].get('conclusion')!r}"
                for job in REQUIRED_JOBS
                if by_name[job].get("conclusion") != "success"
            ]
            if not bad:
                return
            raise FlowError(f"checks not green on {sha}: {', '.join(bad)}")
        time.sleep(delay_seconds)
    raise FlowError(f"checks on {sha} did not all complete in time: missing {missing}")


def run_flow(
    api: GitHubApi,
    registry_lookup,
    tag_lookup,
    *,
    pr_number: int,
    head_sha: str,
    workflow_name: str = "ci.yml",
    required_jobs: list[str] | None = None,
    poll_attempts: int = 60,
    poll_delay_seconds: float = 10.0,
) -> dict:
    """Execute the full trusted flow for one pull request.

    The polling defaults match hosted CI (dispatched workflows take
    minutes); tests override them for fast deterministic runs.
    """
    required_jobs = required_jobs or REQUIRED_JOBS
    poll = {"workflow_name": workflow_name, "poll_attempts": poll_attempts, "poll_delay_seconds": poll_delay_seconds}
    steps: dict = {"approved": False, "merged": False, "bump": None}

    # Phase A: eligibility (all reads; a rejection performs no writes) —
    # unless a previous attempt already merged this dependency update, in
    # which case the durable marker (main's merge commit) resumes the bump.
    try:
        verdict = eligibility.check_pull_eligibility(
            api,
            api.repo,
            pr_number,
            required_jobs=required_jobs,
            registry_lookup=registry_lookup,
            tag_lookup=tag_lookup,
            expected_head_sha=head_sha,
        )
    except eligibility.Rejected as rejection:
        resumed = _resume_from_marker(
            api, pr_number, poll, registry_lookup, tag_lookup, required_jobs
        )
        if resumed is None:
            steps["reason"] = f"not eligible: {rejection}"
            return steps
        merge_sha, bump_steps = resumed
        steps.update(bump_steps)
        steps["resumed_from_marker"] = True
        steps["merge_sha"] = merge_sha
        steps["ecosystem"] = "cargo"
        return steps
    steps["ecosystem"] = verdict.ecosystem

    # Serialization guard: re-read the PR immediately before the approval
    # decision and fail closed on any drift from the eligibility snapshot.
    _recheck_snapshot(api, pr_number, head_sha)

    # Phase B: approve the exact verified head.
    api.post(f"/pulls/{pr_number}/reviews", {"event": "APPROVE", "commit_id": head_sha})
    steps["approved"] = True

    # Phase C: merge, bound to the same verified head. The PR is re-read
    # immediately before the merge so a mid-flight state change fails closed;
    # 405/409 from upstream are surfaced, never retried against a moving
    # target.
    _recheck_snapshot(api, pr_number, head_sha)
    try:
        merged = api.put(
            f"/pulls/{pr_number}/merge",
            {"sha": head_sha, "merge_method": "merge"},
        )
    except ApiError as error:
        raise FlowError(f"merge refused upstream (HTTP {error.status}): {error.message}") from None
    merge_sha = merged["sha"]
    steps["merged"] = True
    steps["merge_sha"] = merge_sha

    if verdict.ecosystem != "cargo":
        # Actions-only updates end after the merge.
        return steps

    steps.update(
        _ensure_bump(
            api, merge_sha,
            workflow_name=workflow_name,
            poll_attempts=poll_attempts,
            poll_delay_seconds=poll_delay_seconds,
        )
    )
    return steps


def _recheck_snapshot(api: GitHubApi, pr_number: int, head_sha: str) -> None:
    """Fail closed when the PR drifted from the eligibility snapshot."""
    pr = api.get(f"/pulls/{pr_number}")
    if (pr.get("user") or {}).get("login") != eligibility.DEPENDABOT_ACTOR:
        raise FlowError(f"author changed to {(pr.get('user') or {}).get('login')!r}")
    if pr.get("state") != "open":
        raise FlowError(f"pull request is no longer open ({pr.get('state')!r})")
    if (pr.get("base") or {}).get("ref") != "main":
        raise FlowError(f"base changed to {(pr.get('base') or {}).get('ref')!r}")
    current_head = (pr.get("head") or {}).get("sha")
    if current_head != head_sha:
        raise FlowError(f"head moved: expected {head_sha}, found {current_head}")
    head_repo = ((pr.get("head") or {}).get("repo") or {}).get("full_name")
    base_repo = ((pr.get("base") or {}).get("repo") or {}).get("full_name")
    if head_repo != base_repo:
        raise FlowError("head repository changed")


def _resume_from_marker(api: GitHubApi, pr_number: int, poll_kwargs: dict, registry_lookup, tag_lookup, required_jobs: list[str]) -> tuple[str, dict] | None:
    """Detect an interrupted Cargo bump for an already-merged dependency PR.

    The durable marker is main sitting exactly at the dependency merge
    commit, AND the merged pull request re-verifying as an eligible Cargo
    dependency update against the still-fetchable diff. Anything else —
    Actions-only merges, non-Dependency authors, drifted main — never
    resumes and performs no writes.
    """
    try:
        pr = api.get(f"/pulls/{pr_number}")
    except ApiError:
        return None
    merge_sha = pr.get("merge_commit_sha")
    if not pr.get("merged") or not merge_sha:
        return None
    if (pr.get("user") or {}).get("login") != eligibility.DEPENDABOT_ACTOR:
        return None
    if (pr.get("base") or {}).get("ref") != "main":
        return None
    main_sha = api.get("/branches/main")["commit"]["sha"]
    if main_sha != merge_sha:
        return None
    # Re-verify the merged diff as a Cargo dependency update: the provenance
    # guarantee must hold for the resume path exactly as it did pre-merge.
    try:
        files = api.get_all_pages(f"/pulls/{pr_number}/files")
        main_toml = api.get_contents("main", "Cargo.toml") or ""
        main_lock = api.get_contents("main", "Cargo.lock") or ""
        if eligibility.classify_cargo(files, main_toml, main_lock, registry_lookup) != "cargo":
            return None
    except eligibility.Rejected:
        return None
    return merge_sha, _ensure_bump(api, merge_sha, **poll_kwargs)


def _ensure_bump(
    api: GitHubApi,
    merge_sha: str,
    *,
    workflow_name: str,
    poll_attempts: int,
    poll_delay_seconds: float,
) -> dict:
    """Idempotent bump phase: branch, version-only commit, PR, CI, merge."""
    steps: dict = {}
    main_sha = api.get("/branches/main")["commit"]["sha"]
    if main_sha != merge_sha:
        raise FlowError(f"main moved after merge: expected {merge_sha}, found {main_sha}")
    branch = bump_branch_for(merge_sha)

    bump_pr = find_open_pr_by_head(api, branch)
    if bump_pr is None:
        toml = api.get_contents("main", "Cargo.toml")
        lock = api.get_contents("main", "Cargo.lock")
        if toml is None or lock is None:
            raise FlowError("Cargo.toml or Cargo.lock missing on main after merge")
        new_toml, new_lock, new_version = bump_payloads(toml, lock)
        _ensure_branch(api, branch, merge_sha)
        toml_sha = api.get(f"/contents/Cargo.toml?ref={branch}")["sha"]
        lock_sha = api.get(f"/contents/Cargo.lock?ref={branch}")["sha"]
        message = (
            "Bump version for merged dependency update\n\n"
            f"Dependency merge {merge_sha}; automated patch bump to {new_version}."
        )
        # The Contents update API targets its branch through the body (the
        # query ref is read-side only); the blob SHA is the update
        # precondition.
        api.put(
            f"/contents/Cargo.toml?ref={branch}",
            {
                "message": message,
                "content": _encode(new_toml),
                "sha": toml_sha,
                "branch": branch,
            },
        )
        api.put(
            f"/contents/Cargo.lock?ref={branch}",
            {
                "message": message,
                "content": _encode(new_lock),
                "sha": lock_sha,
                "branch": branch,
            },
        )
        bump_pr = api.post(
            "/pulls",
            {
                "title": f"Bump version to {new_version}",
                "head": branch,
                "base": "main",
                "body": f"Automated version bump for dependency merge {merge_sha}.",
            },
        )["number"]
        steps["bump_created"] = True
    else:
        steps["bump_resumed"] = True
    steps["bump"] = bump_pr

    # Explicitly dispatch read-only CI on the bump head: bot pushes may not
    # trigger workflows.
    api.post(f"/actions/workflows/{workflow_name}/dispatches", {"ref": branch})

    bump_head = api.get(f"/pulls/{bump_pr}")["head"]["sha"]
    wait_for_checks(api, bump_head, attempts=poll_attempts, delay_seconds=poll_delay_seconds)

    try:
        merged_bump = api.put(
            f"/pulls/{bump_pr}/merge",
            {"sha": bump_head, "merge_method": "merge"},
        )
    except ApiError as error:
        if error.status == 403:
            raise FlowError(
                f"workflow/bump merge permission denied (HTTP 403): {error.message}; "
                "stop and surface the permission blocker"
            ) from None
        raise FlowError(f"bump merge refused upstream (HTTP {error.status}): {error.message}") from None
    steps["bump_merge_sha"] = merged_bump["sha"]

    # Cleanup: the temporary bump branch is deleted after the merge.
    api.delete(f"/git/refs/heads/{branch}")
    steps["bump_branch_deleted"] = True
    return steps


def _encode(text: str) -> str:
    import base64

    return base64.b64encode(text.encode()).decode()
