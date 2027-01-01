#!/usr/bin/env python3
"""Hosted entry point for the trusted Dependabot pipeline.

Runs inside the privileged workflow_run workflow, which has checked out
only trusted main. Reads the event context, wires the real API clients,
and executes the merge flow. Every decision and write happens through the
tested modules (eligibility, merge_flow); this file only adapts hosting.

Usage:
  python3 scripts/automation/dependabot_merge.py --pr 7 --head <sha>
  (--pr/--head default to the workflow_run event when omitted)
"""

from __future__ import annotations

import argparse
import json
import os
import sys

import github_api
import merge_flow

REPO = os.environ.get("GITHUB_REPOSITORY", "")
TOKEN = os.environ.get("GITHUB_TOKEN", "")
EVENT_PATH = os.environ.get("GITHUB_EVENT_PATH", "")


def event_context() -> dict:
    if not EVENT_PATH or not os.path.exists(EVENT_PATH):
        return {}
    with open(EVENT_PATH) as handle:
        return json.load(handle)


def hosted_tag_lookup(api: github_api.GitHubApi):
    """Resolve an action's version tag to its commit SHA via the GitHub API.

    Annotated tags are dereferenced once to the commit they point at.
    """

    def lookup(action: str, tag: str) -> str | None:
        owner, _, repo = action.partition("/")
        if not repo:
            return None
        try:
            ref = api.get(f"/repos/{owner}/{repo}/git/refs/tags/{tag}")
        except github_api.ApiError:
            return None
        obj = (ref or {}).get("object", {})
        if obj.get("type") == "tag":
            try:
                target = api.get(f"/repos/{owner}/{repo}/git/tags/{obj.get('sha')}")
            except github_api.ApiError:
                return None
            return (target or {}).get("object", {}).get("sha")
        return obj.get("sha")

    return lookup


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pr", type=int, default=None)
    parser.add_argument("--head", default=None)
    arguments = parser.parse_args()

    context = event_context().get("workflow_run", {})
    pull_request = next(iter(context.get("pull_requests") or []), {})
    pr_number = arguments.pr or pull_request.get("number")
    head_sha = arguments.head or context.get("head_sha")
    if not pr_number or not head_sha:
        print("dependabot-merge: no pull request context; nothing to do", flush=True)
        return 0

    if not REPO:
        print("dependabot-merge: GITHUB_REPOSITORY is not set", flush=True)
        return 1
    # Fail closed without credentials: no public-API fallback that could act
    # without the scoped token.
    if not TOKEN:
        print("dependabot-merge: GITHUB_TOKEN is not set; refusing to run", flush=True)
        return 1

    api = github_api.GitHubApi("https://api.github.com", REPO, token=TOKEN)
    registry = github_api.RegistryApi("https://crates.io")

    print(
        f"dependabot-merge: evaluating PR #{pr_number} at {head_sha[:12]} "
        f"({context.get('name', 'CI')} / {context.get('conclusion', 'manual')})",
        flush=True,
    )
    steps = merge_flow.run_flow(
        api,
        registry.lookup,
        hosted_tag_lookup(api),
        pr_number=pr_number,
        head_sha=head_sha,
    )
    print(json.dumps(steps, indent=2, sort_keys=True), flush=True)
    if steps.get("reason"):
        # Ineligible events are normal outcomes, not failures.
        print("dependabot-merge: pull request not eligible; no writes performed", flush=True)
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
