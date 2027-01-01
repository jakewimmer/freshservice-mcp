#!/usr/bin/env python3
"""Eligibility matrix: the trusted pipeline's decision boundary, offline.

Positive cases prove eligible green updates pass; every hostile variant
(major, mixed, unrelated, partial, stale, failing checks, wrong provenance)
is rejected with a specific reason before any write happens.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import parse_qs, urlsplit

import fake_github as fg
import github_api
import eligibility


REQUIRED_JOBS = ["checks", "windows-tests", "windows-build", "macos-build"]


class FakeTransport(github_api.Transport):
    """Route the real client code into the in-process fake."""

    def __init__(self, fake: fg.FakeGitHub) -> None:
        self.fake = fake

    def request(self, method: str, url: str, body: dict | None, token: str | None) -> tuple[int, Any]:  # noqa: ANN401
        split = urlsplit(url)
        query = {key: values[0] for key, values in parse_qs(split.query).items()}
        return self.fake.handle(method, split.path, body, query)


def client_for(fake: fg.FakeGitHub) -> tuple[github_api.GitHubApi, github_api.RegistryApi]:
    transport = FakeTransport(fake)
    api = github_api.GitHubApi("http://api.test", "synthetic-owner/synthetic-mcp", transport=transport)
    registry = github_api.RegistryApi("http://crates.test", transport=transport)
    return api, registry


def actions_tag_lookup(fake: fg.FakeGitHub):
    def lookup(action: str, tag: str) -> str | None:
        owner, _, repo = action.partition("/")
        return fake.action_tags.get((owner, repo, tag))

    return lookup


def registry_lookup_for(api: github_api.RegistryApi):
    return lambda name, version: api.lookup(name, version)


def decide(fake: fg.FakeGitHub, number: int, **kwargs) -> eligibility.Verdict:
    api, registry = client_for(fake)
    return eligibility.check_pull_eligibility(
        api,
        "synthetic-owner/synthetic-mcp",
        number,
        required_jobs=REQUIRED_JOBS,
        registry_lookup=registry_lookup_for(registry),
        tag_lookup=actions_tag_lookup(fake),
        **kwargs,
    )


def expect_reject(name: str, failures: list[str], fake: fg.FakeGitHub, number: int, needle: str, **kwargs) -> None:
    try:
        verdict = decide(fake, number, **kwargs)
        failures.append(f"{name}: expected rejection, got {verdict}")
    except eligibility.Rejected as error:
        if needle not in str(error):
            failures.append(f"{name}: rejection lacks {needle!r}: {error}")


def journal_writes(fake: fg.FakeGitHub) -> list[dict]:
    writes = {"POST", "PUT", "PATCH", "DELETE"}
    return [entry for entry in fake.journal if entry["method"] in writes]


def assert_no_writes(name: str, failures: list[str], fake: fg.FakeGitHub) -> None:
    """Every negative case must leave the complete mutating journal empty."""
    writes = journal_writes(fake)
    if writes:
        failures.append(f"{name}: expected zero writes, journal has {writes}")


def expect_reject(name: str, failures: list[str], fake: fg.FakeGitHub, number: int, needle: str, **kwargs) -> None:
    try:
        verdict = decide(fake, number, **kwargs)
        failures.append(f"{name}: expected rejection, got {verdict}")
    except eligibility.Rejected as error:
        if needle not in str(error):
            failures.append(f"{name}: rejection lacks {needle!r}: {error}")
    assert_no_writes(name, failures, fake)


def run() -> int:
    failures: list[str] = []

    def check(name: str, condition: bool, detail: str = "") -> None:
        if not condition:
            failures.append(f"{name}: {detail}")

    # -- positive cases ------------------------------------------------------
    fake, number = fg.cargo_scenario()
    verdict = decide(fake, number)
    check("cargo minor eligible", verdict.eligible and verdict.ecosystem == "cargo", str(verdict))
    check("verdict carries head sha", verdict.head_sha == fake.pulls[number]["head"]["sha"])

    fake6, number6 = fg.actions_scenario()
    verdict = decide(fake6, number6)
    check("actions bump eligible", verdict.eligible and verdict.ecosystem == "github_actions", str(verdict))

    # A cargo patch update is equally eligible.
    fake_patch = fg.FakeGitHub()
    fake_patch.seed_repo("synthetic-owner", "synthetic-mcp")
    fake_patch.branches["main"] = fg._hex_sha(1)
    fake_patch.seed_contents("main", "Cargo.toml", fg.CARGO_TOML_MAIN)
    fake_patch.seed_contents("main", "Cargo.lock", fg.CARGO_LOCK_MAIN)
    fake_patch.seed_registry("serde", "1.0.210")
    fake_patch.seed_registry("serde", "1.0.211")
    number_patch = fake_patch.seed_pull(
        title="Bump serde from 1.0.210 to 1.0.211",
        head_branch="dependabot/cargo/serde-1.0.211",
        files=[
            {"filename": "Cargo.toml", "status": "modified", "patch": '@@ -7 +7 @@\n-serde = "=1.0.210"\n+serde = "=1.0.211"'},
            {"filename": "Cargo.lock", "status": "modified", "patch": '@@ -6 +6 @@\n-version = "1.0.210"\n+version = "1.0.211"'},
        ],
    )
    fake_patch.seed_check_runs(fake_patch.pulls[number_patch]["head"]["sha"], REQUIRED_JOBS)
    verdict = decide(fake_patch, number_patch)
    check("cargo patch eligible", verdict.eligible and verdict.ecosystem == "cargo", str(verdict))

    # -- hostile cases -------------------------------------------------------
    # A major bump requires manual review.
    fake_major = fg.FakeGitHub()
    fake_major.seed_repo("synthetic-owner", "synthetic-mcp")
    fake_major.branches["main"] = fg._hex_sha(1)
    fake_major.seed_contents("main", "Cargo.toml", fg.CARGO_TOML_MAIN)
    fake_major.seed_contents("main", "Cargo.lock", fg.CARGO_LOCK_MAIN)
    fake_major.seed_registry("serde", "2.0.0")
    number_major = fake_major.seed_pull(
        title="Bump serde from 1.0.210 to 2.0.0",
        head_branch="dependabot/cargo/serde-2.0.0",
        files=fg.cargo_pr_files(major=True),
    )
    fake_major.seed_check_runs(fake_major.pulls[number_major]["head"]["sha"], REQUIRED_JOBS)
    expect_reject("major update", failures, fake_major, number_major, "major updates require manual review")

    # Unpublished or yanked versions.
    fake_missing = fg.FakeGitHub()
    fake_missing.seed_repo("synthetic-owner", "synthetic-mcp")
    fake_missing.branches["main"] = fg._hex_sha(1)
    fake_missing.seed_contents("main", "Cargo.toml", fg.CARGO_TOML_MAIN)
    fake_missing.seed_contents("main", "Cargo.lock", fg.CARGO_LOCK_MAIN)
    number_missing = fake_missing.seed_pull()
    fake_missing.seed_check_runs(fake_missing.pulls[number_missing]["head"]["sha"], REQUIRED_JOBS)
    expect_reject("unpublished version", failures, fake_missing, number_missing, "not published upstream")

    fake_yanked = fg.FakeGitHub()
    fake_yanked.seed_repo("synthetic-owner", "synthetic-mcp")
    fake_yanked.branches["main"] = fg._hex_sha(1)
    fake_yanked.seed_contents("main", "Cargo.toml", fg.CARGO_TOML_MAIN)
    fake_yanked.seed_contents("main", "Cargo.lock", fg.CARGO_LOCK_MAIN)
    fake_yanked.seed_registry("serde", "1.0.215", yanked=True)
    number_yanked = fake_yanked.seed_pull()
    fake_yanked.seed_check_runs(fake_yanked.pulls[number_yanked]["head"]["sha"], REQUIRED_JOBS)
    expect_reject("yanked version", failures, fake_yanked, number_yanked, "yanked")

    # Wrong author, draft, base, fork head, moved head.
    fake_wrong_author = fg.FakeGitHub()
    fake_wrong_author.seed_repo("synthetic-owner", "synthetic-mcp")
    fake_wrong_author.branches["main"] = fg._hex_sha(1)
    fake_wrong_author.seed_contents("main", "Cargo.toml", fg.CARGO_TOML_MAIN)
    fake_wrong_author.seed_contents("main", "Cargo.lock", fg.CARGO_LOCK_MAIN)
    fake_wrong_author.seed_registry("serde", "1.0.215")
    number_wrong_author = fake_wrong_author.seed_pull(author="attacker")
    fake_wrong_author.seed_check_runs(fake_wrong_author.pulls[number_wrong_author]["head"]["sha"], REQUIRED_JOBS)
    expect_reject("wrong author", failures, fake_wrong_author, number_wrong_author, "not dependabot[bot]")

    fake_fork = fg.FakeGitHub()
    fake_fork.seed_repo("synthetic-owner", "synthetic-mcp")
    fake_fork.branches["main"] = fg._hex_sha(1)
    fake_fork.seed_contents("main", "Cargo.toml", fg.CARGO_TOML_MAIN)
    fake_fork.seed_contents("main", "Cargo.lock", fg.CARGO_LOCK_MAIN)
    fake_fork.seed_registry("serde", "1.0.215")
    number_fork = fake_fork.seed_pull(head_repo="someone-else/synthetic-mcp")
    fake_fork.seed_check_runs(fake_fork.pulls[number_fork]["head"]["sha"], REQUIRED_JOBS)
    expect_reject("fork head", failures, fake_fork, number_fork, "not the base repository")

    fake_moved = fg.FakeGitHub()
    fake_moved.seed_repo("synthetic-owner", "synthetic-mcp")
    fake_moved.branches["main"] = fg._hex_sha(1)
    fake_moved.seed_contents("main", "Cargo.toml", fg.CARGO_TOML_MAIN)
    fake_moved.seed_contents("main", "Cargo.lock", fg.CARGO_LOCK_MAIN)
    fake_moved.seed_registry("serde", "1.0.215")
    number_moved = fake_moved.seed_pull()
    fake_moved.seed_check_runs(fake_moved.pulls[number_moved]["head"]["sha"], REQUIRED_JOBS)
    expect_reject(
        "moved head", failures, fake_moved, number_moved, "head moved",
        expected_head_sha="f" * 40,
    )

    # Missing or failing required checks.
    fake_no_checks = fg.FakeGitHub()
    fake_no_checks.seed_repo("synthetic-owner", "synthetic-mcp")
    fake_no_checks.branches["main"] = fg._hex_sha(1)
    fake_no_checks.seed_contents("main", "Cargo.toml", fg.CARGO_TOML_MAIN)
    fake_no_checks.seed_contents("main", "Cargo.lock", fg.CARGO_LOCK_MAIN)
    fake_no_checks.seed_registry("serde", "1.0.215")
    number_no_checks = fake_no_checks.seed_pull()
    expect_reject("missing checks", failures, fake_no_checks, number_no_checks, "no check run")

    fake_red = fg.FakeGitHub()
    fake_red.seed_repo("synthetic-owner", "synthetic-mcp")
    fake_red.branches["main"] = fg._hex_sha(1)
    fake_red.seed_contents("main", "Cargo.toml", fg.CARGO_TOML_MAIN)
    fake_red.seed_contents("main", "Cargo.lock", fg.CARGO_LOCK_MAIN)
    fake_red.seed_registry("serde", "1.0.215")
    number_red = fake_red.seed_pull()
    fake_red.seed_check_runs(fake_red.pulls[number_red]["head"]["sha"], ["checks", "windows-tests", "windows-build", "macos-build"], conclusion="failure")
    expect_reject("failing checks", failures, fake_red, number_red, "concluded 'failure'")

    # Actions hostiles: partial pin, unresolvable comment, unrelated edit.
    fake_partial = fg.FakeGitHub()
    fake_partial.seed_repo("synthetic-owner", "synthetic-mcp")
    number_partial = fake_partial.seed_pull(
        title="Bump actions/checkout from 4.2.2 to v5",
        head_branch="dependabot/github_actions/checkout-v5",
        files=fg.actions_pr_files(partial=True),
        ecosystem="github_actions",
    )
    expect_reject("partial pin", failures, fake_partial, number_partial, "not a full SHA")

    fake_comment = fg.FakeGitHub()
    fake_comment.seed_repo("synthetic-owner", "synthetic-mcp")
    # No tag is seeded: a version comment that resolves to nothing must be
    # rejected before any version judgment.
    number_comment = fake_comment.seed_pull(
        files=[
            {"filename": ".github/workflows/ci.yml", "status": "modified", "patch":
             "@@ -3 +3 @@\n-uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2"
             "\n+uses: actions/checkout@08c6903cd8c0fde910a37f88322edcfb5dd907a8 # v9.9.9"},
        ],
        ecosystem="github_actions",
    )
    expect_reject("forged version comment", failures, fake_comment, number_comment, "does not resolve")

    fake_extra = fg.FakeGitHub()
    fake_extra.seed_repo("synthetic-owner", "synthetic-mcp")
    fake_extra.seed_action_tag("actions", "checkout", "v4.2.3", "08c6903cd8c0fde910a37f88322edcfb5dd907a8")
    number_extra = fake_extra.seed_pull(
        files=fg.actions_pr_files(extra_edit=True),
        ecosystem="github_actions",
    )
    expect_reject("unrelated workflow edit", failures, fake_extra, number_extra, "unrecognized workflow change")

    # An Actions update whose previous reference is a tagged (unpinned) ref
    # has an unverifiable version delta and is rejected.
    fake_legacy = fg.FakeGitHub()
    fake_legacy.seed_repo("synthetic-owner", "synthetic-mcp")
    fake_legacy.seed_action_tag("actions", "checkout", "v4.2.3", "08c6903cd8c0fde910a37f88322edcfb5dd907a8")
    number_legacy = fake_legacy.seed_pull(
        files=[
            {"filename": ".github/workflows/ci.yml", "status": "modified", "patch":
             "@@ -3 +3 @@\n-uses: actions/checkout@v4 # v4.2.2"
             "\n+uses: actions/checkout@08c6903cd8c0fde910a37f88322edcfb5dd907a8 # v4.2.3"},
        ],
        ecosystem="github_actions",
    )
    expect_reject("unpinned old ref", failures, fake_legacy, number_legacy, "not a fully pinned SHA")

    # An Actions update from a full-SHA old ref that jumps a major is
    # rejected even when the tag resolves.
    fake_actions_major = fg.FakeGitHub()
    fake_actions_major.seed_repo("synthetic-owner", "synthetic-mcp")
    fake_actions_major.seed_action_tag("actions", "checkout", "v5.0.0", "08c6903cd8c0fde910a37f88322edcfb5dd907a8")
    number_actions_major = fake_actions_major.seed_pull(
        files=[
            {"filename": ".github/workflows/ci.yml", "status": "modified", "patch":
             "@@ -3 +3 @@\n-uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2"
             "\n+uses: actions/checkout@08c6903cd8c0fde910a37f88322edcfb5dd907a8 # v5.0.0"},
        ],
        ecosystem="github_actions",
    )
    expect_reject("actions major", failures, fake_actions_major, number_actions_major, "major updates require manual review")

    # A malformed crates.io payload (identity mismatch) fails closed.
    fake_bad_registry = fg.FakeGitHub()
    fake_bad_registry.seed_repo("synthetic-owner", "synthetic-mcp")
    fake_bad_registry.branches["main"] = fg._hex_sha(1)
    fake_bad_registry.seed_contents("main", "Cargo.toml", fg.CARGO_TOML_MAIN)
    fake_bad_registry.seed_contents("main", "Cargo.lock", fg.CARGO_LOCK_MAIN)
    fake_bad_registry.registry[("serde", "1.0.215")] = {"version": {"crate": "other", "num": "1.0.215"}}
    number_bad_registry = fake_bad_registry.seed_pull()
    fake_bad_registry.seed_check_runs(fake_bad_registry.pulls[number_bad_registry]["head"]["sha"], REQUIRED_JOBS)
    try:
        decide(fake_bad_registry, number_bad_registry)
        failures.append("malformed registry payload: expected failure")
    except github_api.ApiError as error:
        if "identity mismatch" not in str(error):
            failures.append(f"malformed registry: wrong error {error}")

    # A multi-dependency update attributes every lock move correctly.
    fake_multi = fg.FakeGitHub()
    fake_multi.seed_repo("synthetic-owner", "synthetic-mcp")
    fake_multi.branches["main"] = fg._hex_sha(1)
    fake_multi.seed_contents("main", "Cargo.toml", fg.CARGO_TOML_MAIN)
    fake_multi.seed_contents("main", "Cargo.lock", fg.CARGO_LOCK_MAIN)
    fake_multi.seed_registry("serde", "1.0.215")
    fake_multi.seed_registry("tokio", "1.41.0")
    number_multi = fake_multi.seed_pull(
        files=[
            {"filename": "Cargo.toml", "status": "modified", "patch":
             '@@ -7,2 +7,2 @@\n-serde = "=1.0.210"\n-tokio = { version = "=1.40.0", features = ["full"] }'
             '\n+serde = "=1.0.215"\n+tokio = { version = "=1.41.0", features = ["full"] }'},
            {"filename": "Cargo.lock", "status": "modified", "patch":
             '@@ -6 +6 @@\n-version = "1.0.210"\n+version = "1.0.215"\n@@ -12 +12 @@\n-version = "1.40.0"\n+version = "1.41.0"'},
        ],
    )
    fake_multi.seed_check_runs(fake_multi.pulls[number_multi]["head"]["sha"], REQUIRED_JOBS)
    verdict = decide(fake_multi, number_multi)
    check("multi-dependency update eligible", verdict.eligible, str(verdict))

    # A version bump that smuggles in a feature/optional change on the same
    # line is a non-version change and is rejected before any write.
    fake_smuggled = fg.FakeGitHub()
    fake_smuggled.seed_repo("synthetic-owner", "synthetic-mcp")
    fake_smuggled.branches["main"] = fg._hex_sha(1)
    fake_smuggled.seed_contents("main", "Cargo.toml", fg.CARGO_TOML_MAIN)
    fake_smuggled.seed_contents("main", "Cargo.lock", fg.CARGO_LOCK_MAIN)
    fake_smuggled.seed_registry("tokio", "1.41.0")
    number_smuggled = fake_smuggled.seed_pull(
        files=[
            {"filename": "Cargo.toml", "status": "modified", "patch":
             '@@ -8 +8 @@\n-tokio = { version = "=1.40.0", features = ["full"] }'
             '\n+tokio = { version = "=1.41.0", features = ["rt"] }'},
            {"filename": "Cargo.lock", "status": "modified", "patch":
             '@@ -12 +12 @@\n-version = "1.40.0"\n+version = "1.41.0"'},
        ],
    )
    fake_smuggled.seed_check_runs(fake_smuggled.pulls[number_smuggled]["head"]["sha"], REQUIRED_JOBS)
    expect_reject("non-version manifest change", failures, fake_smuggled, number_smuggled, "changes more than its version")

    # Mixed file set.
    fake_mixed = fg.FakeGitHub()
    fake_mixed.seed_repo("synthetic-owner", "synthetic-mcp")
    fake_mixed.branches["main"] = fg._hex_sha(1)
    fake_mixed.seed_contents("main", "Cargo.toml", fg.CARGO_TOML_MAIN)
    fake_mixed.seed_contents("main", "Cargo.lock", fg.CARGO_LOCK_MAIN)
    fake_mixed.seed_registry("serde", "1.0.215")
    number_mixed = fake_mixed.seed_pull(
        files=fg.cargo_pr_files() + fg.actions_pr_files(),
        ecosystem="cargo",
    )
    fake_mixed.seed_check_runs(fake_mixed.pulls[number_mixed]["head"]["sha"], REQUIRED_JOBS)
    expect_reject("mixed file set", failures, fake_mixed, number_mixed, "mixed or unrecognized file set")

    if failures:
        for failure in failures:
            print(f"FAIL {failure}")
        return 1
    print("eligibility matrix: all checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(run())
