#!/usr/bin/env python3
"""Patch replay and interruption matrix for the trusted merge flow.

Exercises the full offline flow against the fake transport: happy paths for
both ecosystems, zero writes on ineligibility, stale merges, permission
denials, interrupted bump branches rebuilt deterministically, and duplicate
event delivery resuming instead of duplicating.
"""

from __future__ import annotations

import fake_github as fg
import github_api
import merge_flow
from eligibility_matrix import FakeTransport, actions_tag_lookup, client_for, registry_lookup_for

REQUIRED_JOBS = merge_flow.REQUIRED_JOBS


def api_for(fake: fg.FakeGitHub) -> github_api.GitHubApi:
    api, _ = client_for(fake)
    return api


def registry_for(fake: fg.FakeGitHub):
    _, registry = client_for(fake)
    return registry_lookup_for(registry)


def tag_lookup_for(fake: fg.FakeGitHub):
    return actions_tag_lookup(fake)


def journal_writes(fake: fg.FakeGitHub) -> list[dict]:
    writes = {"POST", "PUT", "DELETE"}
    return [entry for entry in fake.journal if entry["method"] in writes]


def run() -> int:
    failures: list[str] = []

    def check(name: str, condition: bool, detail: str = "") -> None:
        if not condition:
            failures.append(f"{name}: {detail}")

    # -- happy path: cargo minor merge + bump + cleanup ----------------------
    fake, number = fg.cargo_scenario()
    head = fake.pulls[number]["head"]["sha"]
    # The bump pull request will be #2; pre-seed its green checks.
    fake.seed_check_runs(fg._hex_sha(4), REQUIRED_JOBS)
    api = api_for(fake)
    steps = merge_flow.run_flow(
        api, registry_for(fake), tag_lookup_for(fake),
        pr_number=number, head_sha=head,
    )
    check("cargo flow merged", steps.get("merged") is True, str(steps))
    check("cargo flow bumped", steps.get("bump") == 2, str(steps))
    check("bump branch deleted", fake.refs_deleted == [merge_flow.bump_branch_for(steps["merge_sha"])],
          str(fake.refs_deleted))
    # The version bump is exactly patch+1 in both files.
    toml = fake.contents["main:Cargo.toml"]
    lock = fake.contents["main:Cargo.lock"]
    check("toml bumped to 0.1.1", 'version = "0.1.1"' in toml, toml[:120])
    check("lock own block bumped", 'name = "synthetic-mcp"\nversion = "0.1.1"' in lock, lock[:200])
    check("dependency version untouched in lock", 'name = "serde"\nversion = "1.0.215"' in lock, lock[:300])
    # Journal order: approval before merge; CI dispatch before bump merge.
    paths = [(entry["method"], entry["path"]) for entry in fake.journal]
    review_index = paths.index(("POST", "/repos/synthetic-owner/synthetic-mcp/pulls/1/reviews"))
    merge_index = paths.index(("PUT", "/repos/synthetic-owner/synthetic-mcp/pulls/1/merge"))
    check("approval precedes merge", review_index < merge_index)
    dispatch_index = next(
        index for index, (method, path) in enumerate(paths)
        if method == "POST" and "/actions/workflows/" in path
    )
    bump_merge_index = paths.index(("PUT", "/repos/synthetic-owner/synthetic-mcp/pulls/2/merge"))
    check("CI dispatched before bump merge", dispatch_index < bump_merge_index)
    dispatch = fake.workflow_dispatches[0]
    check("CI dispatched on the bump branch",
          dispatch["workflow"] == "ci.yml" and dispatch["ref"] == merge_flow.bump_branch_for(steps["merge_sha"]),
          str(dispatch))

    # -- actions-only merge ends after the merge -----------------------------
    fake_a, number_a = fg.actions_scenario()
    head_a = fake_a.pulls[number_a]["head"]["sha"]
    steps = merge_flow.run_flow(
        api_for(fake_a), registry_for(fake_a), tag_lookup_for(fake_a),
        pr_number=number_a, head_sha=head_a,
    )
    check("actions flow merged", steps.get("merged") is True, str(steps))
    check("actions flow has no bump", steps.get("bump") is None, str(steps))
    check("no dispatch for actions merge", fake_a.workflow_dispatches == [])
    check("no refs created for actions merge", fake_a.refs_created == [])

    # -- ineligible: zero writes ---------------------------------------------
    fake_b, number_b = fg.cargo_scenario()
    fake_b.pulls[number_b]["user"]["login"] = "attacker"
    steps = merge_flow.run_flow(
        api_for(fake_b), registry_for(fake_b), tag_lookup_for(fake_b),
        pr_number=number_b, head_sha=fake_b.pulls[number_b]["head"]["sha"],
    )
    check("ineligible flow performs no writes", journal_writes(fake_b) == [],
          str(journal_writes(fake_b)))
    check("ineligible reason recorded", "not eligible" in steps.get("reason", ""), str(steps))

    # -- stale merge: head moved mid-flow surfaces 409, no bump --------------
    fake_c, number_c = fg.cargo_scenario()
    head_c = fake_c.pulls[number_c]["head"]["sha"]
    fake_c.fail_on(r"pulls/\d+/merge", status=409, body={"message": "head was changed"})
    try:
        merge_flow.run_flow(
            api_for(fake_c), registry_for(fake_c), tag_lookup_for(fake_c),
            pr_number=number_c, head_sha=head_c,
        )
        failures.append("stale merge: expected FlowError")
    except merge_flow.FlowError as error:
        check("stale merge surfaces 409", "HTTP 409" in str(error), str(error))
    check("stale merge creates no bump branch", fake_c.refs_created == [])

    # -- permission denial on the bump merge stops without cleanup -----------
    fake_d, number_d = fg.cargo_scenario()
    head_d = fake_d.pulls[number_d]["head"]["sha"]
    fake_d.seed_check_runs(fg._hex_sha(4), REQUIRED_JOBS)
    fake_d.fail_on(r"pulls/2/merge", status=403,
                   body={"message": "Resource not accessible by integration"})
    try:
        merge_flow.run_flow(
            api_for(fake_d), registry_for(fake_d), tag_lookup_for(fake_d),
            pr_number=number_d, head_sha=head_d,
        )
        failures.append("permission denial: expected FlowError")
    except merge_flow.FlowError as error:
        check("403 surfaces the permission blocker", "permission" in str(error), str(error))
    check("dependency merge itself completed", fake_d.pulls[number_d]["merged"] is True)
    check("no cleanup after denial", fake_d.refs_deleted == [])

    # -- interrupted bump rebuilds deterministically --------------------------
    fake_e, number_e = fg.cargo_scenario()
    head_e = fake_e.pulls[number_e]["head"]["sha"]
    fake_e.seed_check_runs(fg._hex_sha(4), REQUIRED_JOBS)
    # Interrupt after the first content write: the lock PUT fails.
    fake_e.fail_on(r"contents/Cargo\.lock", status=502, method="PUT")
    try:
        merge_flow.run_flow(
            api_for(fake_e), registry_for(fake_e), tag_lookup_for(fake_e),
            pr_number=number_e, head_sha=head_e,
        )
        failures.append("interrupted bump: expected FlowError")
    except (merge_flow.FlowError, github_api.ApiError):
        pass
    branch = merge_flow.bump_branch_for(fake_e.branches["main"])
    check("interrupted attempt left the branch", branch in fake_e.branches, str(fake_e.branches))
    check("interrupted attempt created no PR", 2 not in fake_e.pulls, str(list(fake_e.pulls)))
    # Rerun without the injected failure: the leftover branch is rebuilt,
    # not reused blindly; exactly one bump PR exists afterwards.
    fake_e.failures.clear()
    steps = merge_flow.run_flow(
        api_for(fake_e), registry_for(fake_e), tag_lookup_for(fake_e),
        pr_number=number_e, head_sha=head_e,
    )
    check("rerun completes the bump", steps.get("bump") == 2, str(steps))
    toml = fake_e.contents["main:Cargo.toml"]
    lock = fake_e.contents["main:Cargo.lock"]
    check("rebumped toml", 'version = "0.1.1"' in toml, toml[:120])
    check("rebumped lock", 'name = "synthetic-mcp"\nversion = "0.1.1"' in lock, lock[:200])
    check("exactly one bump branch created", len(fake_e.refs_created) == 2,
          str(fake_e.refs_created))  # once interrupted + once rebuilt

    # -- duplicate delivery resumes instead of duplicating --------------------
    fake_f, number_f = fg.cargo_scenario()
    head_f = fake_f.pulls[number_f]["head"]["sha"]
    fake_f.seed_check_runs(fg._hex_sha(4), REQUIRED_JOBS)
    merge_flow.run_flow(api_for(fake_f), registry_for(fake_f), tag_lookup_for(fake_f),
                        pr_number=number_f, head_sha=head_f)
    check("first run cleaned up", fake_f.refs_deleted != [])
    # A duplicate delivery after completion finds no open bump PR and no
    # open dependency PR; the flow must not create anything new.
    before_prs = dict(fake_f.pulls)
    steps = merge_flow.run_flow(api_for(fake_f), registry_for(fake_f), tag_lookup_for(fake_f),
                                pr_number=number_f, head_sha=head_f)
    check("duplicate delivery performs no writes", fake_f.pulls == before_prs,
          str(set(fake_f.pulls) ^ set(before_prs)))
    check("duplicate delivery reports ineligibility", "not eligible" in steps.get("reason", ""), str(steps))

    # -- lock/manifest mismatch payload is rejected pre-merge -----------------
    fake_g = fg.FakeGitHub()
    fake_g.seed_repo("synthetic-owner", "synthetic-mcp")
    fake_g.branches["main"] = fg._hex_sha(1)
    fake_g.seed_contents("main", "Cargo.toml", fg.CARGO_TOML_MAIN)
    fake_g.seed_contents("main", "Cargo.lock", fg.CARGO_LOCK_MAIN)
    fake_g.seed_registry("serde", "1.0.215")
    number_g = fake_g.seed_pull(
        files=[
            {"filename": "Cargo.toml", "status": "modified",
             "patch": '@@ -7 +7 @@\n-serde = "=1.0.210"\n+serde = "=1.0.215"'},
            {"filename": "Cargo.lock", "status": "modified",
             "patch": '@@ -6 +6 @@\n-version = "1.0.210"\n+version = "1.0.216"'},
        ],
    )
    fake_g.seed_check_runs(fake_g.pulls[number_g]["head"]["sha"], REQUIRED_JOBS)
    steps = merge_flow.run_flow(api_for(fake_g), registry_for(fake_g), tag_lookup_for(fake_g),
                                pr_number=number_g, head_sha=fake_g.pulls[number_g]["head"]["sha"])
    check("lock/manifest mismatch rejected", "mismatch" in steps.get("reason", ""), str(steps))
    check("mismatch performs no writes", journal_writes(fake_g) == [], str(journal_writes(fake_g)))

    if failures:
        for failure in failures:
            print(f"FAIL {failure}")
        return 1
    print("merge flow matrix: all checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(run())
