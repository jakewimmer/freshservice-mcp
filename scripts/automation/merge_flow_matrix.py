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
    writes = {"POST", "PUT", "PATCH", "DELETE"}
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
    # Exact bump texts: the bump is exactly the version-only substitution on
    # top of the merged dependency-update tree.
    expected_toml = fg.CARGO_TOML_MINOR_BUMP.replace('version = "0.1.0"', 'version = "0.1.1"')
    expected_lock = fg.CARGO_LOCK_MINOR_BUMP.replace(
        'name = "synthetic-mcp"\nversion = "0.1.0"', 'name = "synthetic-mcp"\nversion = "0.1.1"'
    )
    check("bumped toml is exactly the version substitution", toml == expected_toml, toml[:200])
    check("bumped lock is exactly the version substitution", lock == expected_lock, lock[:300])
    # Zero and multiple own-block payloads are refused by construction.
    try:
        merge_flow.bump_payloads(fg.CARGO_TOML_MAIN, fg.CARGO_LOCK_MAIN.replace(
            'name = "synthetic-mcp"\nversion = "0.1.0"\n', ""
        ))
        failures.append("zero own lock blocks: expected FlowError")
    except merge_flow.FlowError as error:
        check("zero own lock blocks refused", "1" in str(error), str(error))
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
    # open dependency PR; the flow must not create anything new. The full
    # mutating journal must not grow by a single entry.
    writes_before = journal_writes(fake_f)
    steps = merge_flow.run_flow(api_for(fake_f), registry_for(fake_f), tag_lookup_for(fake_f),
                                pr_number=number_f, head_sha=head_f)
    check("duplicate delivery performs no writes",
          journal_writes(fake_f) == writes_before,
          str([entry for entry in journal_writes(fake_f) if entry not in writes_before]))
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

    # -- contents writes are branch-scoped; main is untouched until merge ----
    fake_h, number_h = fg.cargo_scenario()
    head_h = fake_h.pulls[number_h]["head"]["sha"]
    fake_h.seed_check_runs(fg._hex_sha(4), REQUIRED_JOBS)
    # Stop the flow at the bump merge: the version writes must have landed
    # on the bump branch ONLY, and the Contents PUT bodies must target that
    # branch explicitly.
    fake_h.fail_on(r"pulls/2/merge", status=409, body={"message": "drift"})
    try:
        merge_flow.run_flow(api_for(fake_h), registry_for(fake_h), tag_lookup_for(fake_h),
                            pr_number=number_h, head_sha=head_h)
        failures.append("stopped bump merge: expected FlowError")
    except merge_flow.FlowError:
        pass
    branch_h = merge_flow.bump_branch_for(fake_h.branches["main"])
    put_bodies = [
        entry for entry in fake_h.journal
        if entry["method"] == "PUT" and "/contents/" in entry["path"]
    ]
    check("both bump files written via the Contents API", len(put_bodies) == 2,
          str([entry["path"] for entry in put_bodies]))
    for entry in put_bodies:
        check("Contents PUT names the bump branch in the body",
              entry["body"].get("branch") == branch_h, str(entry["body"].get("branch")))
    check("main still carries the pre-bump version",
          'version = "0.1.0"' in fake_h.contents["main:Cargo.toml"],
          fake_h.contents["main:Cargo.toml"][:80])
    check("bump branch carries the bumped version",
          'version = "0.1.1"' in fake_h.contents[f"{branch_h}:Cargo.toml"],
          fake_h.contents[f"{branch_h}:Cargo.toml"][:80])

    # -- polling waits out pending checks and fails terminal red -------------
    fake_i, number_i = fg.cargo_scenario()
    sha_i = fake_i.pulls[number_i]["head"]["sha"]

    class PendingThenGreen(github_api.Transport):
        def __init__(self) -> None:
            self.calls = 0

        def request(self, method, url, body, token):  # noqa: ANN001, ANN401
            self.calls += 1
            if self.calls == 1:
                return 200, {"check_runs": [
                    {"name": job, "status": "in_progress", "conclusion": None}
                    for job in REQUIRED_JOBS
                ]}
            return 200, {"check_runs": [
                {"name": job, "status": "completed", "conclusion": "success"}
                for job in REQUIRED_JOBS
            ]}

    merge_flow.wait_for_checks(
        github_api.GitHubApi("http://api.test", "o/r", transport=PendingThenGreen()),
        sha_i, attempts=3, delay_seconds=0.0,
    )
    class PendingForever(github_api.Transport):
        def request(self, method, url, body, token):  # noqa: ANN001, ANN401
            return 200, {"check_runs": [
                {"name": job, "status": "queued", "conclusion": None}
                for job in REQUIRED_JOBS
            ]}

    try:
        merge_flow.wait_for_checks(
            github_api.GitHubApi("http://api.test", "o/r", transport=PendingForever()),
            sha_i, attempts=2, delay_seconds=0.0,
        )
        failures.append("pending forever: expected FlowError")
    except merge_flow.FlowError as error:
        check("pending checks exhaust the bounded wait", "did not all complete" in str(error), str(error))
    class TerminalRed(github_api.Transport):
        def request(self, method, url, body, token):  # noqa: ANN001, ANN401
            return 200, {"check_runs": [
                {"name": job, "status": "completed", "conclusion": "success"}
                for job in REQUIRED_JOBS[:3]
            ] + [{"name": REQUIRED_JOBS[3], "status": "completed", "conclusion": "failure"}]}

    try:
        merge_flow.wait_for_checks(
            github_api.GitHubApi("http://api.test", "o/r", transport=TerminalRed()),
            sha_i, attempts=3, delay_seconds=0.0,
        )
        failures.append("terminal red: expected FlowError")
    except merge_flow.FlowError as error:
        check("terminal red fails immediately", "not green" in str(error), str(error))

    # -- non-conflict 422 on branch creation stops without deleting ----------
    fake_j, number_j = fg.cargo_scenario()
    head_j = fake_j.pulls[number_j]["head"]["sha"]
    fake_j.seed_check_runs(fg._hex_sha(4), REQUIRED_JOBS)
    fake_j.fail_on(r"git/refs", status=422, body={"message": "validation failed"}, method="POST")
    try:
        merge_flow.run_flow(api_for(fake_j), registry_for(fake_j), tag_lookup_for(fake_j),
                            pr_number=number_j, head_sha=head_j)
        failures.append("non-conflict 422: expected an error")
    except (merge_flow.FlowError, github_api.ApiError) as error:
        check("non-conflict 422 surfaces", "validation failed" in str(error), str(error))
    check("non-conflict 422 deletes nothing", fake_j.refs_deleted == [], str(fake_j.refs_deleted))

    # -- duplicate ACTIONS delivery never starts a bump ----------------------
    fake_k, number_k = fg.actions_scenario()
    head_k = fake_k.pulls[number_k]["head"]["sha"]
    merge_flow.run_flow(api_for(fake_k), registry_for(fake_k), tag_lookup_for(fake_k),
                        pr_number=number_k, head_sha=head_k)
    check("actions merge recorded", fake_k.pulls[number_k]["merged"] is True)
    writes_before = len(journal_writes(fake_k))
    steps = merge_flow.run_flow(api_for(fake_k), registry_for(fake_k), tag_lookup_for(fake_k),
                                pr_number=number_k, head_sha=head_k)
    check("duplicate actions delivery performs no writes",
          len(journal_writes(fake_k)) == writes_before, str(steps))
    check("duplicate actions delivery reports ineligibility",
          "not eligible" in steps.get("reason", ""), str(steps))

    # -- a non-Dependabot merge sitting at main's merge commit never bumps ---
    fake_l, number_l = fg.cargo_scenario()
    head_l = fake_l.pulls[number_l]["head"]["sha"]
    fake_l.seed_check_runs(fg._hex_sha(4), REQUIRED_JOBS)
    merge_flow.run_flow(api_for(fake_l), registry_for(fake_l), tag_lookup_for(fake_l),
                        pr_number=number_l, head_sha=head_l)
    # Simulate a different, non-Dependabot merged PR at main's current sha.
    fake_l.pulls[number_l]["user"]["login"] = "release-engineer"
    fake_l.pulls[number_l]["state"] = "closed"
    fake_l.pulls[number_l]["merged"] = True
    fake_l.pulls[number_l]["merge_commit_sha"] = fake_l.branches["main"]
    steps = merge_flow.run_flow(api_for(fake_l), registry_for(fake_l), tag_lookup_for(fake_l),
                                pr_number=number_l, head_sha=head_l)
    check("non-dependabot merged PR never resumes",
          "not eligible" in steps.get("reason", "") and "resumed_from_marker" not in steps,
          str(steps))

    if failures:
        for failure in failures:
            print(f"FAIL {failure}")
        return 1
    print("merge flow matrix: all checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(run())
