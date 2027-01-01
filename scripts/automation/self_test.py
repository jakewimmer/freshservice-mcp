#!/usr/bin/env python3
"""Fixture self-tests for the offline fake GitHub transport.

The automation pipeline may only be trusted once its transport is proven:
every seeded endpoint answers, unexpected calls fail loudly, injected
failures surface, and merge state transitions behave like the real API
(405 on closed PRs, 409 on moved heads).
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request

import fake_github as fg


def get(base: str, path: str) -> tuple[int, Any]:  # noqa: ANN401
    return request("GET", base, path)


def request(method: str, base: str, path: str, body: dict | None = None) -> tuple[int, Any]:  # noqa: ANN401
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        base + path, data=data, method=method,
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req) as response:
            return response.status, json.loads(response.read() or b"null")
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read() or b"null")


def run() -> int:
    failures: list[str] = []

    def check(name: str, condition: bool, detail: str = "") -> None:
        if not condition:
            failures.append(f"{name}: {detail}")

    # -- scenario: eligible Cargo PR ---------------------------------------
    fake, number = fg.cargo_scenario()
    server, base = fg.start(fake)
    try:
        status, repo = get(base, "/repos/synthetic-owner/synthetic-mcp")
        check("repo metadata", status == 200 and repo["full_name"] == "synthetic-owner/synthetic-mcp")

        status, pulls = get(base, "/repos/synthetic-owner/synthetic-mcp/pulls")
        check("pull list", status == 200 and len(pulls) == 1)

        status, pr = get(base, f"/repos/synthetic-owner/synthetic-mcp/pulls/{number}")
        check("pull detail", status == 200 and pr["user"]["login"] == "dependabot[bot]" and not pr["draft"])
        check("pull head repo matches base repo", pr["head"]["repo"]["full_name"] == pr["base"]["repo"]["full_name"])

        status, files = get(base, f"/repos/synthetic-owner/synthetic-mcp/pulls/{number}/files")
        check(
            "cargo files",
            status == 200
            and {f["filename"] for f in files} == {"Cargo.toml", "Cargo.lock"}
            and "1.0.215" in files[1]["patch"],
        )

        sha = pr["head"]["sha"]
        status, runs = get(base, f"/repos/synthetic-owner/synthetic-mcp/commits/{sha}/check-runs")
        check(
            "check runs green",
            status == 200 and runs["total_count"] == 4
            and all(run["conclusion"] == "success" for run in runs["check_runs"]),
        )

        status, registry = get(base, "/api/v1/crates/serde/1.0.215")
        check("registry version exists", status == 200
              and registry["version"]["num"] == "1.0.215"
              and registry["version"]["crate"] == "serde")
        status, _ = get(base, "/api/v1/crates/serde/9.9.9")
        check("registry missing version 404", status == 404)

        # Approval with commit_id, then merge with the verified head SHA.
        status, review = request(
            "POST", base, f"/repos/synthetic-owner/synthetic-mcp/pulls/{number}/reviews",
            {"event": "APPROVE", "commit_id": sha},
        )
        check("approval recorded", status == 200 and review["commit_id"] == sha)

        status, merged = request(
            "PUT", base, f"/repos/synthetic-owner/synthetic-mcp/pulls/{number}/merge",
            {"sha": sha, "merge_method": "merge"},
        )
        check("merge succeeds", status == 200 and merged["merged"] is True)
        status, branch = get(base, "/repos/synthetic-owner/synthetic-mcp/branches/main")
        check("main advanced to merge commit", branch["commit"]["sha"] == merged["sha"])

        # Second merge attempt: 405, closed.
        status, error = request(
            "PUT", base, f"/repos/synthetic-owner/synthetic-mcp/pulls/{number}/merge",
            {"sha": sha, "merge_method": "merge"},
        )
        check("re-merge is 405", status == 405)

        # Merge with a moved head: 409.
        fake2, number2 = fg.cargo_scenario()
        server2, base2 = fg.start(fake2)
        try:
            _, pr2 = get(base2, f"/repos/synthetic-owner/synthetic-mcp/pulls/{number2}")
            stale = "0" * 40
            status, error = request(
                "PUT", base2, f"/repos/synthetic-owner/synthetic-mcp/pulls/{number2}/merge",
                {"sha": stale, "merge_method": "merge"},
            )
            check("stale head is 409", status == 409)
        finally:
            server2.shutdown()

        # Failure injection: a 403 on merge after the workflow-file permission
        # denial shape, then drop-after-n behavior.
        fake3, number3 = fg.cargo_scenario()
        fake3.fail_on(r"pulls/\d+/merge", status=403, body={"message": "Resource not accessible by integration"})
        server3, base3 = fg.start(fake3)
        try:
            _, pr3 = get(base3, f"/repos/synthetic-owner/synthetic-mcp/pulls/{number3}")
            status, error = request(
                "PUT", base3, f"/repos/synthetic-owner/synthetic-mcp/pulls/{number3}/merge",
                {"sha": pr3["head"]["sha"], "merge_method": "merge"},
            )
            check("injected 403 surfaces", status == 403)
        finally:
            server3.shutdown()

        fake4, _ = fg.cargo_scenario()
        fake4.fail_on(r"pulls/\d+/merge", status=502, drop_after=1)
        server4, base4 = fg.start(fake4)
        try:
            status1, _ = request(
                "PUT", base4, "/repos/synthetic-owner/synthetic-mcp/pulls/1/merge",
                {"sha": "0" * 40, "merge_method": "merge"},
            )
            status2, _ = request(
                "PUT", base4, "/repos/synthetic-owner/synthetic-mcp/pulls/1/merge",
                {"sha": "0" * 40, "merge_method": "merge"},
            )
            check("drop_after fails once then recovers", status1 == 502 and status2 == 409)
        finally:
            server4.shutdown()

        # Unexpected calls fail loudly.
        fake5, _ = fg.cargo_scenario()
        server5, base5 = fg.start(fake5)
        try:
            status, error = get(base5, "/repos/synthetic-owner/synthetic-mcp/surprising/endpoint")
            check("unexpected call 500s", status == 500 and "unexpected call" in error["message"])
        finally:
            server5.shutdown()

        # The journal recorded every request in order.
        check("journal populated", len(fake.journal) >= 8)
        methods = [entry["method"] for entry in fake.journal]
        check("journal order starts with repo fetch", methods[0] == "GET")

        # Actions scenario: tag provenance lookup.
        fake6, number6 = fg.actions_scenario()
        server6, base6 = fg.start(fake6)
        try:
            _, pr6 = get(base6, f"/repos/synthetic-owner/synthetic-mcp/pulls/{number6}")
            files = request("GET", base6, f"/repos/synthetic-owner/synthetic-mcp/pulls/{number6}/files")[1]
            check(
                "actions files carry full SHA + version comment",
                "08c6903cd8c0fde910a37f88322edcfb5dd907a8" in files[0]["patch"]
                and "# v4.2.3" in files[0]["patch"],
            )
            # The provenance endpoint itself: an action tag mapping.
            check("action tag seeded", fake6.action_tags[("actions", "checkout", "v4.2.3")] ==
                  "08c6903cd8c0fde910a37f88322edcfb5dd907a8")
        finally:
            server6.shutdown()
    finally:
        server.shutdown()

    if failures:
        for failure in failures:
            print(f"FAIL {failure}")
        return 1
    print("fake_github self-test: all checks passed")
    return 0


from typing import Any  # noqa: E402  (used in helpers above)

if __name__ == "__main__":
    raise SystemExit(run())
