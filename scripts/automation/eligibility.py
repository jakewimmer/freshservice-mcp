#!/usr/bin/env python3
"""Eligibility decision logic for the trusted Dependabot pipeline.

Pure classification over fetched metadata: given the API client, decide
whether one pull request is an eligible, attributable, green dependency
update. Two ecosystems are understood:

- Cargo: only Cargo.toml + Cargo.lock change; every dependency change is a
  version increase (minor or patch only), attributable to a published
  (existing, non-yanked) crates.io release; the lock diff only moves the
  versions of crates named in the manifest diff; the package's own version
  never changes here (that is the separate bump flow).
- GitHub Actions: only workflow files change; every change replaces one
  action reference with a full 40-hex SHA of the same action path, and the
  pinned version comment resolves to that SHA on the action's repository.

Anything else — majors, mixed ecosystems, unrelated edits, partial pins,
missing or failing checks, moved heads — is rejected with a specific reason.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

DEPENDABOT_ACTOR = "dependabot[bot]"
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
USES_LINE = re.compile(r"^\s*(?:-\s+)?uses:\s*(?P<action>\S+)@(?P<ref>\S+)(?:\s+#\s*(?P<comment>\S+))?\s*$")
DEP_LINE = re.compile(r'^(?P<name>[A-Za-z0-9_-]+)\s*=\s*"(?P<version>[^"]+)"')
DEP_TABLE_LINE = re.compile(r'^(?P<name>[A-Za-z0-9_-]+)\s*=\s*\{\s*version\s*=\s*"(?P<version>[^"]+)"')
LOCK_PACKAGE_BLOCK = re.compile(r'\[\[package\]\]\nname\s*=\s*"(?P<name>[^"]+)"\nversion\s*=\s*"(?P<version>[^"]+)"')
OWN_PACKAGE_VERSION = re.compile(r'^version\s*=\s*"(?P<version>[^"]+)"', re.MULTILINE)


class Rejected(Exception):
    """The pull request is not eligible; the message states why."""


@dataclass
class Verdict:
    eligible: bool
    ecosystem: str
    reason: str
    pr_number: int
    head_sha: str | None


def _semver_parts(version: str) -> list[int]:
    core = version.lstrip("v=").split("+", 1)[0].split("-", 1)[0]
    parts = core.split(".")
    try:
        return [int(part) for part in parts[:3]]
    except ValueError as error:
        raise Rejected(f"non-numeric version {version!r}: {error}") from error


def _version_bump(old: str, new: str) -> tuple[str, list[int], list[int]]:
    old_parts, new_parts = _semver_parts(old), _semver_parts(new)
    while len(old_parts) < 3:
        old_parts.append(0)
    while len(new_parts) < 3:
        new_parts.append(0)
    if new_parts == old_parts:
        raise Rejected(f"version {old} -> {new} is not an update")
    if new_parts < old_parts:
        raise Rejected(f"version {old} -> {new} is a downgrade")
    kind = "major" if new_parts[0] != old_parts[0] else ("minor" if new_parts[1] != old_parts[1] else "patch")
    return kind, old_parts, new_parts


def _patch_changed_pairs(patch: str) -> list[tuple[str, str]]:
    """Extract (-old, +new) line pairs from a unified diff patch body.

    Returns [] when the patch has no balanced -/+ line pairs (empty diffs,
    pure renames, mode-only or binary changes); every caller treats that as
    a rejection, never as silent acceptance.
    """
    removed: list[str] = []
    added: list[str] = []
    for line in patch.splitlines():
        if line.startswith("@@") or line.startswith("---") or line.startswith("+++"):
            continue
        if line.startswith("-") and not line.startswith("---"):
            removed.append(line[1:])
        elif line.startswith("+") and not line.startswith("+++"):
            added.append(line[1:])
    if not removed or len(removed) != len(added):
        return []
    return list(zip(removed, added))


def _manifest_version(spec: str) -> str:
    """Extract the concrete version from a Cargo requirement string.

    Exact pins ("=1.2.3") and bare versions ("1.2.3") are attributable to a
    lock entry; range requirements are not, and are rejected rather than
    guessed.
    """
    spec = spec.strip()
    if spec.startswith("="):
        return spec[1:].strip()
    if re.match(r"^\d", spec):
        return spec
    raise Rejected(f"unrecognized version spec {spec!r}; only exact or bare versions are attributable")


def classify_cargo(
    files: list[dict],
    main_toml: str,
    main_lock: str,
    registry_lookup,
) -> str:
    """Validate a Cargo PR's file set and diffs; returns 'cargo' or raises."""
    names = sorted(f["filename"] for f in files)
    if names != ["Cargo.lock", "Cargo.toml"]:
        raise Rejected(f"cargo updates may only touch Cargo.toml and Cargo.lock, saw {names}")

    toml_patch = next(f["patch"] for f in files if f["filename"] == "Cargo.toml")
    lock_patch = next(f["patch"] for f in files if f["filename"] == "Cargo.lock")

    # The package's own version must not change here; that is the separate
    # version-bump flow's job.
    for before, after in _patch_changed_pairs(toml_patch):
        own_before = OWN_PACKAGE_VERSION.match(before)
        own_after = OWN_PACKAGE_VERSION.match(after)
        if own_before and own_after and before in main_toml.split("[dependencies]")[0]:
            raise Rejected("the package's own version must not change in a dependency update")
        if (own_before is None) != (own_after is None):
            raise Rejected("the package's own version line was added or removed")

    # Dependency declarations: parse every changed pair from the manifest.
    # A manifest line may change ONLY its version value: any other edit
    # (features, optional, rename, reformat) is a non-attributable change
    # and is rejected.
    changed: dict[str, tuple[str, str]] = {}
    for before, after in _patch_changed_pairs(toml_patch):
        old_dep = DEP_LINE.match(before.strip()) or DEP_TABLE_LINE.match(before.strip())
        new_dep = DEP_LINE.match(after.strip()) or DEP_TABLE_LINE.match(after.strip())
        if old_dep is None or new_dep is None:
            raise Rejected(f"unrecognized manifest change: {before!r} -> {after!r}")
        if old_dep.group("name") != new_dep.group("name"):
            raise Rejected(f"dependency renamed: {before!r} -> {after!r}")
        if before.replace(old_dep.group("version"), new_dep.group("version"), 1) != after:
            raise Rejected(
                f"manifest line for {old_dep.group('name')} changes more than "
                f"its version: {before!r} -> {after!r}"
            )
        name = old_dep.group("name")
        if name in changed:
            raise Rejected(f"dependency {name} changed more than once")
        changed[name] = (
            _manifest_version(old_dep.group("version")),
            _manifest_version(new_dep.group("version")),
        )

    if not changed:
        raise Rejected("no dependency version change found in Cargo.toml")

    # Version provenance: the new version must exist upstream, unyanked, and
    # be a minor or patch increase.
    for name, (old, new) in changed.items():
        kind, _, _ = _version_bump(old, new)
        if kind == "major":
            raise Rejected(f"{name}: major updates require manual review")
        entry = registry_lookup(name, new)
        if entry is None:
            raise Rejected(f"{name}: version {new} is not published upstream")
        if entry.get("yanked"):
            raise Rejected(f"{name}: version {new} is yanked upstream")

    # The lock diff may only move versions of crates named in the manifest
    # diff, consistently with it.
    lock_changes: dict[str, tuple[str, str]] = {}
    for before, after in _patch_changed_pairs(lock_patch):
        lock_before = re.match(r'^version\s*=\s*"([^"]+)"$', before.strip())
        lock_after = re.match(r'^version\s*=\s*"([^"]+)"$', after.strip())
        if lock_before is None or lock_after is None:
            raise Rejected(f"lock diff may only move versions, saw {before!r} -> {after!r}")
        # Attribute the version change to a crate by locating the block in
        # the surrounding lock content: the old version pre-merge, or — for
        # an already-merged tree under marker-based resume — the new one.
        crate = _lock_crate_for_version(main_lock, lock_before.group(1))
        if crate is None:
            crate = _lock_crate_for_version(main_lock, lock_after.group(1))
        if crate is None:
            raise Rejected(f"lock version change {before!r} is not attributable")
        if crate in lock_changes:
            raise Rejected(f"lock version for {crate} changed more than once")
        lock_changes[crate] = (lock_before.group(1), lock_after.group(1))

    for crate, (old, new) in lock_changes.items():
        if crate not in changed:
            raise Rejected(f"lock moved {crate} but the manifest did not change it")
        if changed[crate] != (old, new):
            raise Rejected(f"lock/manifest version mismatch for {crate}: {changed[crate]} vs {(old, new)}")
    for crate in changed:
        if crate not in lock_changes:
            raise Rejected(f"manifest changed {crate} but Cargo.lock did not move")
    return "cargo"


def _lock_crate_for_version(main_lock: str, version: str) -> str | None:
    """Find the crate whose version block a lock diff line belongs to.

    Returns the crate when exactly one package block carries the old version,
    so the diff line is attributable; ambiguous or unknown versions fail.
    """
    matches = [
        match.group("name")
        for match in LOCK_PACKAGE_BLOCK.finditer(main_lock)
        if match.group("version") == version
    ]
    if len(matches) == 1:
        return matches[0]
    return None


def classify_actions(files: list[dict], tag_lookup) -> str:
    """Validate an Actions PR's file set and diffs; returns 'github_actions'."""
    for entry in files:
        if not entry["filename"].startswith(".github/workflows/"):
            raise Rejected(f"actions updates may only touch workflows, saw {entry['filename']}")
        pairs = _patch_changed_pairs(entry.get("patch") or "")
        if not pairs:
            raise Rejected(
                f"workflow file {entry['filename']!r} carries no parsable "
                "use-line replacement (empty, binary, rename, or unequal "
                "diff sides are not attributable)"
            )
        for before, after in pairs:
            old_use = USES_LINE.match(before)
            new_use = USES_LINE.match(after)
            if old_use is None or new_use is None:
                raise Rejected(f"unrecognized workflow change: {before!r} -> {after!r}")
            if old_use.group("action") != new_use.group("action"):
                raise Rejected(f"action path changed: {old_use.group('action')} -> {new_use.group('action')}")
            old_ref, new_ref = old_use.group("ref"), new_use.group("ref")
            if not SHA_RE.match(new_ref):
                raise Rejected(f"new reference for {new_use.group('action')} is not a full SHA: {new_ref!r}")
            old_comment = old_use.group("comment")
            if not SHA_RE.match(old_ref) or old_comment is None:
                raise Rejected(
                    f"previous reference for {new_use.group('action')} "
                    f"({old_ref!r}) is not a fully pinned SHA with a version "
                    "comment; the update's version delta is unverifiable"
                )
            comment = new_use.group("comment")
            if comment is None:
                raise Rejected(f"new pin for {new_use.group('action')} carries no version comment")
            # Provenance first: the version comment must resolve to the
            # pinned SHA on the action's repository before anything else is
            # judged about the update.
            resolved = tag_lookup(new_use.group("action"), comment)
            if resolved != new_ref:
                raise Rejected(
                    f"version comment {comment} does not resolve to the pinned SHA for {new_use.group('action')}"
                )
            old_kind, _, _ = _version_bump(old_comment, comment)
            if old_kind == "major":
                raise Rejected(f"{new_use.group('action')}: major updates require manual review")
    if not files:
        raise Rejected("no workflow changes found")
    return "github_actions"


def check_pull_eligibility(
    api,
    repo: str,
    pr_number: int,
    *,
    required_jobs: list[str],
    registry_lookup,
    tag_lookup,
    main_branch: str = "main",
    expected_head_sha: str | None = None,
) -> Verdict:
    """Fetch one PR's metadata and decide eligibility end to end."""
    pr = api.get(f"/repos/{repo}/pulls/{pr_number}")
    head_sha = (pr.get("head") or {}).get("sha")
    if pr.get("user", {}).get("login") != DEPENDABOT_ACTOR:
        raise Rejected(f"author {pr.get('user', {}).get('login')!r} is not {DEPENDABOT_ACTOR}")
    if pr.get("state") != "open":
        raise Rejected(f"pull request state is {pr.get('state')!r}")
    if pr.get("draft"):
        raise Rejected("pull request is a draft")
    if (pr.get("base") or {}).get("ref") != main_branch:
        raise Rejected(f"base branch is {(pr.get('base') or {}).get('ref')!r}, not {main_branch!r}")
    head_repo = ((pr.get("head") or {}).get("repo") or {}).get("full_name")
    base_repo = ((pr.get("base") or {}).get("repo") or {}).get("full_name")
    if head_repo != base_repo:
        raise Rejected(f"head repository {head_repo!r} is not the base repository")
    if expected_head_sha is not None and head_sha != expected_head_sha:
        raise Rejected(f"head moved: expected {expected_head_sha}, found {head_sha}")

    files = api.get_all_pages(f"/repos/{repo}/pulls/{pr_number}/files")
    main_toml = api.get_contents(main_branch, "Cargo.toml") or ""
    main_lock = api.get_contents(main_branch, "Cargo.lock") or ""
    names = {entry["filename"] for entry in files}
    if names == {"Cargo.toml", "Cargo.lock"}:
        ecosystem = classify_cargo(files, main_toml, main_lock, registry_lookup)
    elif all(name.startswith(".github/workflows/") for name in names) and names:
        ecosystem = classify_actions(files, tag_lookup)
    else:
        raise Rejected(f"mixed or unrecognized file set: {sorted(names)}")

    runs = api.get(f"/repos/{repo}/commits/{head_sha}/check-runs")
    by_name = {run["name"]: run for run in runs.get("check_runs", [])}
    for job in required_jobs:
        run = by_name.get(job)
        if run is None:
            raise Rejected(f"required job {job} has no check run on the head commit")
        if run.get("status") != "completed":
            raise Rejected(f"required job {job} is {run.get('status')!r}, not completed")
        if run.get("conclusion") != "success":
            raise Rejected(f"required job {job} concluded {run.get('conclusion')!r}")
    extra_runs = [name for name in by_name if name not in required_jobs]
    for name in extra_runs:
        run = by_name[name]
        if run.get("status") != "completed" or run.get("conclusion") != "success":
            raise Rejected(f"non-required job {name} is not green")

    return Verdict(True, ecosystem, "eligible", pr_number, head_sha)
