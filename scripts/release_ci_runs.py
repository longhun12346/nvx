"""Select exact-source release builds, never a pull request's synthetic merge build."""

import argparse
import json
import re
import subprocess

FIELDS = "databaseId,event,headSha,status,conclusion,createdAt,workflowName"
WORKFLOWS = (
    ("fork-ci.yml", "Fork CI", "BINARIES_RUN"),
    ("fork-guest.yml", "Fork guest assets", "GUEST_RUN"),
)


def validate_run(run, revision, workflow_name, expected_id=None):
    run_id = str(run.get("databaseId", ""))
    if not re.fullmatch(r"[1-9][0-9]*", run_id):
        raise ValueError("Release build must have a numeric run ID")
    if expected_id is not None and run_id != str(expected_id):
        raise ValueError("GitHub returned another run than the requested build")
    if run.get("headSha") != revision:
        raise ValueError("Release build ran at another source revision")
    if run.get("event") not in ("push", "workflow_dispatch"):
        raise ValueError("PR checks build synthetic merge commits, not release source")
    if run.get("status") != "completed" or run.get("conclusion") != "success":
        raise ValueError("Release build must have completed successfully")
    if run.get("workflowName") != workflow_name:
        raise ValueError("Release build belongs to another workflow")
    return run_id


def select_run(runs, revision, workflow_name):
    eligible = []
    for run in runs:
        try:
            validate_run(run, revision, workflow_name)
        except ValueError:
            continue
        created = run.get("createdAt", "")
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", created):
            raise ValueError("Release build has no unambiguous creation time")
        eligible.append(run)
    if not eligible:
        raise ValueError(
            f"No successful exact-source {workflow_name} build; dispatch the "
            "workflow at the release commit or supply its explicit run ID"
        )
    return str(max(eligible, key=lambda run: run["createdAt"])["databaseId"])


def gh_json(*arguments):
    return json.loads(subprocess.check_output(["gh", *arguments], text=True))


def resolve_runs(repo, revision, binary_run="", guest_run="", query=gh_json):
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("Release revision must be a full lowercase commit hash")
    resolved = {}
    for (filename, name, output), requested in zip(
        WORKFLOWS, (binary_run, guest_run), strict=True
    ):
        if requested:
            if not re.fullmatch(r"[1-9][0-9]*", requested):
                raise ValueError("Explicit build run IDs must be positive integers")
            run_id = requested
        else:
            runs = query("run", "list", "--repo", repo, "--workflow", filename,
                         "--commit", revision, "--status", "success",
                         "--limit", "100", "--json", FIELDS)
            run_id = select_run(runs, revision, name)
        # Revalidate the individual run even when a list result supplied its ID.
        run = query("run", "view", run_id, "--repo", repo, "--json", FIELDS)
        resolved[output] = validate_run(run, revision, name, run_id)
    return resolved


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--binary-run", default="")
    parser.add_argument("--guest-run", default="")
    args = parser.parse_args()
    runs = resolve_runs(args.repo, args.revision, args.binary_run, args.guest_run)
    for name, run_id in runs.items():
        print(f"{name}={run_id}")
