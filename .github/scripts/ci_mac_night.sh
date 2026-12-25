#!/bin/sh
# ci_mac_night.sh - has a nightly macOS job of the last hours already got a runner?  For the second try of the night (ci.yml): prints
# "done" when a scheduled run of ci.yml of the last MAC_NIGHT_HOURS hours (default 4) has a job "macOS 15..." that ran to an end
# (success or failure) on a runner, else "run".  On any doubt (no gh, an error of the API) it prints "run".
# Needs GH_TOKEN with actions: read, GITHUB_REPOSITORY, GITHUB_RUN_ID.  tests/run_ci_changes_test.sh runs it with a fake gh.
set -u
since=$(( $(date +%s) - ${MAC_NIGHT_HOURS:-4} * 3600 ))
ids=$(gh api "repos/${GITHUB_REPOSITORY:?}/actions/workflows/ci.yml/runs?event=schedule&per_page=10" \
    --jq ".workflow_runs[] | select((.created_at | fromdateiso8601) >= $since) | .id") || { echo run; exit 0; }
for id in $ids; do
    [ "$id" = "${GITHUB_RUN_ID:-}" ] && continue
    n=$(gh api "repos/$GITHUB_REPOSITORY/actions/runs/$id/jobs?filter=all&per_page=100" \
        --jq '[.jobs[] | select((.name | startswith("macOS 15")) and ((.runner_name // "") != "") and (.conclusion == "success" or .conclusion == "failure"))] | length') || continue
    case "$n" in
        ''|0|*[!0-9]*) ;;
        *) echo "ci_mac_night.sh: run $id already ran the macOS job" >&2; echo done; exit 0 ;;
    esac
done
echo run
