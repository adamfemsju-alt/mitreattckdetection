#!/usr/bin/env python3
"""Decide whether a scheduled run of the update workflow should do the refresh.

The refresh runs at fixed Swedish times (Europe/Stockholm). GitHub cron is UTC
only and scheduled runs are often late, sometimes by more than an hour, and
can be dropped. So the workflow is scheduled at both the summer and the winter
UTC hour of every slot (plus a couple of later backup hours), and this script:

  1. finds the latest slot at or before now (local time) that is less than
     --window hours old; if there is none, the run is skipped,
  2. skips the run if another run of the workflow already did the refresh after
     that slot (the other UTC hour of the same slot, or a manual run).

Writes "run=true" or "run=false" to $GITHUB_OUTPUT (or stdout).
Manual runs (workflow_dispatch) always run.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import subprocess
import sys
from zoneinfo import ZoneInfo

TZ = ZoneInfo("Europe/Stockholm")
SLOTS = [(6, 30)]  # Swedish local run times (hour, minute)
REFRESH_STEP = "Refresh CSVs from source repositories"


def latest_slot(now: dt.datetime, window: dt.timedelta) -> dt.datetime | None:
    local = now.astimezone(TZ)
    candidates = []
    for days in (0, 1):
        day = (local - dt.timedelta(days=days)).date()
        for h, m in SLOTS:
            candidates.append(dt.datetime(day.year, day.month, day.day, h, m, tzinfo=TZ))
    past = [c for c in candidates if c <= local and local - c < window]
    return max(past) if past else None


def gh_json(path: str):
    out = subprocess.run(["gh", "api", path], check=True, capture_output=True, text=True).stdout
    return json.loads(out)


def already_refreshed(repo: str, workflow: str, run_id: str, since: dt.datetime) -> str | None:
    """Return the URL of an earlier run since `since` whose refresh step ran."""
    stamp = since.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    runs = gh_json(f"repos/{repo}/actions/workflows/{workflow}/runs?created=>={stamp}&per_page=50")
    for run in runs.get("workflow_runs", []):
        if str(run["id"]) == str(run_id):
            continue
        jobs = gh_json(f"repos/{repo}/actions/runs/{run['id']}/jobs")
        for job in jobs.get("jobs", []):
            for step in job.get("steps") or []:
                if step["name"] == REFRESH_STEP and step.get("status") == "completed" \
                        and step.get("conclusion") not in (None, "skipped", "cancelled"):
                    return run["html_url"]
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--event", default=os.environ.get("GITHUB_EVENT_NAME", ""))
    ap.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""))
    ap.add_argument("--workflow", default="update-detections.yml")
    ap.add_argument("--run-id", default=os.environ.get("GITHUB_RUN_ID", ""))
    ap.add_argument("--window", type=float, default=3.0, help="hours after a slot a late run still counts")
    ap.add_argument("--now", help="ISO time to use instead of the clock (testing)")
    ap.add_argument("--no-dedupe", action="store_true", help="skip the GitHub API check (testing)")
    args = ap.parse_args()

    def decide(run: bool, why: str) -> int:
        print(why)
        line = f"run={'true' if run else 'false'}\n"
        if os.environ.get("GITHUB_OUTPUT"):
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as fh:
                fh.write(line)
        else:
            print(line, end="")
        return 0

    if args.event != "schedule":
        return decide(True, f"Event '{args.event}', running.")

    now = dt.datetime.fromisoformat(args.now) if args.now else dt.datetime.now(dt.timezone.utc)
    slot = latest_slot(now, dt.timedelta(hours=args.window))
    local = now.astimezone(TZ).strftime("%Y-%m-%d %H:%M")
    if slot is None:
        return decide(False, f"{local} Swedish time is not within {args.window:g} h after a run time, skipping.")
    label = slot.strftime("%Y-%m-%d %H:%M")
    if not args.no_dedupe:
        try:
            done = already_refreshed(args.repo, args.workflow, args.run_id, slot)
        except Exception as exc:  # noqa: BLE001 - if the API fails, rather run twice than not at all
            print(f"Could not check earlier runs ({exc}); running.")
            done = None
        if done:
            return decide(False, f"The {label} refresh was already done by {done}, skipping.")
    return decide(True, f"{local} Swedish time, doing the {label} refresh.")


if __name__ == "__main__":
    sys.exit(main())
