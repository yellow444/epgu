"""Refresh the legacy 14-day snapshot or publish weekly traffic badges."""

import argparse
import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


REPOSITORY = "yellow444/epgu"
OUTPUT = Path(__file__).resolve().parents[1] / "docs" / "metrics"
WEEKLY_REPOSITORIES = ("epgu", "epgu-bell", "python-epgu")
BADGE_BRANCH = "traffic-badges"


def read_metric(metric, token, repository=REPOSITORY):
    request = Request(
        f"https://api.github.com/repos/{repository}/traffic/{metric}?per=day",
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "User-Agent": "epgu-repository-traffic",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    with urlopen(request, timeout=30) as response:
        result = json.load(response)
    for field in ("count", "uniques"):
        if type(result.get(field)) is not int or result[field] < 0:
            raise ValueError(f"Invalid {metric} {field}")
    if result["uniques"] > result["count"]:
        raise ValueError(f"Invalid {metric} unique count")
    if not isinstance(result.get(metric), list):
        raise ValueError(f"Missing dated {metric} data")
    return result


def fetch_metric(metric, token):
    result = read_metric(metric, token)
    days = result.get(metric)
    if not isinstance(days, list) or not days:
        raise ValueError(f"Missing dated {metric} data; preserving previous snapshot")
    timestamps = sorted(datetime.fromisoformat(day["timestamp"].replace("Z", "+00:00")) for day in days)
    return {
        "count": result["count"],
        "uniques": result["uniques"],
        "firstReturnedDayUtc": timestamps[0].date().isoformat(),
        "lastReturnedDayUtc": timestamps[-1].date().isoformat(),
    }


def write_artifacts(output, artifacts):
    output.mkdir(parents=True, exist_ok=True)
    for name, artifact in artifacts.items():
        temporary = output / f".{name}.tmp"
        temporary.write_text(json.dumps(artifact, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        temporary.replace(output / name)


def recent_count(rows, start, end):
    counts = {}
    for row in rows:
        day = datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00")).astimezone(timezone.utc).date()
        count = row["count"]
        if type(count) is not int or count < 0 or day in counts:
            raise ValueError("Invalid daily traffic count")
        counts[day] = count
    return sum(count for day, count in counts.items() if start <= day < end)


def publish_weekly(worktree, token):
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GCM_INTERACTIVE="Never")

    def git(*args, capture=False, check=True):
        return subprocess.run(
            ["git", "-C", str(worktree), *args], env=env, text=True,
            capture_output=capture, check=check,
        )

    root = Path(git("rev-parse", "--show-toplevel", capture=True).stdout.strip()).resolve()
    branch = git("symbolic-ref", "--short", "HEAD", capture=True).stdout.strip()
    remote = git("remote", "get-url", "--push", "origin", capture=True).stdout.strip()
    if (root != worktree.resolve() or branch != BADGE_BRANCH or remote not in {
        "https://github.com/yellow444/epgu.git", "https://yellow444@github.com/yellow444/epgu.git",
    } or git("status", "--porcelain", capture=True).stdout):
        raise ValueError("Use a clean traffic-badges worktree for yellow444/epgu")

    if not token:
        credential = subprocess.run(
            ["git", "-C", str(worktree), "credential", "fill"],
            env=env, text=True, input="protocol=https\nhost=github.com\nusername=yellow444\n\n",
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True,
        )
        token = next((line[9:] for line in credential.stdout.splitlines() if line.startswith("password=")), "")
        if not token:
            raise ValueError("GitHub credentials are unavailable")

    end = datetime.now(timezone.utc).date()
    start = end - timedelta(days=7)
    last_day = end - timedelta(days=1)
    badges = {}
    for repo in WEEKLY_REPOSITORIES:
        totals = {
            metric: recent_count(read_metric(metric, token, f"yellow444/{repo}")[metric], start, end)
            for metric in ("clones", "views")
        }
        badges[f"{repo}.json"] = {
            "schemaVersion": 1,
            "label": f"GitHub 7 дн. по {last_day:%d.%m} UTC",
            "message": f"клоны {totals['clones']} · просмотры {totals['views']}",
            "color": "blue",
        }

    branch_ref = f"refs/heads/{BADGE_BRANCH}"
    if git("ls-remote", "--heads", "origin", branch_ref, capture=True).stdout:
        git("fetch", "--no-tags", "origin", branch_ref)
        git("merge", "--ff-only", "FETCH_HEAD")
    write_artifacts(worktree, badges)
    git("add", "--", *badges)
    diff_status = git("diff", "--cached", "--quiet", check=False).returncode
    if diff_status == 1:
        git("commit", "-m", f"Update weekly GitHub traffic through {last_day.isoformat()} UTC")
    elif diff_status:
        raise ValueError("Could not verify the staged badges")
    git("push", "origin", f"HEAD:{branch_ref}")
    for repo, badge in badges.items():
        print(f"{repo}: {badge['label']}, {badge['message']}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--publish-weekly", type=Path, metavar="WORKTREE")
    args = parser.parse_args()
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if args.publish_weekly:
        try:
            publish_weekly(args.publish_weekly, token)
        except HTTPError as error:
            print(f"GitHub traffic HTTP {error.code}.", file=sys.stderr)
            return 1
        except (URLError, ValueError, KeyError, TypeError, OSError, subprocess.CalledProcessError):
            print("Weekly badge refresh failed. Check the credential, worktree and Git output.", file=sys.stderr)
            return 1
        return 0
    if not token:
        print("Set GH_TOKEN with repository Administration: read; no token is saved.", file=sys.stderr)
        return 1
    try:
        metrics = {name: fetch_metric(name, token) for name in ("views", "clones")}
    except HTTPError as error:
        print(f"GitHub traffic HTTP {error.code}; existing snapshots unchanged.", file=sys.stderr)
        return 1
    except (URLError, ValueError, KeyError, TypeError, OSError):
        print("GitHub traffic unavailable or invalid; existing snapshots unchanged.", file=sys.stderr)
        return 1
    updated = datetime.now(timezone.utc).isoformat(timespec="seconds")
    snapshot = {"repository": REPOSITORY, "updatedAtUtc": updated, "window": "GitHub rolling last 14 days, not lifetime totals", **metrics}
    artifacts = {"snapshot.json": snapshot}
    for name, metric in metrics.items():
        artifacts[f"{name}.json"] = {
            "schemaVersion": 1,
            "label": f"{name} / 14d @ {updated[:10]}",
            "message": str(metric["count"]),
            "color": "blue" if name == "views" else "blueviolet",
        }
    write_artifacts(OUTPUT, artifacts)
    print(f"Traffic snapshot updated: views={metrics['views']['count']}, clones={metrics['clones']['count']}; {updated}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
