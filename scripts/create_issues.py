"""Create GitHub labels, milestones, and task issues from tasks.json."""

import argparse
import json
import subprocess
import sys
from datetime import date, timedelta
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
TASKS_PATH = ROOT / "scripts" / "tasks.json"
MILESTONE_OFFSETS = {"M0": -30, "M1": -21, "M2": -14, "M3": -7, "M4": 0}
LABELS = {
    **{f"member-{number}": "1D76DB" for number in range(1, 5)},
    **{f"M{phase}": "0E8A16" for phase in range(5)},
    "blocked": "B60205",
    "needs-review": "FBCA04",
}


def load_tasks() -> dict[str, Any]:
    """Load the project task configuration."""
    with TASKS_PATH.open(encoding="utf-8") as task_file:
        return json.load(task_file)


def command(args: list[str], manual: str) -> str | None:
    """Run one gh command, printing recovery guidance rather than aborting."""
    try:
        result = subprocess.run(
            args, check=True, capture_output=True, text=True, encoding="utf-8"
        )
    except (OSError, subprocess.CalledProcessError) as error:
        detail = getattr(error, "stderr", None) or str(error)
        print(f"Could not run {' '.join(args)}: {detail.strip()}\nManual step: {manual}")
        return None
    return result.stdout.strip()


def milestone_due_dates(deadline_text: str) -> dict[str, str] | None:
    """Compute milestone due dates from the final deadline when it is a real date."""
    try:
        deadline = date.fromisoformat(deadline_text)
    except ValueError:
        return None
    return {
        milestone: (deadline + timedelta(days=offset)).isoformat()
        for milestone, offset in MILESTONE_OFFSETS.items()
    }


def create_issues(dry_run: bool) -> int:
    """Preview or create the labels, milestones, and task issues."""
    config = load_tasks()
    due_dates = milestone_due_dates(config["deadline"])
    tasks = config["tasks"]
    if dry_run:
        print(f"Deadline: {config['deadline']}")
        if due_dates is None:
            print("Milestone due dates: Day offsets only (DEADLINE is a placeholder).")
        else:
            print("Milestone due dates use offsets -30, -21, -14, -7, and 0 days from DEADLINE.")
        for label in LABELS:
            print(f"LABEL {label}")
        for milestone in MILESTONE_OFFSETS:
            due = (
                due_dates[milestone]
                if due_dates
                else "Day offset; set after deadline confirmation"
            )
            print(f"MILESTONE {milestone} - due {due}")
        for task in tasks:
            print(
                f"ISSUE [{task['id']}] {task['title']} "
                f"(member-{task['member']}, {task['milestone']})"
            )
        return 0

    repo = command(
        ["gh", "repo", "view", "--json", "nameWithOwner", "--jq", ".nameWithOwner"],
        "Run `gh repo set-default` for this repository and authenticate with `gh auth login`.",
    )
    if repo is None:
        return 1
    for label, color in LABELS.items():
        command(
            ["gh", "label", "create", label, "--color", color, "--force"],
            f"Create label `{label}` in {repo}.",
        )
    for milestone in MILESTONE_OFFSETS:
        if due_dates is None:
            print(
                f"Manual step: create milestone `{milestone}` in {repo}; "
                "DEADLINE is still YYYY-MM-DD."
            )
            continue
        command(
            [
                "gh",
                "api",
                f"repos/{repo}/milestones",
                "-f",
                f"title={milestone}",
                "-f",
                f"due_on={due_dates[milestone]}T23:59:59Z",
            ],
            f"Create milestone `{milestone}` with due date {due_dates[milestone]} in {repo}.",
        )

    existing_text = command(
        ["gh", "issue", "list", "--state", "all", "--json", "title", "--limit", "1000"],
        f"List existing issue titles in {repo} before creating tasks.",
    )
    if existing_text is None:
        print(
            "Issue creation skipped to avoid duplicates because existing titles "
            "could not be checked."
        )
        return 1
    existing_titles = {item["title"] for item in json.loads(existing_text)}
    for task in tasks:
        title = task["title"]
        if title in existing_titles:
            print(f"Skipping existing issue: {title}")
            continue
        body = (
            f"**Task ID:** {task['id']}\n\n{task['details']}\n\n"
            f"**Owner:** member {task['member']}\n"
            f"**Dependencies:** {', '.join(task['depends_on']) or 'none'}\n"
        )
        command(
            [
                "gh",
                "issue",
                "create",
                "--title",
                title,
                "--body",
                body,
                "--label",
                f"member-{task['member']},{task['milestone']}",
            ],
            f"Create issue `{title}` in {repo} with labels "
            f"`member-{task['member']}` and `{task['milestone']}`.",
        )
    return 0


def main() -> int:
    """Parse command-line options and run the issue setup."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true", help="print planned changes only")
    args = parser.parse_args()
    return create_issues(args.dry_run)


if __name__ == "__main__":
    sys.exit(main())
