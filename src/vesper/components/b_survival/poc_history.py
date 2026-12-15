"""When nomi-sec first listed each PoC repo, from the git history of PoC-in-GitHub.

The cleaned PoC data comes from one snapshot, which holds only repos that still
existed then. The full git history also shows repos that were listed and later
removed (deleted, made private or dropped by nomi-sec), and the day each repo
was first listed. That day is what a user of nomi-sec could have known.

Repos are matched by their GitHub id, which stays the same when a repo is
renamed or moves to another owner.

The history clone lives in data/raw/github_poc_history/ (git clone of
https://github.com/nomi-sec/PoC-in-GitHub.git with every commit). The shallow
clone in data/raw/github_poc/ is not touched.
"""

import json
import re
import subprocess

import pandas as pd

from vesper.components.b_survival.poc_features import poc_features_at

HISTORY_FOLDER = "github_poc_history"
CLONE_FOLDER = "PoC-in-GitHub"
LISTINGS_FILE_NAME = "github_poc_listings.csv"

COMMIT_MARK = "@@@commit "
FILE_PATTERN = re.compile(r"^\+\+\+ b/(?:\d{4}/)?(CVE-\d{4}-\d+)\.json$")
FIELD_PATTERN = re.compile(r'^\+\s*"(id|full_name|fork|created_at|owner)"\s*:\s*(.*?),?\s*$')


def _value(text):
    text = text.strip()
    if text.endswith("{"):
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return text.strip('"')


def parse_history(lines):
    """Parse `git log -p --reverse` output (see history_log_command).

    Returns one row per (cve_id, repo_id) seen as an ADDED repo object, with
    the date of the first commit that added it, plus full_name, fork and
    created_at as written then.
    """
    first = {}
    commit_day = None
    cve_id = None
    record, in_owner = None, False

    def emit():
        if record and cve_id and record.get("id") is not None:
            key = (cve_id, record["id"])
            if key not in first:
                first[key] = {
                    "cve_id": cve_id,
                    "repo_id": record["id"],
                    "full_name": record.get("full_name"),
                    "fork": record.get("fork"),
                    "created_at": record.get("created_at"),
                    "first_listed": commit_day,
                }

    for raw in lines:
        line = raw.rstrip("\n")
        if line.startswith(COMMIT_MARK):
            emit()
            record, in_owner = None, False
            commit_day = line[len(COMMIT_MARK) :].split()[1]
            continue
        if line.startswith("diff --git"):
            emit()
            record, in_owner, cve_id = None, False, None
            continue
        match = FILE_PATTERN.match(line)
        if match:
            cve_id = match.group(1)
            continue
        if line.startswith("@@"):
            emit()
            record, in_owner = None, False
            continue
        if not line.startswith("+") or line.startswith("+++"):
            continue
        body = line[1:].strip()
        if in_owner:
            if body.startswith("}"):
                in_owner = False
            continue
        field = FIELD_PATTERN.match(line)
        if not field:
            continue
        name, value = field.group(1), _value(field.group(2))
        if name == "owner":
            in_owner = True
        elif name == "id":
            emit()
            record = {"id": value}
        elif record is not None:
            record.setdefault(name, value)
    emit()

    table = pd.DataFrame(
        list(first.values()),
        columns=["cve_id", "repo_id", "full_name", "fork", "created_at", "first_listed"],
    )
    table["first_listed"] = pd.to_datetime(table["first_listed"], utc=True)
    table["created_at"] = pd.to_datetime(table["created_at"], errors="coerce", utc=True)
    return table


def history_log_command(until_commit):
    """git log of every CVE file up to the snapshot commit, oldest commit first."""
    return [
        "git",
        "log",
        until_commit,
        "--reverse",
        "--no-renames",
        "--unified=0",
        "-p",
        f"--format={COMMIT_MARK}%H %cI",
        "--",
        "*.json",
    ]


def read_history(clone_dir, until_commit):
    """Run the git log and parse it while it streams."""
    process = subprocess.Popen(
        history_log_command(until_commit),
        cwd=clone_dir,
        stdout=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    table = parse_history(process.stdout)
    if process.wait() != 0:
        raise RuntimeError("git log of the PoC history failed")
    return table


def snapshot_repo_ids(files):
    """{(cve_id, repo_id)} of the snapshot files (read_poc_files output)."""
    pairs = set()
    for cve_id, repos in files.items():
        for repo in repos or []:
            if isinstance(repo, dict) and repo.get("id") is not None:
                pairs.add((cve_id, repo["id"]))
    return pairs


def mark_deleted(listings, snapshot_pairs):
    """Add in_snapshot: False for a repo listed once but gone from the snapshot."""
    keys = zip(listings["cve_id"], listings["repo_id"], strict=True)
    return listings.assign(in_snapshot=[key in snapshot_pairs for key in keys])


def read_listings(path):
    """The cached (CVE, repo) listings written by landmark_checks.py, dates as UTC."""
    listings = pd.read_csv(path)
    for column in ("first_listed", "created_at"):
        listings[column] = pd.to_datetime(listings[column], format="ISO8601", utc=True)
    return listings


def as_known_repos(listings):
    """The listings as a repo table for poc_features_at: a repo is known from the
    day nomi-sec first listed it, deleted or not. Forks are left out, as in the
    cleaned snapshot."""
    kept = listings[listings["fork"] != True]  # noqa: E712 (fork may be missing)
    return kept[["cve_id", "first_listed"]].rename(columns={"first_listed": "created_at"})


def as_known_landmark(rows, landmark, listings):
    """Replace the *_by_L PoC columns of landmark rows with the as-known values.

    A repo counts if nomi-sec had listed it on or before publication + L.
    exploitdb_by_L and every other column are left unchanged.
    """
    decision_day = rows["published_at"].dt.normalize() + pd.Timedelta(days=landmark)
    poc = poc_features_at(rows[["cve_id", "published_at"]], as_known_repos(listings), decision_day)
    count = poc["github_poc_repo_count"].to_numpy()
    first = pd.Series(pd.to_datetime(poc["github_poc_date"].to_numpy(), utc=True), index=rows.index)
    result = rows.copy()
    result["github_poc_by_L"] = count > 0
    result["github_poc_repo_count_by_L"] = count
    result["days_since_first_poc_at_L"] = (decision_day - first) / pd.Timedelta(days=1)
    return result
