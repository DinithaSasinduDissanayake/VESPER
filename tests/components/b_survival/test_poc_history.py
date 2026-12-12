"""Tests for poc_history: git-history parsing and the as-known PoC rebuild."""

import numpy as np
import pandas as pd

from vesper.components.b_survival.poc_history import (
    COMMIT_MARK,
    as_known_landmark,
    mark_deleted,
    parse_history,
    snapshot_repo_ids,
)


def repo_lines(repo_id, name, created, owner_id=999, fork="false"):
    return [
        "+    {",
        f'+        "id": {repo_id},',
        f'+        "name": "{name}",',
        f'+        "full_name": "user\\/{name}",',
        '+        "owner": {',
        '+            "login": "user",',
        f'+            "id": {owner_id},',
        "+        },",
        f'+        "fork": {fork},',
        f'+        "created_at": "{created}",',
        "+    }",
    ]


def commit(day, path, *repos):
    lines = [f"{COMMIT_MARK}abc{day} {day}T10:00:00+09:00"]
    lines += [f"diff --git a/{path} b/{path}", f"--- a/{path}", f"+++ b/{path}", "@@ -0,0 +1 @@"]
    for repo in repos:
        lines += repo
    return [line + "\n" for line in lines]


HISTORY = (
    commit("2024-08-03", "2024/CVE-2024-0001.json", repo_lines(11, "poc-a", "2024-08-02T05:00:00Z"))
    + commit(
        "2024-08-10",
        "2024/CVE-2024-0001.json",
        repo_lines(11, "poc-a-renamed", "2024-08-02T05:00:00Z"),  # re-added, same id
        repo_lines(12, "poc-b", "2024-08-09T05:00:00Z", fork="true"),
    )
    + commit(
        "2024-08-20", "2024/CVE-2024-0002.json", repo_lines(21, "poc-c", "2024-07-01T00:00:00Z")
    )
)


def test_the_first_listing_and_the_repo_fields_are_read():
    table = parse_history(HISTORY).set_index(["cve_id", "repo_id"])
    assert len(table) == 3
    first = table.loc[("CVE-2024-0001", 11)]
    assert first["first_listed"] == pd.Timestamp("2024-08-03T01:00:00Z")
    assert first["full_name"] == "user/poc-a"  # the name when first listed
    assert first["created_at"] == pd.Timestamp("2024-08-02T05:00:00Z")
    assert bool(table.loc[("CVE-2024-0001", 12), "fork"])
    # The owner's id is never taken for a repo id
    assert 999 not in table.index.get_level_values("repo_id")


def test_repos_gone_from_the_snapshot_are_marked_deleted():
    listings = parse_history(HISTORY)
    snapshot = snapshot_repo_ids({"CVE-2024-0001": [{"id": 11}], "CVE-2024-0002": []})
    marked = mark_deleted(listings, snapshot).set_index("repo_id")
    assert marked.loc[11, "in_snapshot"]
    assert not marked.loc[12, "in_snapshot"]
    assert not marked.loc[21, "in_snapshot"]


def landmark_table():
    out = pd.DataFrame(
        {
            "cve_id": ["CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"],
            "published_at": pd.to_datetime(["2024-08-01"] * 3, utc=True),
            "exploitdb_by_L": [True, False, False],
            "github_poc_by_L": [False, True, False],
            "github_poc_repo_count_by_L": [0, 5, 0],
            "days_since_first_poc_at_L": [np.nan, 3.0, np.nan],
        }
    )
    return out


def test_as_known_counts_only_repos_listed_by_publication_plus_L():
    listings = parse_history(HISTORY)
    result = as_known_landmark(landmark_table(), 7, listings).set_index("cve_id")
    # CVE-0001: listed 2024-08-03 (day 2) -> known by day 7; the fork is left out
    assert result.loc["CVE-2024-0001", "github_poc_by_L"]
    assert result.loc["CVE-2024-0001", "github_poc_repo_count_by_L"] == 1
    assert result.loc["CVE-2024-0001", "days_since_first_poc_at_L"] == 5
    # CVE-0002: the repo was created before publication but listed on day 19
    assert not result.loc["CVE-2024-0002", "github_poc_by_L"]
    assert result.loc["CVE-2024-0002", "github_poc_repo_count_by_L"] == 0
    assert np.isnan(result.loc["CVE-2024-0002", "days_since_first_poc_at_L"])
    # Columns other than the PoC ones are unchanged
    assert result.loc["CVE-2024-0001", "exploitdb_by_L"]


def test_a_repo_deleted_later_still_counts_when_it_was_listed_in_time():
    listings = mark_deleted(parse_history(HISTORY), set())  # every repo deleted
    result = as_known_landmark(landmark_table(), 30, listings).set_index("cve_id")
    assert result.loc["CVE-2024-0002", "github_poc_by_L"]  # listed day 19 <= 30
    assert result.loc["CVE-2024-0001", "github_poc_repo_count_by_L"] == 1
