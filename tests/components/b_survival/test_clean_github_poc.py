"""Tests for clean_github_poc.py."""

import json

import pandas as pd

from vesper.components.b_survival.clean_github_poc import clean_github_poc, read_poc_files


def repo(name, created, fork=False, stars=0):
    return {"full_name": name, "fork": fork, "created_at": created, "stargazers_count": stars}


def test_forks_are_dropped_and_counted():
    files = {
        "CVE-2024-0001": [
            repo("copy/x", "2024-01-01T00:00:00Z", fork=True),
            repo("orig/x", "2024-02-01T00:00:00Z"),
        ]
    }

    table, report = clean_github_poc(files)

    assert report["repos_dropped_fork"] == 1
    assert table.loc[0, "first_repo"] == "orig/x"
    assert table.loc[0, "github_poc_repos"] == 1


def test_the_earliest_date_wins_with_its_star_count():
    files = {
        "CVE-2024-0002": [
            repo("late/x", "2024-05-01T00:00:00Z", stars=50),
            repo("early/x", "2024-03-01T10:00:00Z", stars=7),
        ]
    }

    table, _ = clean_github_poc(files)

    assert len(table) == 1
    assert table.loc[0, "github_poc_date"] == pd.Timestamp("2024-03-01T10:00:00Z")
    assert table.loc[0, "first_repo_stars"] == 7
    assert table.loc[0, "github_poc_repos"] == 2


def test_bad_cve_ids_are_dropped_and_counted():
    files = {"CVE-2024-340": [repo("a/b", "2024-01-01T00:00:00Z")], "CVE-2024-3400": []}

    table, report = clean_github_poc(files)

    assert report["files_dropped_invalid_cve_id"] == 1
    assert "CVE-2024-340" not in set(table["cve_id"])


def test_empty_and_unreadable_files_are_dropped(tmp_path):
    year = tmp_path / "2024"
    year.mkdir()
    (year / "CVE-2024-1111.json").write_text("")
    (year / "CVE-2024-2222.json").write_text("{not json")
    (year / "CVE-2024-3333.json").write_text("[]")
    (year / "CVE-2024-4444.json").write_text(json.dumps([repo("a/b", "2024-01-01T00:00:00Z")]))

    table, report = clean_github_poc(read_poc_files(tmp_path))

    assert report["files_dropped_empty_or_unreadable"] == 3
    assert table["cve_id"].tolist() == ["CVE-2024-4444"]


def test_bad_dates_and_duplicate_repos_are_dropped():
    files = {
        "CVE-2024-0005": [
            repo("a/b", "not a date"),
            repo("c/d", "2024-01-01T00:00:00Z"),
            repo("c/d", "2024-01-01T00:00:00Z"),
        ]
    }

    table, report = clean_github_poc(files)

    assert report["repos_dropped_bad_date"] == 1
    assert report["repos_dropped_duplicate"] == 1
    assert table.loc[0, "github_poc_repos"] == 1


def test_dates_after_the_snapshot_are_flagged_not_dropped():
    files = {"CVE-2026-0006": [repo("a/b", "2026-11-01T00:00:00Z")]}

    table, report = clean_github_poc(files)

    assert bool(table.loc[0, "after_snapshot"])
    assert report["flagged_after_snapshot"] == 1
