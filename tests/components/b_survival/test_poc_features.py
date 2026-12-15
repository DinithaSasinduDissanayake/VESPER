"""Leakage tests for poc_features: no PoC after the decision day, in train or test."""

from datetime import date

import pandas as pd

from vesper.components.b_survival.poc_features import (
    DAY0_COLUMNS,
    hide_later_poc,
    poc_features_at,
)
from vesper.components.b_survival.split_data import split_at_cutoff

CUTOFF = date(2024, 7, 1)


def table(rows):
    """rows: (cve_id, published day). Enough columns for split_at_cutoff."""
    out = pd.DataFrame(rows, columns=["cve_id", "published_at"])
    out["published_at"] = pd.to_datetime(out["published_at"], utc=True)
    out["duration_days"] = 400
    out["event"] = 0
    out["already_exploited"] = False
    out["kev_launch_group"] = False
    out["exploit_first_date"] = pd.NaT
    out["exploit_first_date"] = pd.to_datetime(out["exploit_first_date"], utc=True)
    for column, value in (
        ("github_poc_at_publication", False),
        ("poc_before_publication", False),
        ("days_publication_to_poc", float("nan")),
        ("github_poc_repo_count", 0),
    ):
        out[column] = value
    out["github_poc_date"] = pd.Series(pd.NaT, index=out.index, dtype="datetime64[ns, UTC]")
    return out


def repos(rows):
    """rows: (cve_id, created_at)."""
    out = pd.DataFrame(rows, columns=["cve_id", "created_at"])
    out["created_at"] = pd.to_datetime(out["created_at"], utc=True)
    return out


def test_a_poc_one_day_after_the_decision_is_not_seen():
    rows = table([("CVE-2024-0001", "2024-03-10")])
    later = repos([("CVE-2024-0001", "2024-03-11T09:00:00Z")])

    result = poc_features_at(rows, later, "2024-03-10")

    assert pd.isna(result.loc[0, "github_poc_date"])
    assert result.loc[0, "github_poc_repo_count"] == 0
    assert not result.loc[0, "github_poc_at_publication"]


def test_the_count_includes_only_repos_known_at_the_decision():
    rows = table([("CVE-2024-0001", "2024-03-10")])
    three = repos(
        [
            ("CVE-2024-0001", "2024-03-01"),
            ("CVE-2024-0001", "2024-03-10"),
            ("CVE-2024-0001", "2024-04-01"),
        ]
    )

    result = poc_features_at(rows, three, "2024-03-10")

    assert result.loc[0, "github_poc_repo_count"] == 2
    assert bool(result.loc[0, "poc_before_publication"])
    assert result.loc[0, "days_publication_to_poc"] == 0


def test_train_split_never_sees_a_poc_one_day_after_the_cutoff_eve():
    rows = table([("CVE-2024-0001", "2024-03-10"), ("CVE-2024-0002", "2024-03-10")])
    data = repos(
        [
            ("CVE-2024-0001", "2024-06-30"),  # the last day before the cut-off: known
            ("CVE-2024-0002", "2024-07-01"),
        ]  # the cut-off day itself: not known
    )

    train, _, _ = split_at_cutoff(rows, CUTOFF, poc_repos=data)
    train = train.set_index("cve_id")

    assert train.loc["CVE-2024-0001", "github_poc_repo_count"] == 1
    assert pd.isna(train.loc["CVE-2024-0002", "github_poc_date"])
    assert train.loc["CVE-2024-0002", "github_poc_repo_count"] == 0


def test_test_split_sees_only_pocs_up_to_each_publication_day():
    rows = table([("CVE-2024-0003", "2024-08-01"), ("CVE-2024-0004", "2024-08-01")])
    data = repos([("CVE-2024-0003", "2024-08-01"), ("CVE-2024-0004", "2024-08-02")])

    _, test, _ = split_at_cutoff(rows, CUTOFF, poc_repos=data)
    test = test.set_index("cve_id")

    assert bool(test.loc["CVE-2024-0003", "github_poc_at_publication"])
    assert test.loc["CVE-2024-0003", "days_publication_to_poc"] == 0
    # One day after publication: invisible on day 0
    assert pd.isna(test.loc["CVE-2024-0004", "github_poc_date"])
    assert pd.isna(test.loc["CVE-2024-0004", "days_publication_to_poc"])
    assert test.loc["CVE-2024-0004", "github_poc_repo_count"] == 0
    assert not test.loc["CVE-2024-0004", "github_poc_at_publication"]


def test_without_the_repo_table_a_later_poc_is_hidden_and_the_count_is_missing():
    rows = table([("CVE-2024-0005", "2024-08-01")])
    rows["github_poc_date"] = pd.Timestamp("2024-08-02", tz="UTC")
    rows["days_publication_to_poc"] = 1.0
    rows["github_poc_repo_count"] = 3

    result = hide_later_poc(rows, rows["published_at"])

    assert pd.isna(result.loc[0, "github_poc_date"])
    assert pd.isna(result.loc[0, "days_publication_to_poc"])
    assert pd.isna(result.loc[0, "github_poc_repo_count"])


def test_only_one_column_is_allowed_on_day_zero():
    assert DAY0_COLUMNS == ["github_poc_at_publication"]
