"""Tests for landmark: leakage, at-risk rules, clock restart, landmark 0."""

from datetime import date

import pandas as pd

from vesper.components.b_survival.landmark import LANDMARK_COLUMNS, build_landmark
from vesper.components.b_survival.split_data import split_at_cutoff

CUTOFF = date(2024, 7, 1)


def table(rows):
    """rows: (cve_id, published day, duration_days, event, exploit_first_date or None)."""
    out = pd.DataFrame(
        rows, columns=["cve_id", "published_at", "duration_days", "event", "exploit_first_date"]
    )
    out["published_at"] = pd.to_datetime(out["published_at"], utc=True)
    out["exploit_first_date"] = pd.to_datetime(out["exploit_first_date"], utc=True)
    out["already_exploited"] = False
    out["kev_launch_group"] = False
    out["exploit_at_publication"] = (
        out["exploit_first_date"].dt.normalize() <= out["published_at"].dt.normalize()
    )
    out["github_poc_at_publication"] = False
    out["poc_before_publication"] = False
    out["days_publication_to_poc"] = float("nan")
    out["github_poc_repo_count"] = 0
    out["github_poc_date"] = pd.Series(pd.NaT, index=out.index, dtype="datetime64[ns, UTC]")
    return out


def repos(rows):
    out = pd.DataFrame(rows, columns=["cve_id", "created_at"])
    out["created_at"] = pd.to_datetime(out["created_at"], format="ISO8601", utc=True)
    return out


NO_REPOS = repos([])


def test_poc_and_exploitdb_after_publication_plus_L_are_not_seen():
    rows = table(
        [
            ("CVE-A", "2024-09-01", 300, 0, "2024-09-08"),  # exploit on day 7
            ("CVE-B", "2024-09-01", 300, 0, "2024-09-09"),  # exploit on day 8
        ]
    )
    poc = repos(
        [
            ("CVE-A", "2024-09-08T23:00:00Z"),  # day 7
            ("CVE-B", "2024-09-09T00:30:00Z"),  # day 8
            ("CVE-A", "2024-09-20"),  # day 19
        ]
    )

    result = build_landmark(rows, 7, poc).set_index("cve_id")

    assert result.loc["CVE-A", "exploitdb_by_L"]
    assert not result.loc["CVE-B", "exploitdb_by_L"]
    assert result.loc["CVE-A", "github_poc_by_L"]
    assert result.loc["CVE-A", "github_poc_repo_count_by_L"] == 1
    assert result.loc["CVE-A", "days_since_first_poc_at_L"] == 0
    assert not result.loc["CVE-B", "github_poc_by_L"]
    assert result.loc["CVE-B", "github_poc_repo_count_by_L"] == 0
    assert pd.isna(result.loc["CVE-B", "days_since_first_poc_at_L"])


def test_train_decision_day_must_be_before_the_cutoff():
    rows = table(
        [
            ("CVE-A", "2024-06-20", 11, 0, None),  # day 7 = 2024-06-27: kept
            ("CVE-B", "2024-06-25", 6, 0, None),  # day 7 = 2024-07-02: left out
        ]
    )
    result = build_landmark(rows, 7, NO_REPOS, cutoff=CUTOFF)
    assert list(result["cve_id"]) == ["CVE-A"]


def test_kev_on_or_before_L_and_censored_before_L_are_left_out():
    rows = table(
        [
            ("CVE-KEV-BEFORE", "2024-09-01", 3, 1, None),
            ("CVE-KEV-ON-L", "2024-09-01", 7, 1, None),
            ("CVE-KEV-AFTER", "2024-09-01", 8, 1, None),
            ("CVE-CENS-BEFORE", "2024-09-01", 6, 0, None),
            ("CVE-CENS-ON-L", "2024-09-01", 7, 0, None),
        ]
    )
    result = build_landmark(rows, 7, NO_REPOS)
    assert list(result["cve_id"]) == ["CVE-KEV-AFTER", "CVE-CENS-ON-L"]


def test_the_clock_restarts_at_L_and_the_event_is_kept():
    rows = table([("CVE-A", "2024-09-01", 45, 1, None), ("CVE-B", "2024-09-01", 400, 0, None)])
    result = build_landmark(rows, 30, NO_REPOS).set_index("cve_id")
    assert result.loc["CVE-A", "duration_days"] == 15
    assert result.loc["CVE-A", "event"] == 1
    assert result.loc["CVE-B", "duration_days"] == 370
    assert result.loc["CVE-B", "event"] == 0
    assert (result["landmark_days"] == 30).all()


def test_landmark_0_matches_the_day0_split():
    survival = table(
        [
            ("CVE-T1", "2024-01-10", 0, 1, "2024-01-10"),  # KEV on publication day
            ("CVE-T2", "2024-03-01", 200, 1, "2024-02-01"),
            ("CVE-T3", "2024-06-30", 500, 0, None),
            ("CVE-S1", "2024-08-01", 0, 1, None),
            ("CVE-S2", "2024-09-01", 400, 0, "2024-10-01"),
        ]
    )
    poc = repos([("CVE-T3", "2024-06-30"), ("CVE-S2", "2024-09-01"), ("CVE-S2", "2024-09-05")])
    train, test, _ = split_at_cutoff(survival, CUTOFF, poc_repos=poc)

    for split, cutoff in ((train, CUTOFF), (test, None)):
        result = build_landmark(split, 0, poc, cutoff=cutoff)
        base = result.drop(columns=LANDMARK_COLUMNS + ["landmark_days"])
        pd.testing.assert_frame_equal(base, split.reset_index(drop=True))
        assert list(result["github_poc_by_L"]) == list(split["github_poc_at_publication"])
