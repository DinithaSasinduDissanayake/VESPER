"""Tests for the GitHub PoC columns: linking, day-0 rules and leakage."""

from datetime import date

import pandas as pd
from test_survival_table import SNAPSHOT, linked_table

from vesper.components.b_survival.features import (
    CATEGORICAL_COLUMNS,
    CWE_COLUMN,
    FLAG_COLUMN,
    NUMERIC_COLUMN,
)
from vesper.components.b_survival.link_sources import link_github_poc
from vesper.components.b_survival.split_data import recensor_train
from vesper.components.b_survival.survival_table import build_survival_table

ROWS = [
    ("CVE-2024-0001", "2024-03-10T12:00:00Z", "", ""),
    ("CVE-2024-0002", "2024-03-10T12:00:00Z", "", ""),
    ("CVE-2024-0003", "2024-03-10T12:00:00Z", "", ""),
    ("CVE-2024-0004", "2024-03-10T12:00:00Z", "", ""),
]


def poc_table(rows):
    """rows: (cve_id, github_poc_date, repos, after_snapshot)."""
    table = pd.DataFrame(
        rows, columns=["cve_id", "github_poc_date", "github_poc_repos", "after_snapshot"]
    )
    table["github_poc_date"] = pd.to_datetime(table["github_poc_date"], utc=True)
    return table


def build_with(poc_rows):
    linked, report = link_github_poc(linked_table(ROWS), poc_table(poc_rows))
    return build_survival_table(linked, SNAPSHOT).set_index("cve_id"), report


def test_linking_keeps_one_row_per_cve():
    linked, report = link_github_poc(
        linked_table(ROWS),
        poc_table(
            [("CVE-2024-0001", "2024-03-12", 2, False), ("CVE-2099-9999", "2024-01-01", 1, False)]
        ),
    )

    assert len(linked) == len(ROWS)
    assert linked["cve_id"].is_unique
    assert report["poc_cves_matched"] == 1


def test_negative_days_become_zero_with_the_flag_set():
    table, _ = build_with([("CVE-2024-0001", "2024-03-01", 1, False)])

    row = table.loc["CVE-2024-0001"]
    assert row["days_publication_to_poc"] == 0
    assert bool(row["poc_before_publication"])
    assert bool(row["github_poc_at_publication"])


def test_a_later_poc_has_positive_days_and_no_flags():
    table, _ = build_with([("CVE-2024-0002", "2024-03-15", 3, False)])

    row = table.loc["CVE-2024-0002"]
    assert row["days_publication_to_poc"] == 5
    assert not row["poc_before_publication"]
    assert not row["github_poc_at_publication"]
    assert row["github_poc_repo_count"] == 3


def test_a_poc_after_the_snapshot_is_ignored():
    table, report = build_with([("CVE-2024-0003", "2026-11-01", 4, True)])

    row = table.loc["CVE-2024-0003"]
    assert pd.isna(row["github_poc_date"])
    assert pd.isna(row["days_publication_to_poc"])
    assert row["github_poc_repo_count"] == 0
    assert not row["github_poc_at_publication"]
    assert report["poc_ignored_after_snapshot"] == 1


def test_a_cve_without_poc_has_missing_date_and_zero_count():
    table, _ = build_with([])

    row = table.loc["CVE-2024-0004"]
    assert pd.isna(row["github_poc_date"]) and row["github_poc_repo_count"] == 0


def test_train_split_hides_a_poc_dated_on_or_after_the_cutoff():
    table, _ = build_with(
        [("CVE-2024-0001", "2024-03-12", 2, False), ("CVE-2024-0002", "2024-06-01", 1, False)]
    )

    train, _, _ = recensor_train(table.reset_index(), date(2024, 5, 1))
    train = train.set_index("cve_id")

    # Without the repo table the count at the cut-off is unknown, so it is missing
    assert pd.isna(train.loc["CVE-2024-0001", "github_poc_repo_count"])
    assert train.loc["CVE-2024-0001", "github_poc_date"] == pd.Timestamp("2024-03-12", tz="UTC")
    assert pd.isna(train.loc["CVE-2024-0002", "github_poc_date"])
    assert pd.isna(train.loc["CVE-2024-0002", "days_publication_to_poc"])


def test_the_model_feature_list_is_unchanged():
    assert NUMERIC_COLUMN == "cvss_base_score"
    assert CATEGORICAL_COLUMNS == [
        "cvss_attack_vector",
        "cvss_attack_complexity",
        "cvss_privileges_required",
        "cvss_user_interaction",
    ]
    assert FLAG_COLUMN == "exploit_at_publication"
    assert CWE_COLUMN == "cwe_ids"


def test_the_encoder_ignores_the_poc_columns():
    from test_cox_model import cve_rows

    from vesper.components.b_survival.features import FeatureEncoder

    train = cve_rows(200, seed=1)
    with_poc = train.assign(
        github_poc_at_publication=True,
        poc_before_publication=False,
        github_poc_date=pd.Timestamp("2023-03-02", tz="UTC"),
        days_publication_to_poc=1,
        github_poc_repo_count=5,
    )

    plain = FeatureEncoder().fit(train).transform(train)
    extra = FeatureEncoder().fit(with_poc).transform(with_poc)

    pd.testing.assert_frame_equal(plain, extra)
    assert not any("poc" in column for column in extra.columns)
