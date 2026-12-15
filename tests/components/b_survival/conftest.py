"""Shared fixtures for the landmark tests."""

import numpy as np
import pandas as pd
import pytest

from vesper.components.b_survival.survival_table import OUTPUT_COLUMNS


def landmark_rows(n, seed=0, landmark=7):
    """Made-up landmark rows: a GitHub PoC by L makes a listing much sooner."""
    rng = np.random.default_rng(seed)
    score = rng.choice([4.3, 5.5, 7.5, 8.8, 9.8], n)
    poc = rng.random(n) < 0.2
    risk = np.exp(0.6 * (score - 7) + 1.5 * poc)
    time_to_listing = rng.exponential(1500 / risk)
    follow_up = rng.integers(200, 800, n)
    event = (time_to_listing <= follow_up).astype(int)
    table = pd.DataFrame(
        {
            "cve_id": [f"CVE-2023-{10000 + i}" for i in range(n)],
            "published_at": pd.to_datetime(["2023-03-01"] * n, utc=True),
            "duration_days": np.where(event == 1, np.floor(time_to_listing), follow_up).astype(int),
            "event": event,
            "already_exploited": False,
            "kev_launch_group": False,
            "cvss_base_score": score,
            "cvss_attack_vector": rng.choice(["NETWORK", "LOCAL"], n),
            "cvss_attack_complexity": rng.choice(["LOW", "HIGH"], n),
            "cvss_privileges_required": rng.choice(["NONE", "LOW"], n),
            "cvss_user_interaction": rng.choice(["NONE", "REQUIRED"], n),
            "cvss_missing": False,
            "cvss_is_primary": pd.array([True] * n, dtype="boolean"),
            "cwe_ids": rng.choice(["CWE-79", "CWE-89", None], n),
            "exploit_at_publication": rng.random(n) < 0.05,
            "exploit_first_date": pd.Series(pd.NaT, index=range(n), dtype="datetime64[ns, UTC]"),
        }
    )[OUTPUT_COLUMNS]
    table["landmark_days"] = landmark
    table["exploitdb_by_L"] = table["exploit_at_publication"] | (rng.random(n) < 0.05)
    table["github_poc_by_L"] = poc
    table["github_poc_repo_count_by_L"] = np.where(poc, rng.integers(1, 6, n), 0)
    table["days_since_first_poc_at_L"] = np.where(poc, rng.integers(0, 30, n), np.nan)
    return table


@pytest.fixture(scope="module")
def make_landmark_rows():
    """The landmark_rows helper, for tests that need their own made-up rows."""
    return landmark_rows


@pytest.fixture(scope="module")
def landmark_train():
    return landmark_rows(800, seed=1)


@pytest.fixture(scope="module")
def landmark_test():
    return landmark_rows(400, seed=2)
