"""Tests for the Component B API, on made-up rows written to a temporary data folder.

The score export (score_export.main) and the API are run on the same files, so
the API can be checked against the CSV it must agree with.
"""

import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest
from fastapi.testclient import TestClient

from vesper.api import b_survival
from vesper.api.main import app
from vesper.components.b_survival import score_export
from vesper.components.b_survival.frontend_export import level_of
from vesper.components.b_survival.reasons import NO_RAISING_FACTOR
from vesper.config import load_settings

# The export tests' made-up survival table and PoC listings
sys.path.insert(0, str(Path(__file__).parents[1] / "components" / "b_survival"))
from test_score_export_landmark import make_listings  # noqa: E402
from test_timing_score_export import DECISION, add_row, cve_rows, write_table  # noqa: E402

HORIZONS = ("30", "90", "365")


def made_up_table():
    table = cve_rows(1500, seed=4)
    table = add_row(table, "CVE-2023-0001", "2023-03-01", 366, event=1)  # KEV before decision
    table = add_row(table, "CVE-2021-0001", "2021-06-01", 1096)  # outside post_kev
    table = add_row(table, "CVE-2024-0001", "2024-05-01", 31, cvss=np.nan)  # no CVSS
    table = add_row(table, "CVE-2024-0003", "2024-05-28", 4)  # 4 days old
    table = add_row(table, "CVE-2023-1000", "2023-09-01", 274, cvss=9.8)  # PoC by day 7
    table = add_row(table, "CVE-2023-1001", "2023-09-01", 274, cvss=9.8)  # late NVD entry
    table = add_row(table, "CVE-2023-1002", "2023-09-01", 274, cvss=9.8)
    return table


@pytest.fixture(scope="module")
def data(tmp_path_factory):
    """The score export CSV and the API state, from the same data folder."""
    settings = load_settings(tmp_path_factory.mktemp("b_api"))
    table = made_up_table()
    write_table(table, settings)
    listings = make_listings(table)
    listings.to_csv(settings.data_processed / "b_survival" / "github_poc_listings.csv", index=False)
    decision = pd.Timestamp(DECISION)
    pd.DataFrame(
        {
            "exploit_id": [1, 2, 3, 4],
            "cve_id": ["CVE-2023-1000", "CVE-2023-1000", "CVE-2023-1001", "CVE-2023-0001"],
            "date_published": [
                day.strftime("%Y-%m-%dT00:00:00Z")
                for day in (
                    decision - pd.Timedelta(days=40),
                    decision - pd.Timedelta(days=200),
                    decision + pd.Timedelta(days=5),  # after the decision: not known yet
                    decision - pd.Timedelta(days=100),
                )
            ],
            "after_snapshot": False,
        }
    ).to_csv(settings.data_processed / "b_survival" / "exploitdb_clean.csv", index=False)
    csv = pd.read_csv(score_export.main(settings, decision_time=DECISION)).set_index("cve_id")
    return {"csv": csv, "state": b_survival._load(settings, DECISION), "settings": settings}


@pytest.fixture
def client(monkeypatch, data):
    monkeypatch.setattr(b_survival, "_state", dict(data["state"]))
    return TestClient(app)


def get(client, cve_id):
    response = client.get(f"/api/b/cve/{cve_id}")
    assert response.status_code == 200
    return response.json()


def number(value):
    return None if pd.isna(value) else float(value)


def same(api_value, csv_value):
    expected = number(csv_value)
    if expected is None:
        return api_value is None
    return api_value == pytest.approx(expected, rel=1e-9, abs=1e-15)


WHAT_IF = {
    "cvss_base_score": 9.8,
    "attack_vector": "NETWORK",
    "attack_complexity": "LOW",
    "privileges_required": "NONE",
    "user_interaction": "NONE",
    "public_exploit_at_publication": False,
    "cwe_ids": ["CWE-22"],
}


# --- API = CSV -----------------------------------------------------------------

# A CVE in KEV, a day-0-only one (4 days old), two with the L7 forecast (one a late
# NVD entry), one without CVSS, and one ordinary CVE
SAME_AS_CSV = [
    "CVE-2023-0001",
    "CVE-2024-0003",
    "CVE-2023-1000",
    "CVE-2023-1001",
    "CVE-2024-0001",
    "CVE-2022-10007",
]


@pytest.mark.parametrize("cve_id", SAME_AS_CSV)
def test_the_api_gives_the_csv_numbers(client, data, cve_id):
    csv = data["csv"].loc[cve_id]
    body = get(client, cve_id)

    assert body["status"] == csv["status"]
    assert body["known_kev"] == bool(csv["known_kev"])
    assert same(body["score"], csv["score"])
    estimate = body["estimate"]
    for h in HORIZONS:
        assert same(estimate["by_day"][h] if estimate else None, csv[f"d0_risk_{h}d"])
    assert body["reasons"] == [
        csv[f"reason_{n}"] for n in (1, 2, 3) if isinstance(csv[f"reason_{n}"], str)
    ]
    if body["known_kev"]:
        assert body["landmark"] is None
        assert pd.isna(csv[[c for c in csv.index if "_risk_" in c]]).all()
        return
    landmark = body["landmark"]
    assert landmark["landmark_used"] == csv["landmark_used"]
    assert landmark["lm_status"] == csv["lm_status"]
    assert landmark["lm_reason"] == (
        csv["lm_reason"] if isinstance(csv["lm_reason"], str) else None
    )
    for h in HORIZONS:
        assert same(landmark["lm_risk"][h], csv[f"lm_risk_{h}d"])
    assert same(landmark["poc_repos_by_L7"], csv["poc_repos_by_L7"])
    assert same(landmark["days_since_first_poc_at_L7"], csv["days_since_first_poc_at_L7"])
    assert body["lm_percentile_30"] == (
        None if pd.isna(csv["lm_percentile_30"]) else pytest.approx(csv["lm_percentile_30"])
    )
    assert body["level_source"] == (None if pd.isna(csv["level_source"]) else csv["level_source"])
    assert body["first_poc_date"] == (
        None if pd.isna(csv["first_poc_date"]) else csv["first_poc_date"]
    )
    if body["level_source"] == "L7":
        assert body["level_percentile"] == body["lm_percentile_30"]
    elif body["level_source"] == "day0":
        assert body["level_percentile"] == body["score"]
    assert body["level"] == level_of(body["level_percentile"])


def test_the_five_cves_cover_every_case(data):
    csv = data["csv"].loc[SAME_AS_CSV]
    assert csv["known_kev"].any()
    assert (csv["landmark_used"] == "L7").sum() >= 2
    assert ((csv["status"] == "available") & (csv["landmark_used"] == "none")).any()
    assert (csv["status"] == "abstained").any()


def test_every_available_cve_has_the_csv_score(data):
    """The API's score of every available CVE is the CSV's, not only for five."""
    csv = data["csv"]
    available = csv[csv["status"] == "available"]
    scores = data["state"]["scores"]
    assert set(scores) == set(available.index)
    api = np.array([scores[i] for i in available.index])
    assert np.abs(api - available["score"].to_numpy()).max() < 1e-12


# --- Day-0 estimate ---------------------------------------------------------------


def test_by_day_is_conditional_on_the_age(client, data):
    body = get(client, "CVE-2023-1002")
    state = data["state"]
    row = state["table"].loc[["CVE-2023-1002"]]
    age = body["age_days"]
    assert age > 200
    for h in HORIZONS:
        expected = state["model"].listed_within_next(row, [age], int(h))[0]
        assert body["estimate"]["by_day"][h] == pytest.approx(expected)
    # The chance from day 0 is not the same thing
    from_publication = 1 - np.exp(
        -state["model"].cumulative_baseline(np.array([30])) * body["estimate"]["relative_risk"]
    )
    assert body["estimate"]["by_day"]["30"] != pytest.approx(from_publication[0], rel=1e-3)


def test_an_available_cve_gets_score_band_drivers_and_reasons(client):
    body = get(client, "CVE-2023-1000")
    estimate = body["estimate"]
    assert body["status"] == "available"
    assert estimate["curve"][0] == [0, 0.0]
    chances = [estimate["by_day"][h] for h in HORIZONS]
    assert 0 < chances[0] <= chances[1] <= chances[2] < 1
    assert 0 < body["score"] <= 1 and estimate["percentile"] == body["score"]
    assert estimate["band"] in {"High", "Medium", "Low"}
    assert estimate["drivers"] and "hazard_ratio" in estimate["drivers"][0]
    assert 1 <= len(body["reasons"]) <= 3
    assert len(body["population"]["curve"]) == len(estimate["curve"])


def test_no_raising_factor_is_said_in_words(data):
    csv = data["csv"]
    available = csv[csv["status"] == "available"]
    assert available["reason_1"].notna().all()
    assert (available["reason_1"] == NO_RAISING_FACTOR).any()


# --- Known KEV and other statuses ------------------------------------------------


def test_a_kev_listed_cve_is_known_kev_with_no_forecast(client):
    body = get(client, "CVE-2023-0001")
    assert body["status"] == "already_exploited"
    assert body["known_kev"] is True
    assert body["kev_date"] == "2024-03-01"
    assert body["score"] is None and body["estimate"] is None
    assert body["landmark"] is None and body["curves"] is None and body["reasons"] == []
    assert "KEV" in body["reason"]


@pytest.mark.parametrize(
    ("cve_id", "status", "words"),
    [
        ("CVE-2024-0001", "abstained", "CVSS"),
        ("CVE-2021-0001", "not_eligible", "cohort"),
        ("CVE-2023-99999", "not_eligible", "snapshot"),
        ("hello", "not_eligible", "Not a CVE ID"),
    ],
)
def test_other_cves_get_a_reason_not_an_error(client, cve_id, status, words):
    body = get(client, cve_id)
    assert body["status"] == status
    assert words in body["reason"]
    assert body["estimate"] is None and body["curves"] is None
    assert body["known_kev"] is False


# --- L7 landmark and curves --------------------------------------------------------


def test_the_l7_forecast_is_given_with_its_curve(client):
    body = get(client, "CVE-2023-1000")
    landmark = body["landmark"]
    assert landmark["landmark_used"] == "L7"
    assert landmark["lm_status"] == "available"
    assert landmark["poc_repos_by_L7"] == 2
    assert landmark["lm_model_version"].startswith("b_survival-landmark7-asknown-")
    assert 0 < landmark["lm_risk"]["30"] <= landmark["lm_risk"]["90"] < 1

    curves = body["curves"]
    assert curves["age_days"] == body["age_days"]
    assert curves["L7"][0] == [7, 1.0]
    values = [s for _, s in curves["L7"]]
    assert all(a >= b for a, b in zip(values, values[1:], strict=False))


@pytest.mark.parametrize("cve_id", ["CVE-2023-1002", "CVE-2023-1000"])
def test_the_curves_give_the_by_day_and_lm_risk_numbers(client, cve_id):
    """1 - S(age + h) / S(age), read off each curve, is the forecast for h days."""
    body = get(client, cve_id)
    age = body["age_days"]
    day0 = dict(map(tuple, body["curves"]["day0"]))
    assert day0[0] == 1.0
    for h in HORIZONS:
        if age + int(h) in day0:
            off_curve = 1 - day0[age + int(h)] / day0[age]
            assert off_curve == pytest.approx(body["estimate"]["by_day"][h], abs=2e-5)
    if body["curves"]["L7"] is not None:
        l7 = dict(map(tuple, body["curves"]["L7"]))
        off_curve = 1 - l7[age + 30] / l7[age]
        assert off_curve == pytest.approx(body["landmark"]["lm_risk"]["30"], abs=2e-5)


def test_a_young_cve_has_a_day0_curve_only(client):
    body = get(client, "CVE-2024-0003")
    assert body["landmark"]["landmark_used"] == "none"
    assert "Younger than 7 days" in body["landmark"]["lm_reason"]
    assert body["curves"]["day0"][0] == [0, 1.0]
    assert body["curves"]["L7"] is None


def test_without_the_listings_there_is_no_l7_forecast(data, monkeypatch):
    settings = data["settings"]
    listings = settings.data_processed / "b_survival" / "github_poc_listings.csv"
    saved = listings.read_bytes()
    listings.unlink()
    try:
        with pytest.warns(UserWarning, match="no L7 forecast"):
            state = b_survival._load(settings, DECISION)
    finally:
        listings.write_bytes(saved)
    monkeypatch.setattr(b_survival, "_state", state)
    body = get(TestClient(app), "CVE-2023-1000")
    assert body["landmark"]["landmark_used"] == "none"
    assert "listings were not available" in body["landmark"]["lm_reason"]
    assert body["curves"]["L7"] is None
    assert body["estimate"]["by_day"]["30"] > 0


def test_model_info_names_the_landmark_model(client):
    body = client.get("/api/b/model").json()
    assert body["landmark"]["model_version"].startswith("b_survival-landmark7-asknown-")
    assert body["landmark"]["train_events"] >= 10


# --- What-if and plan -------------------------------------------------------------


def test_a_higher_cvss_raises_the_what_if_estimate(client):
    low = client.post("/api/b/predict", json=WHAT_IF | {"cvss_base_score": 4.3}).json()
    high = client.post("/api/b/predict", json=WHAT_IF).json()
    assert high["estimate"]["by_day"]["90"] > low["estimate"]["by_day"]["90"]
    assert high["estimate"]["relative_risk"] > low["estimate"]["relative_risk"]
    assert high["score"] > low["score"]
    assert high["curves"]["day0"][0] == [0, 1.0] and high["landmark"] is None
    assert high["reasons"]


@pytest.mark.parametrize(
    "change", [{"cvss_base_score": 11}, {"attack_vector": "SPACE"}, {"colour": "red"}]
)
def test_invalid_what_if_is_422(client, change):
    assert client.post("/api/b/predict", json=WHAT_IF | change).status_code == 422


def test_plan_ranks_listed_first_and_not_eligible_last(client):
    ids = ["CVE-2021-0001", "CVE-2023-1000", "CVE-2023-0001", "CVE-2023-1000", "CVE-2024-0001"]
    body = client.post("/api/b/plan", json={"cve_ids": ids, "deadline_days": 30}).json()
    rows = body["rows"]
    assert [r["cve_id"] for r in rows] == [
        "CVE-2023-0001",
        "CVE-2023-1000",
        "CVE-2024-0001",
        "CVE-2021-0001",
    ]
    assert rows[0]["patch_first"] is True
    assert 0 < rows[1]["p_before_deadline"] < 1
    assert rows[2]["p_before_deadline"] is None and "CVSS" in rows[2]["reason"]


def test_the_plan_chance_at_30_days_is_the_csv_d0_risk(client, data):
    body = client.post(
        "/api/b/plan", json={"cve_ids": ["CVE-2023-1002"], "deadline_days": 30}
    ).json()
    expected = data["csv"].loc["CVE-2023-1002", "d0_risk_30d"]
    assert body["rows"][0]["p_before_deadline"] == pytest.approx(expected, abs=1e-6)


def test_a_later_deadline_never_lowers_the_chance(client):
    def chance(days):
        body = client.post(
            "/api/b/plan", json={"cve_ids": ["CVE-2023-1002"], "deadline_days": days}
        )
        return body.json()["rows"][0]["p_before_deadline"]

    assert chance(30) <= chance(180)


def test_missing_data_is_503(client, monkeypatch, tmp_path):
    monkeypatch.setattr(b_survival, "_state", {})
    monkeypatch.setattr(
        b_survival, "load_settings", lambda: type("S", (), {"data_processed": tmp_path})
    )
    response = client.get("/api/b/model")
    assert response.status_code == 503
    assert "survival_table" in response.json()["detail"]


def test_every_l7_cve_has_the_csv_lm_percentile(client, data):
    csv = data["csv"]
    used = csv.index[csv["landmark_used"] == "L7"]
    assert len(used) > 10
    for cve_id in used[:15]:
        body = get(client, cve_id)
        assert body["lm_percentile_30"] == pytest.approx(csv.loc[cve_id, "lm_percentile_30"])
        assert body["level_source"] == "L7"
        assert 1 <= body["rank"] <= body["rank_of"] == len(used)


def test_a_known_kev_cve_has_no_level(client):
    body = get(client, "CVE-2023-0001")
    assert body["level"] is None
    assert body["level_source"] is None


def test_first_exploitdb_date_is_the_first_entry_before_the_decision(client):
    decision = pd.Timestamp(DECISION)
    first = (decision - pd.Timedelta(days=200)).strftime("%Y-%m-%d")
    assert get(client, "CVE-2023-1000")["first_exploitdb_date"] == first
    assert get(client, "CVE-2023-1001")["first_exploitdb_date"] is None  # only after
    assert get(client, "CVE-2023-1002")["first_exploitdb_date"] is None  # none at all
    known = (decision - pd.Timedelta(days=100)).strftime("%Y-%m-%d")
    assert get(client, "CVE-2023-0001")["first_exploitdb_date"] == known  # known KEV too
