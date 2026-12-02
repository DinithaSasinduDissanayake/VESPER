"""Ranking rows gain NVD summaries only when the local parquet is readable."""

import pandas as pd
import pytest
from fastapi.testclient import TestClient

from vesper.api import knapsack
from vesper.api.main import app
from vesper.config import load_settings


@pytest.fixture
def settings(tmp_path, monkeypatch):
    settings = load_settings(tmp_path)
    settings.data_processed.mkdir(parents=True)
    ranking = tmp_path / "ranking.csv"
    ranking.write_text("cve_id,risk_score\nCVE-2026-0001,0.9\nCVE-2026-0002,0.4\n")
    monkeypatch.setenv("VESPER_RANKING_CSV", str(ranking))
    monkeypatch.setattr(knapsack, "load_settings", lambda: settings)
    return settings


def _rows():
    response = TestClient(app).get("/api/d-fusion/ranking")
    assert response.status_code == 200
    return response.json()["vulnerabilities"]


def test_rows_get_one_line_summary_and_up_to_three_pairs(settings):
    pd.DataFrame(
        [
            {
                "cve_id": "CVE-2026-0001",
                "description": "A flaw\n\nin the widget. " + "More detail. " * 30,
                "affected": [["acme", name] for name in ("a", "a", "b", "c", "d")],
            }
        ]
    ).to_parquet(settings.data_processed / "vulnerabilities.parquet", index=False)

    first, second = _rows()

    assert first["summary"].startswith("A flaw in the widget.")
    assert first["summary"].endswith("…")
    assert len(first["summary"]) <= 140
    assert first["affected"] == [["acme", "a"], ["acme", "b"], ["acme", "c"]]
    assert second["summary"] is None
    assert second["affected"] == []


@pytest.mark.parametrize("content", [None, b"not a parquet file"])
def test_missing_or_unreadable_parquet_leaves_fields_empty(settings, content):
    if content is not None:
        (settings.data_processed / "vulnerabilities.parquet").write_bytes(content)

    assert [(row["summary"], row["affected"]) for row in _rows()] == [(None, []), (None, [])]
