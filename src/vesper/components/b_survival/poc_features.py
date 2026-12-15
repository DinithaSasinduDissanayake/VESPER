"""The one place where GitHub PoC columns are worked out for a decision date.

A repo counts only if it was created on or before the decision day. Every
split and any later model code must get its PoC columns from poc_features_at,
so that a PoC created after the decision day can never be seen.

Day-0 scoring: the decision day of a CVE is its publication day. Then only
github_poc_at_publication is a usable input (DAY0_COLUMNS).
"""

import numpy as np
import pandas as pd

from vesper.components.b_survival.clean_github_poc import REPOS_FILE_NAME

POC_COLUMNS = [
    "github_poc_at_publication",
    "poc_before_publication",
    "github_poc_date",
    "days_publication_to_poc",
    "github_poc_repo_count",
]
DAY0_COLUMNS = ["github_poc_at_publication"]


def decision_days(decision):
    """One UTC day, or an array of UTC days for a Series of dates."""
    if isinstance(decision, pd.Series):
        return pd.to_datetime(decision.to_numpy(), utc=True).normalize()
    day = pd.Timestamp(decision)
    day = day.tz_localize("UTC") if day.tzinfo is None else day.tz_convert("UTC")
    return day.normalize()


def load_poc_repos(processed_dir):
    """The repo-level table (cve_id, full_name, created_at), or None if not made."""
    path = processed_dir / REPOS_FILE_NAME
    if not path.exists():
        return None
    repos = pd.read_csv(path)
    repos["created_at"] = pd.to_datetime(repos["created_at"], format="ISO8601", utc=True)
    return repos


def poc_features_at(table, repos, decision):
    """Return `table` with the PoC columns worked out from repos known at `decision`.

    table     needs cve_id and published_at (UTC)
    repos     one row per (CVE, repo): cve_id and created_at (UTC)
    decision  one date for every row, or a Series of dates in table's order;
              a repo is known if its created day is on or before the decision day
    """
    result = table.copy()
    published_day = result["published_at"].dt.normalize()
    decision_day = decision_days(decision)
    rows = pd.DataFrame(
        {
            "row": np.arange(len(result)),
            "cve_id": result["cve_id"].to_numpy(),
            "decision_day": decision_day,
        }
    )
    pairs = rows.merge(repos[["cve_id", "created_at"]], on="cve_id", how="inner")
    pairs = pairs[pairs["created_at"].dt.normalize() <= pairs["decision_day"]]
    known = pairs.groupby("row").agg(first=("created_at", "min"), count=("created_at", "size"))

    first = pd.Series(pd.NaT, index=range(len(result)), dtype="datetime64[ns, UTC]")
    count = pd.Series(0, index=range(len(result)), dtype="int64")
    first.loc[known.index] = known["first"].dt.normalize()
    count.loc[known.index] = known["count"]

    raw_days = (first.to_numpy() - published_day.to_numpy()) / pd.Timedelta(days=1)
    raw_days = pd.Series(raw_days, index=result.index)
    result["github_poc_date"] = first.to_numpy()
    result["days_publication_to_poc"] = raw_days.clip(lower=0)
    result["poc_before_publication"] = (raw_days < 0).to_numpy()
    result["github_poc_at_publication"] = (raw_days <= 0).to_numpy()
    result["github_poc_repo_count"] = count.to_numpy()
    return result


def hide_later_poc(table, decision):
    """Without the repo table: blank every PoC value not known at `decision`.

    The first PoC date is enough to know the date and the day count, but not
    how many repos existed then, so the repo count becomes missing.
    """
    result = table.copy()
    decision_day = decision_days(decision)
    unknown = ~(result["github_poc_date"].dt.normalize() <= decision_day)
    result.loc[unknown, "github_poc_date"] = pd.NaT
    result.loc[unknown, "days_publication_to_poc"] = float("nan")
    result.loc[unknown, ["github_poc_at_publication", "poc_before_publication"]] = False
    result["github_poc_repo_count"] = float("nan")
    return result


def poc_columns_at(table, decision, repos=None):
    """poc_features_at when the repo table is there, else hide_later_poc."""
    if "github_poc_date" not in table:
        return table
    if repos is not None:
        return poc_features_at(table, repos, decision)
    return hide_later_poc(table, decision)
