"""Clean the nomi-sec/PoC-in-GitHub files into one row per CVE (earliest PoC repo)."""

import json

import pandas as pd

from vesper.components.b_survival.download_github_poc import CLONE_FOLDER
from vesper.components.b_survival.study_design import PROCESSED_SUBFOLDER, SNAPSHOT_DATE
from vesper.config import load_settings
from vesper.contracts.vulnerability import CVE_ID_PATTERN

OUTPUT_FILE_NAME = "github_poc_clean.csv"
REPORT_FILE_NAME = "github_poc_clean_report.csv"
REPOS_FILE_NAME = "github_poc_repos.csv"
CSV_DATE_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
REPO_FIELDS = ["full_name", "fork", "created_at", "stargazers_count"]


def read_poc_files(clone_dir):
    """{file CVE ID: parsed JSON, or None if the file is empty or not valid JSON}."""
    files = {}
    for path in sorted(clone_dir.glob("[0-9][0-9][0-9][0-9]/*.json")):
        text = path.read_text(encoding="utf-8").strip()
        try:
            files[path.stem] = json.loads(text) if text else None
        except json.JSONDecodeError:
            files[path.stem] = None
    return files


def clean_github_poc(files, snapshot_date=SNAPSHOT_DATE):
    """Turn {CVE ID: list of repos} into one row per CVE.

    Returns the clean table and a report (a dictionary of counts) that says how
    many files and repos were removed at each step.
    """
    report = {"files_before": len(files)}

    # --- 1. Files: a CVE ID that fails the pattern, or no repo list ----------
    bad_id = [cve for cve in files if not CVE_ID_PATTERN.match(cve)]
    empty = [
        cve
        for cve, repos in files.items()
        if cve not in bad_id and not (isinstance(repos, list) and repos)
    ]
    report["files_dropped_invalid_cve_id"] = len(bad_id)
    report["files_dropped_empty_or_unreadable"] = len(empty)

    # --- 2. One row per (CVE, repo) --------------------------------------------
    rows = [
        {"cve_id": cve, **{field: repo.get(field) for field in REPO_FIELDS}}
        for cve, repos in files.items()
        if cve not in bad_id and cve not in empty
        for repo in repos
        if isinstance(repo, dict)
    ]
    repos = pd.DataFrame(rows, columns=["cve_id", *REPO_FIELDS])
    report["repos_before"] = len(repos)

    # --- 3. Forks are copies: their created_at is the copy date, not the PoC's --
    is_fork = repos["fork"].fillna(False).astype(bool)
    report["repos_dropped_fork"] = int(is_fork.sum())
    repos = repos[~is_fork]

    # --- 4. A created_at that is missing or not a date -------------------------
    repos = repos.assign(created_at=pd.to_datetime(repos["created_at"], errors="coerce", utc=True))
    bad_date = repos["created_at"].isna()
    report["repos_dropped_bad_date"] = int(bad_date.sum())
    repos = repos[~bad_date]

    # --- 5. The same repo listed twice for one CVE ------------------------------
    duplicate = repos.duplicated(subset=["cve_id", "full_name"])
    report["repos_dropped_duplicate"] = int(duplicate.sum())
    repos = repos[~duplicate]
    report["repos_after"] = len(repos)

    # --- 6. One row per CVE: the earliest repo wins (ties: by name) -------------
    repos = repos.sort_values(["cve_id", "created_at", "full_name"])
    first = repos.drop_duplicates("cve_id", keep="first")
    counts = repos.groupby("cve_id").size()
    table = pd.DataFrame(
        {
            "cve_id": first["cve_id"].to_numpy(),
            "github_poc_date": first["created_at"].to_numpy(),
            "github_poc_repos": counts.loc[first["cve_id"]].to_numpy(),
            "first_repo": first["full_name"].to_numpy(),
            "first_repo_stars": first["stargazers_count"].fillna(0).astype(int).to_numpy(),
        }
    )
    table["github_poc_date"] = pd.to_datetime(table["github_poc_date"], utc=True)
    report["cves_without_usable_repo"] = (
        report["files_before"] - len(bad_id) - len(empty) - len(table)
    )

    # --- 7. Flag dates after the snapshot (flag only, never delete) -------------
    snapshot = pd.Timestamp(snapshot_date, tz="UTC")
    table["after_snapshot"] = table["github_poc_date"].dt.normalize() > snapshot
    report["cves_after"] = len(table)
    report["flagged_after_snapshot"] = int(table["after_snapshot"].sum())
    report["repos"] = repos[["cve_id", "full_name", "created_at"]].reset_index(drop=True)
    return table.reset_index(drop=True), report


def print_report(report):
    """Print what the cleaning kept and removed, and why."""
    print("GitHub PoC cleaning report")
    for key, value in report.items():
        if key == "repos":
            continue
        print(f"  {key}: {value}")


def main(settings=None):
    """Read the cloned files, clean them, print the report and save the CSVs."""
    settings = settings or load_settings()
    clone_dir = settings.raw_source("github_poc") / CLONE_FOLDER
    output_dir = settings.data_processed / PROCESSED_SUBFOLDER

    print("Reading:", clone_dir)
    table, report = clean_github_poc(read_poc_files(clone_dir))
    print_report(report)

    output_dir.mkdir(parents=True, exist_ok=True)
    output_path = output_dir / OUTPUT_FILE_NAME
    table.to_csv(output_path, index=False, date_format=CSV_DATE_FORMAT)
    repos = report.pop("repos")
    repos.to_csv(output_dir / REPOS_FILE_NAME, index=False, date_format=CSV_DATE_FORMAT)
    pd.DataFrame([report]).to_csv(output_dir / REPORT_FILE_NAME, index=False)
    print("Saved to:", output_path)
    return output_path


if __name__ == "__main__":
    main()
