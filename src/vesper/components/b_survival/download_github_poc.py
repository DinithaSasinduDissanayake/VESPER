"""Download the nomi-sec/PoC-in-GitHub index of GitHub proof-of-concept repos.

The repository holds one JSON file per CVE (YEAR/CVE-ID.json) that lists the
GitHub repos found for that CVE, with each repo's created_at date.
Licence: CC0-1.0.
"""

import json
import subprocess
import sys
from datetime import date

from vesper.config import load_settings

POC_REPO_URL = "https://github.com/nomi-sec/PoC-in-GitHub.git"
CLONE_FOLDER = "PoC-in-GitHub"
MANIFEST_FILE_NAME = "manifest.json"

# data/raw/github_poc/ in the project (path comes from vesper.config)
RAW_DIR = load_settings().raw_source("github_poc")


def run_git(*args, cwd=None):
    """Run one git command; stop the program with a message if it fails."""
    try:
        result = subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True)
    except (OSError, subprocess.CalledProcessError) as error:
        print("ERROR: git", " ".join(args), "failed.")
        print("Reason:", getattr(error, "stderr", None) or error)
        sys.exit(1)
    return result.stdout.strip()


def download_github_poc(raw_dir=RAW_DIR):
    """Shallow-clone (or update) the repository and write a manifest. Returns the clone path."""
    clone_dir = raw_dir / CLONE_FOLDER
    raw_dir.mkdir(parents=True, exist_ok=True)

    # --- 1. Clone the first time, pull after that ---------------------------
    if (clone_dir / ".git").exists():
        print("Updating:", clone_dir)
        run_git("pull", "--depth", "1", "--ff-only", cwd=clone_dir)
    else:
        print("Cloning", POC_REPO_URL, "into", clone_dir)
        run_git("clone", "--depth", "1", POC_REPO_URL, str(clone_dir))

    # --- 2. Check that it looks right -----------------------------------------
    json_files = list(clone_dir.glob("[0-9][0-9][0-9][0-9]/CVE-*.json"))
    if not json_files:
        print("ERROR: no YEAR/CVE-*.json files found in the clone.")
        sys.exit(1)

    # --- 3. Record WHICH version was downloaded, and WHEN ----------------------
    manifest = {
        "source": POC_REPO_URL,
        "commit": run_git("rev-parse", "HEAD", cwd=clone_dir),
        "commit_date": run_git("log", "-1", "--format=%cI", cwd=clone_dir),
        "download_date": date.today().isoformat(),
        "cve_files": len(json_files),
        "licence": "CC0-1.0",
    }
    (raw_dir / MANIFEST_FILE_NAME).write_text(json.dumps(manifest, indent=2) + "\n")

    print("Commit:", manifest["commit"], "of", manifest["commit_date"])
    print("CVE files:", manifest["cve_files"])
    return clone_dir


if __name__ == "__main__":
    download_github_poc()
