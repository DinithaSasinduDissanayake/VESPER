"""Rule baseline: CVEs with Exploit-DB code at publication first, then by CVSS score."""

import numpy as np

from vesper.components.b_survival.features import FLAG_COLUMN, NUMERIC_COLUMN

# Larger than any CVSS score (0-10), so the flag always outranks the score
FLAG_WEIGHT = 100.0


def rule_risk(rows):
    """Risk score: flag * 100 + CVSS. Higher means listed sooner."""
    flag = rows[FLAG_COLUMN].astype(bool).to_numpy(dtype=float)
    score = rows[NUMERIC_COLUMN].to_numpy(dtype=float)
    return np.asarray(FLAG_WEIGHT * flag + score, dtype=float)
