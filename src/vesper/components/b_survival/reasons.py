"""Plain-word reasons for Component B scores, shared by every export.

A factor is one model feature and how much it moves this CVE's relative risk
against an average train CVE: effect = coef x (value - train mean). The same
factors feed the frontend JSON (frontend_export.py) and the reason_1..3
columns of the score export (score_export.py), so both use the same words.
"""

import numpy as np

FEATURE_LABELS = {
    "cvss_score_std": "CVSS base score",
    "exploit_at_publication": "Public exploit on publication day",
    "exploitdb_by_L": "Exploit-DB entry by day L",
    "github_poc_by_L": "GitHub PoC by day L",
    "log1p_github_poc_repo_count_by_L": "Number of GitHub PoC repos by day L",
    "days_since_first_poc_at_L": "Days since the first GitHub PoC",
}


def factor_label(feature):
    if feature in FEATURE_LABELS:
        return FEATURE_LABELS[feature]
    if feature.startswith("cwe="):
        return feature.removeprefix("cwe=")
    name, _, level = feature.partition("=")
    return f"{name.removeprefix('cvss_').replace('_', ' ').capitalize()}: {level.lower()}"


def factors(model, row, feature_means):
    """Every factor of one CVE (a one-row table), largest |effect| first.

    A dummy that is off says nothing about this CVE and is left out.
    """
    values = model.features(row).iloc[0]
    result = []
    for feature, coef in model.fitter.params_.items():
        value = float(values[feature])
        if feature != "cvss_score_std" and value == 0:
            continue
        result.append(
            {
                "feature": feature,
                "label": factor_label(feature),
                "value": round(value, 4),
                "hazard_ratio": round(float(np.exp(coef)), 4),
                "log_effect": round(float(coef) * (value - float(feature_means[feature])), 4),
            }
        )
    result.sort(key=lambda factor: -abs(factor["log_effect"]))
    return result


EXPLOIT_AT_PUBLICATION = "Public exploit code was available on the day it was published."
# The reason given when no factor has a positive effect
NO_RAISING_FACTOR = "No single factor raises the risk above average"


def cwe_sentence(label):
    return f"Its weakness type ({label}) is attacked more often than average."


def factor_sentence(factor, cvss=None, landmark=7):
    """One short sentence for a factor that raises the risk."""
    feature, value = factor["feature"], factor["value"]
    if feature == "cvss_score_std":
        return (
            f"Its CVSS score ({cvss:.1f}) is above average."
            if cvss is not None
            else ("Its CVSS score is above average.")
        )
    if feature == "exploit_at_publication":
        return EXPLOIT_AT_PUBLICATION
    if feature == "exploitdb_by_L":
        return f"An Exploit-DB entry existed by day {landmark} after publication."
    if feature == "github_poc_by_L":
        return f"A public PoC was on GitHub by day {landmark} after publication."
    if feature == "log1p_github_poc_repo_count_by_L":
        count = round(float(np.expm1(value)))
        return f"{count} GitHub PoC repo{'' if count == 1 else 's'} by day {landmark}."
    if feature == "days_since_first_poc_at_L":
        return f"The first GitHub PoC appeared {value:.0f} days before day {landmark}."
    if feature.startswith("cwe="):
        return cwe_sentence(factor["label"])
    return f"{factor['label']} raises the risk."


def top_reasons(factor_list, cvss=None, landmark=7, n=3):
    """Up to n sentences, from the factors that raise the risk most
    ([NO_RAISING_FACTOR] when none does)."""
    raising = [f for f in factor_list if f["log_effect"] > 0]
    return [factor_sentence(f, cvss, landmark) for f in raising[:n]] or [NO_RAISING_FACTOR]


def reasons_for_rows(model, rows, feature_means, cvss=None, landmark=7, n=3):
    """top_reasons for many CVEs at once: a list of up to n sentences per row.

    The same rules as factors() + top_reasons(), without scoring row by row.
    """
    values = model.features(rows)
    coefs = model.fitter.params_.reindex(values.columns)
    effects = ((values - feature_means[values.columns]) * coefs).round(4)
    off = (values == 0) & (values.columns != "cvss_score_std")
    effects = effects.mask(off)
    cvss = [None] * len(rows) if cvss is None else list(cvss)
    result = []
    for i, (row_effects, row_values) in enumerate(
        zip(effects.to_numpy(), values.to_numpy(), strict=True)
    ):
        order = np.argsort(-np.abs(np.nan_to_num(row_effects, nan=0.0)), kind="stable")
        sentences = []
        for j in order:
            effect = row_effects[j]
            if not effect > 0:
                continue
            feature = values.columns[j]
            factor = {
                "feature": feature,
                "label": factor_label(feature),
                "value": round(float(row_values[j]), 4),
                "log_effect": float(effect),
            }
            sentences.append(factor_sentence(factor, cvss[i], landmark))
            if len(sentences) == n:
                break
        result.append(sentences or [NO_RAISING_FACTOR])
    return result
