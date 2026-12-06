"""Logistic-regression baseline: one model per horizon, on the Cox day-0 features.

For horizon h the label is "listed in KEV within h days of publication". A train
CVE that was censored before day h has an unknown label, so it is left out; the
number left out is kept on the model and reported.
"""

from dataclasses import dataclass

import numpy as np
from sklearn.linear_model import LogisticRegression

from vesper.components.b_survival.features import FeatureEncoder

# scikit-learn defaults (L2, C=1.0), fixed before any result was seen
C_VALUE = 1.0
MAX_ITER = 1000


def horizon_labels(table, days):
    """(known, label) arrays for horizon `days`.

    known: False for a CVE censored before day `days` (its label is unknown).
    label: True for a CVE listed in KEV on or before day `days`.
    """
    duration = table["duration_days"].to_numpy()
    event = table["event"].to_numpy() == 1
    label = event & (duration <= days)
    known = label | (duration >= days)
    return known, label


@dataclass
class LogisticModel:
    days: int
    encoder: FeatureEncoder
    feature_columns: list
    fitter: LogisticRegression | None
    constant: float | None
    rows_used: int
    rows_left_out: int
    positives: int

    def predict(self, rows):
        """Estimated chance of a KEV listing within `days` days, per row."""
        if self.fitter is None:
            return np.full(len(rows), self.constant, dtype=float)
        features = self.encoder.transform(rows)[self.feature_columns]
        return self.fitter.predict_proba(features.to_numpy(dtype=float))[:, 1]


def fit_logistic(train, days, encoder=None):
    """Fit the logistic model of one horizon on the train rows with a known label.

    If the known rows hold only one class, no regression can be fitted: the model
    then predicts that class's share (0 or 1) for every row, and says so.
    """
    encoder = encoder or FeatureEncoder().fit(train)
    known, label = horizon_labels(train, days)
    features = encoder.transform(train[known])
    columns = list(features.columns)
    y = label[known]
    fitter, constant = None, None
    if len(np.unique(y)) < 2:
        constant = float(y.mean()) if len(y) else 0.0
    else:
        fitter = LogisticRegression(C=C_VALUE, max_iter=MAX_ITER)
        fitter.fit(features.to_numpy(dtype=float), y)
    return LogisticModel(
        days=days,
        encoder=encoder,
        feature_columns=columns,
        fitter=fitter,
        constant=constant,
        rows_used=int(known.sum()),
        rows_left_out=int((~known).sum()),
        positives=int(y.sum()),
    )
