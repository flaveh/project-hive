"""
HIVE model training: Isolation Forest  (author: Ayomide Ajidahun, Team 4)

Reads the training set written by hive_export.py, trains an unsupervised
Isolation Forest on the five behaviour features, and saves:

    hive_isolation_forest.joblib   the trained model, loaded by hive_score.py
    hive_scored_results.csv        every training row with its prediction and score

How it works
    Each row is one attacker IP during one 5-minute window. The forest builds
    200 random trees that split the data on random features at random values.
    Rows that are isolated after only a few splits are unusual, so they are
    flagged as anomalies. No labelled data is needed.

    contamination=0.02 tells the model to treat the most unusual 2% of rows
    as anomalies. That choice sets the score cut-off (model.offset_) that
    hive_score.py later uses as `ai_threshold`.

Run
    python hive_isolation_forest.py        (after hive_export.py has written hive_features.csv)

The training logic below is unchanged from the version the model was built
with. Only comments were added for the final submission.
"""

import pandas as pd
import joblib
from sklearn.ensemble import IsolationForest


# Load the prepared dataset (one row per source IP per 5-minute window)
df = pd.read_csv("hive_features.csv")


# Columns used by Isolation Forest.
# The order must match hive_common.FEATURES, because hive_score.py refuses to
# run a model that was trained on a different feature list.
features = [
    "event_count",       # how many events the IP produced in the window
    "unique_ports",      # how many different destination ports it touched
    "failed_logins",     # failed login attempts (Cowrie cowrie.login.failed etc.)
    "unique_usernames",  # how many different usernames it tried
    "commands_count",    # shell commands typed after a (fake) successful login
]


# Select the numerical data. A missing value means "none seen", so use 0.
X = df[features].fillna(0)


# Create the Isolation Forest model
model = IsolationForest(
    n_estimators=200,     # number of random trees that vote on each row
    contamination=0.02,   # expected share of anomalies (top 2%)
    random_state=42,      # fixed seed so training is repeatable
)


# Train the model and classify each row (1 = typical, -1 = anomaly)
df["prediction"] = model.fit_predict(X)


# Calculate anomaly scores (negative = past the cut-off, i.e. anomalous)
df["anomaly_score"] = model.decision_function(X)


# Convert predictions into readable classifications
df["classification"] = df["prediction"].map(
    {
        1: "typical_activity",
        -1: "anomaly",
    }
)


# Save the results
df.to_csv(
    "hive_scored_results.csv",
    index=False,
)


# Save the trained model (hive_score.py loads this file)
joblib.dump(
    model,
    "hive_isolation_forest.joblib",
)


# Display detected anomalies
anomalies = df[df["classification"] == "anomaly"]

print(anomalies)
print("\nResults saved to hive_scored_results.csv")
