"""
app.py - Simple Phishing URL Detection Web Dashboard (Flask)

What this file does:
1. Loads our trained Machine Learning model (models/phishing_model.joblib).
2. Loads dataset average values for Safe vs Phishing URLs.
3. Takes a URL from the user, extracts string features, and predicts SAFE or PHISHING.
4. Sends the result and chart data back to templates/index.html.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Dict, List

import joblib
import pandas as pd
from flask import Flask, jsonify, render_template, request

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from src.feature_extractor import explain_risk_flags, extract_features

MODEL_PATH = BASE_DIR / "models" / "phishing_model.joblib"
COMP_CSV_PATH = BASE_DIR / "reports" / "feature_comparison.csv"
METRICS_JSON_PATH = BASE_DIR / "reports" / "model_metrics.json"

app = Flask(__name__, template_folder=str(BASE_DIR / "templates"))

# 1. Load trained ML model once when the app starts
ARTIFACT = joblib.load(MODEL_PATH)
MODEL = ARTIFACT["model"]
FEATURE_COLUMNS: List[str] = ARTIFACT["feature_columns"]
MODEL_NAME: str = ARTIFACT["model_name"]
BEST_METRICS: Dict = ARTIFACT["metrics"]
TRAINED_ROWS: int = int(ARTIFACT["trained_on_rows"])

# 2. Load average Safe vs Phishing values for the comparison chart
SAFE_MEANS: Dict[str, float] = {}
PHISH_MEANS: Dict[str, float] = {}
if COMP_CSV_PATH.exists():
    comp_df = pd.read_csv(COMP_CSV_PATH)
    for _, row in comp_df.iterrows():
        name = str(row["feature"])
        SAFE_MEANS[name] = round(float(row["safe_mean"]), 2)
        PHISH_MEANS[name] = round(float(row["phishing_mean"]), 2)

# 3. Load accuracy scores of all 3 classifiers
ALL_METRICS: Dict = {}
if METRICS_JSON_PATH.exists():
    ALL_METRICS = json.loads(METRICS_JSON_PATH.read_text(encoding="utf-8"))

# Features shown in the live right-side comparison chart
CHART_FEATURES = [
    ("url_length", "URL Length"),
    ("host_length", "Host Length"),
    ("num_special_chars", "Special Chars"),
    ("num_digits", "Digits"),
    ("num_subdomains", "Subdomains"),
    ("url_entropy", "URL Entropy"),
]


@app.route("/")
def home() -> str:
    """Render the single-page dashboard."""
    return render_template(
        "index.html",
        model_name=MODEL_NAME,
        accuracy_pct=round(BEST_METRICS["accuracy"] * 100.0, 2),
        trained_rows=TRAINED_ROWS,
        all_metrics=ALL_METRICS,
    )


@app.route("/api/check", methods=["POST"])
def check_url():
    """Extract string features from a URL and return the ML prediction."""
    data = request.get_json(silent=True) or {}
    url = str(data.get("url", "")).strip()
    if not url:
        return jsonify({"error": "Please enter a URL."}), 400

    # Step A: Extract DSA I string features
    feats = extract_features(url)

    # Step B: Run ML model prediction
    row_df = pd.DataFrame([{c: feats[c] for c in FEATURE_COLUMNS}], columns=FEATURE_COLUMNS)
    pred = int(MODEL.predict(row_df)[0])
    phish_prob = float(MODEL.predict_proba(row_df)[0][1])

    verdict = "PHISHING" if pred == 1 else "SAFE"
    confidence = round((phish_prob if pred == 1 else 1.0 - phish_prob) * 100.0, 2)

    # Step C: Build data for the right-side comparison chart
    comparison = [
        {
            "label": label,
            "safe": SAFE_MEANS.get(key, 0.0),
            "phish": PHISH_MEANS.get(key, 0.0),
            "yours": round(float(feats.get(key, 0.0)), 2),
        }
        for key, label in CHART_FEATURES
    ]

    return jsonify(
        {
            "url": url,
            "verdict": verdict,
            "confidence": confidence,
            "phishing_prob": round(phish_prob * 100.0, 2),
            "features": {
                "URL Length": int(feats["url_length"]),
                "Host Length": int(feats["host_length"]),
                "Special Chars": int(feats["num_special_chars"]),
                "Digits": int(feats["num_digits"]),
                "Subdomains": int(feats["num_subdomains"]),
                "HTTPS": "Yes" if feats["has_https"] else "No",
                "IP in URL": "Yes" if feats["has_ip"] else "No",
                "Keywords": int(feats["suspicious_keyword_count"]),
                "URL Entropy": round(feats["url_entropy"], 2),
            },
            "flags": explain_risk_flags(feats),
            "comparison": comparison,
        }
    )


if __name__ == "__main__":
    print("Starting Phishing URL Detector at http://127.0.0.1:5000")
    app.run(host="127.0.0.1", port=5000, debug=False)
