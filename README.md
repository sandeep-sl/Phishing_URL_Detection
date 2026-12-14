# Phishing URL Detection (Micro Project)

A complete **Phishing URL Detection** micro project combining:
- **DSA I (Strings)** — pure-Python `O(n)` string parsing, character frequency hash maps, Shannon entropy, manual IPv4 validation, consecutive digit runs, and keyword/TLD scanning.
- **Cyber Security** — feature analysis explaining how attackers disguise phishing links (IP hosts, missing HTTPS, excessive subdomains, homograph punycode, `@` userinfo tricks, percent-encoding, URL shorteners, suspicious TLDs, and young domain age).
- **Machine Learning** — comparative evaluation of **Logistic Regression**, **Decision Tree**, and **Random Forest** classifiers trained on the real **UCI PhiUSIIL Phishing URL Dataset** (ID 967).

---

## Project Structure

```text
phishing-url-detection/
├── data/
│   └── PhiUSIIL_Phishing_URL_Dataset.csv   # Real UCI dataset (235k+ URLs)
├── src/
│   ├── __init__.py
│   ├── feature_extractor.py                # DSA I string-based feature extractor
│   ├── domain_age.py                       # Optional live RDAP domain-age lookup
│   ├── train_and_analyse.py                # Analysis, plots, model training & report
│   └── predict.py                          # CLI classifier + risk explanation tool
├── tests/
│   └── test_feature_extractor.py           # Unit tests for string algorithms
├── models/
│   └── phishing_model.joblib               # Best trained classifier + metadata
├── reports/
│   ├── analysis_summary.md                 # Full comparison & accuracy report
│   ├── feature_comparison.csv              # Safe vs Phishing statistics table
│   ├── model_metrics.json                  # Metrics JSON for all classifiers
│   ├── feature_comparison.png              # Side-by-side feature chart
│   ├── confusion_matrix.png                # Best model confusion matrix
│   ├── roc_curves.png                      # ROC curve comparison
│   └── feature_importance.png              # Top Random Forest features
├── requirements.txt
└── README.md
```

---

## How to Run

1. **Install dependencies** (if not already installed):
   ```powershell
   pip install -r requirements.txt
   ```

2. **Run unit tests for the DSA I string feature extractor**:
   ```powershell
   python -m unittest discover -s tests -v
   ```

3. **Run feature analysis, train classifiers, and generate accuracy report + charts**:
   ```powershell
   python src\train_and_analyse.py --sample-size 50000
   ```
   *(Pass `--sample-size 0` to train on all unique URLs in the dataset.)*

4. **Predict whether a URL is Safe or Phishing**:
   ```powershell
   python src\predict.py "https://www.google.com"
   python src\predict.py "http://192.168.1.10/login/verify-account.php?id=123"
   python src\predict.py --check-age "https://example.com"
   python src\predict.py --interactive
   ```

---

## Dataset Label Note

In the original **UCI PhiUSIIL Phishing URL Dataset**:
- `label = 1` means **Legitimate (Safe)**
- `label = 0` means **Phishing**

Inside `src/train_and_analyse.py`, this is converted to the cybersecurity-standard target:
- `is_phishing = 1` (**Phishing**)
- `is_phishing = 0` (**Safe**)

## Domain Age Note

Bulk offline URL datasets cannot realistically run WHOIS/RDAP requests against 200k+ domains. To cover **domain age** cleanly:
- The offline ML models train strictly on the 31 pure-string lexical features extracted directly from the raw URL.
- For live single-URL checks, `src/domain_age.py` queries the public `rdap.org` endpoint (zero extra dependencies, graceful offline fallback) when `--check-age` is passed to `src/predict.py`.
