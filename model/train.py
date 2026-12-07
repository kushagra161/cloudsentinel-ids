"""Train the intrusion-detection model and export it for the Lambda detector.

Real data:   python model/train.py --csv path/to/CICIoT2023_merged.csv
Demo data:   python model/train.py --synthetic   (generates realistic-shaped flows, no download)
"""
import argparse
import json
import pathlib

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, f1_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

# Subset of CICIoT2023 flow features that are cheap to compute at the edge
FEATURES = [
    "flow_duration", "Header_Length", "Protocol Type", "Rate", "syn_flag_number",
    "ack_flag_number", "rst_flag_number", "fin_flag_number", "Tot size", "IAT",
    "Number", "Magnitue", "Variance", "AVG",
]
# CICIoT2023 has 34 fine-grained labels; we group them into 7 actionable families
FAMILY = {"BENIGN": "Benign", "DDOS": "DDoS", "DOS": "DoS", "MIRAI": "Mirai",
          "RECON": "Recon", "SPOOFING": "Spoofing", "MITM": "Spoofing"}
OUT = pathlib.Path(__file__).parent / "artifacts"


def to_family(label: str) -> str:
    up = label.upper()
    for key, fam in FAMILY.items():
        if up.startswith(key) or key in up.split("-")[0]:
            return fam
    return "Web"  # SQLi, XSS, CommandInjection, Backdoor, Uploading_Attack, BrowserHijacking


def synthetic(n=30000, seed=7) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    profiles = {  # (rate, syn, size, duration) — rough shapes of each attack family
        "Benign": (50, 0.05, 600, 30), "DDoS": (5000, 0.9, 60, 0.5), "DoS": (2000, 0.7, 80, 1),
        "Mirai": (800, 0.4, 120, 2), "Recon": (300, 0.6, 50, 0.2), "Spoofing": (150, 0.1, 300, 5),
        "Web": (80, 0.1, 900, 8),
    }
    rows = []
    weights = np.array([0.30, 0.25, 0.12, 0.10, 0.08, 0.08, 0.07])
    labels = rng.choice(list(profiles), size=n, p=weights / weights.sum())
    for lab in labels:
        rate, syn, size, dur = profiles[lab]
        rows.append({
            "flow_duration": abs(rng.normal(dur, dur * 0.4)), "Header_Length": abs(rng.normal(size * 0.3, 20)),
            "Protocol Type": rng.choice([6, 17, 1]), "Rate": abs(rng.normal(rate, rate * 0.3)),
            "syn_flag_number": float(rng.random() < syn), "ack_flag_number": float(rng.random() < 1 - syn),
            "rst_flag_number": float(rng.random() < 0.05), "fin_flag_number": float(rng.random() < 0.1),
            "Tot size": abs(rng.normal(size, size * 0.25)), "IAT": abs(rng.normal(1 / rate, 0.001)),
            "Number": rng.integers(1, 15), "Magnitue": abs(rng.normal(np.sqrt(size), 2)),
            "Variance": abs(rng.normal(size * 0.1, 5)), "AVG": abs(rng.normal(size, size * 0.2)),
            "label": lab,
        })
    return pd.DataFrame(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv")
    ap.add_argument("--synthetic", action="store_true")
    args = ap.parse_args()

    if args.csv:
        df = pd.read_csv(args.csv)
        df["label"] = df["label"].astype(str).map(to_family)
    else:
        df = synthetic()

    X, y = df[FEATURES], df["label"]
    X_tr, X_te, y_tr, y_te = train_test_split(X, y, test_size=0.2, stratify=y, random_state=42)
    model = Pipeline([
        ("scale", StandardScaler()),
        ("rf", RandomForestClassifier(n_estimators=120, max_depth=18, class_weight="balanced",
                                      n_jobs=-1, random_state=42)),
    ])
    model.fit(X_tr, y_tr)
    pred = model.predict(X_te)
    print(classification_report(y_te, pred, digits=3))

    OUT.mkdir(exist_ok=True)
    joblib.dump(model, OUT / "ids_model.joblib", compress=3)
    meta = {"features": FEATURES, "classes": list(model.classes_),
            "macro_f1": round(f1_score(y_te, pred, average="macro"), 4)}
    (OUT / "model_meta.json").write_text(json.dumps(meta, indent=2))
    print("saved", OUT / "ids_model.joblib", meta["macro_f1"])


if __name__ == "__main__":
    main()
