"""Offline evaluation -> reports/evaluation.json

1. Held-out templates: whole message templates are kept out of training
   (GroupKFold), so the score reflects new wording, not memorisation.
2. Challenge set: hand-written realistic messages (tests/challenge_set.csv)
   that share no templates with the training data, scored by the full engine
   (ML + rules + URL + sender).

Metrics follow the project's success criteria: precision, recall, false
positive rate and detection latency.

Usage:  python scripts/evaluate.py
"""
from __future__ import annotations

import csv
import json
import statistics
import sys
import time
from pathlib import Path

import numpy as np
from sklearn.metrics import precision_recall_fscore_support, roc_auc_score
from sklearn.model_selection import GroupKFold

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.detection.engine import RiskEngine  # noqa: E402
from app.detection.ml_model import load_dataset, train  # noqa: E402
from app.detection.normalizer import mask  # noqa: E402

THRESHOLD = 35  # score >= 35 => flagged (ŞÜPHELİ or worse)


def rates(y_true, y_pred) -> dict:
    y_true, y_pred = np.asarray(y_true), np.asarray(y_pred)
    p, r, f, _ = precision_recall_fscore_support(y_true, y_pred, average="binary", zero_division=0)
    fp = int(((y_pred == 1) & (y_true == 0)).sum())
    tn = int(((y_pred == 0) & (y_true == 0)).sum())
    return {"precision": round(float(p), 3), "recall": round(float(r), 3), "f1": round(float(f), 3),
            "false_positive_rate": round(fp / (fp + tn), 3) if fp + tn else None, "n": int(len(y_true))}


def grouped_cv() -> dict:
    texts, labels, groups = load_dataset()
    y = np.array(labels)
    probs = np.zeros(len(texts))
    for tr, te in GroupKFold(n_splits=5).split(texts, y, groups):
        pipe = train([texts[i] for i in tr], y[tr].tolist())
        probs[te] = pipe.predict_proba([mask(texts[i]) for i in te])[:, 1]
    out = rates(y, (probs >= 0.5).astype(int))
    out["roc_auc"] = round(float(roc_auc_score(y, probs)), 3)
    out["note"] = "ML model alone, 5-fold cross-validation with whole templates held out."
    return out


def challenge() -> dict:
    engine = RiskEngine()
    rows = list(csv.DictReader((ROOT / "tests" / "challenge_set.csv").open(encoding="utf-8")))
    y, pred, lat, misses = [], [], [], []
    for r in rows:
        t0 = time.perf_counter()
        res = engine.analyse(r["text"], r["sender"], r["channel"])
        lat.append((time.perf_counter() - t0) * 1000)
        y.append(int(r["label"]))
        pred.append(int(res.risk_score >= THRESHOLD))
        if pred[-1] != y[-1]:
            misses.append({"text": r["text"][:90], "label": int(r["label"]), "score": res.risk_score})
    out = rates(y, pred)
    lat.sort()
    out.update({"latency_ms_p50": round(statistics.median(lat), 2), "latency_ms_p95": round(lat[int(0.95 * (len(lat) - 1))], 2),
                "errors": misses, "note": "Full engine on hand-written messages unseen in training."})
    return out


def edge_ratio() -> dict:
    """Share of ordinary chat traffic cleared on-device by the edge pre-filter."""
    engine = RiskEngine()
    texts, labels, _ = load_dataset()
    legit = [t for t, l in zip(texts, labels) if l == 0]
    cleared = sum(engine.edge_prefilter(t) for t in legit)
    return {"legit_messages": len(legit), "cleared_on_device": cleared,
            "ratio": round(cleared / len(legit), 3),
            "note": "Synthetic legit set is rich in bank/cargo/OTP notices; real personal chat traffic is expected to clear at a higher rate."}


if __name__ == "__main__":
    report = {"generated_at": time.strftime("%Y-%m-%d %H:%M"), "threshold": THRESHOLD,
              "grouped_cv": grouped_cv(), "challenge_set": challenge(), "edge_tier": edge_ratio()}
    out = ROOT / "reports" / "evaluation.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
