"""Lightweight, explainable text classifier.

TF-IDF (word + character n-grams) + logistic regression. Character n-grams
make it robust to typos and missing Turkish letters; the linear model lets us
show *which words* pushed a message towards "fraud". The whole model is a few
MB and scores a message in about a millisecond, so it can run on the phone
(edge tier) without a GPU.
"""
from __future__ import annotations

import csv
import threading
from dataclasses import dataclass
from pathlib import Path

import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import FeatureUnion, Pipeline

from .normalizer import mask

ROOT = Path(__file__).resolve().parent.parent.parent
DATASET = ROOT / "app" / "data" / "dataset.csv"
MODEL_PATH = ROOT / "models" / "text_model.joblib"

_PLACEHOLDERS = {"urltoken", "phonetoken", "amounttoken", "numtoken", "ibantoken"}


@dataclass
class MLResult:
    probability: float
    top_terms: list[tuple[str, float]]


def build_pipeline() -> Pipeline:
    features = FeatureUnion([
        ("word", TfidfVectorizer(analyzer="word", ngram_range=(1, 2), min_df=2, sublinear_tf=True)),
        ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=3, sublinear_tf=True, max_features=40000)),
    ])
    clf = LogisticRegression(C=2.0, class_weight="balanced", max_iter=2000)
    return Pipeline([("features", features), ("clf", clf)])


def load_dataset(path: Path = DATASET) -> tuple[list[str], list[int], list[str]]:
    texts, labels, groups = [], [], []
    with path.open(encoding="utf-8") as f:
        for row in csv.DictReader(f):
            texts.append(row["text"])
            labels.append(int(row["label"]))
            groups.append(row["template_id"])
    return texts, labels, groups


def train(texts: list[str], labels: list[int]) -> Pipeline:
    pipe = build_pipeline()
    pipe.fit([mask(t) for t in texts], labels)
    return pipe


class TextModel:
    def __init__(self, path: Path = MODEL_PATH) -> None:
        self.path = path
        self._pipe: Pipeline | None = None
        self._lock = threading.Lock()
        self._names = None

    @property
    def pipe(self) -> Pipeline:
        if self._pipe is None:
            with self._lock:
                if self._pipe is None:
                    self._pipe = self._load_or_train()
        return self._pipe

    def _load_or_train(self) -> Pipeline:
        if self.path.exists():
            return joblib.load(self.path)
        if not DATASET.exists():
            from scripts.generate_dataset import OUT, build  # type: ignore
            import csv as _csv
            rows = build()
            with OUT.open("w", newline="", encoding="utf-8") as f:
                w = _csv.DictWriter(f, fieldnames=["text", "label", "category", "template_id"])
                w.writeheader()
                w.writerows(rows)
        texts, labels, _ = load_dataset()
        pipe = train(texts, labels)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(pipe, self.path)
        return pipe

    def predict(self, text: str, explain: bool = True) -> MLResult:
        masked = mask(text)
        pipe = self.pipe
        prob = float(pipe.predict_proba([masked])[0][1])
        terms: list[tuple[str, float]] = []
        if explain:
            word_vec: TfidfVectorizer = pipe.named_steps["features"].transformer_list[0][1]
            n_word = len(word_vec.vocabulary_)
            coefs = pipe.named_steps["clf"].coef_[0][:n_word]
            x = word_vec.transform([masked])
            idx = x.nonzero()[1]
            if self._names is None:
                self._names = word_vec.get_feature_names_out()
            contrib = [(self._names[i], float(x[0, i] * coefs[i])) for i in idx]
            contrib = [(t, c) for t, c in contrib if not set(t.split()) & _PLACEHOLDERS]
            terms = sorted(contrib, key=lambda kv: -abs(kv[1]))[:5]
        return MLResult(round(prob, 4), [(t, round(c, 3)) for t, c in terms])

    def predict_many(self, texts: list[str]) -> np.ndarray:
        return self.pipe.predict_proba([mask(t) for t in texts])[:, 1]
