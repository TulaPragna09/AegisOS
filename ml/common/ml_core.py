"""Pure NumPy/SciPy ML core: stratified split, TF-IDF, L-BFGS-B Logistic Regression, Adam MLP, and metrics."""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Callable, Iterable

import numpy as np
from scipy.optimize import minimize
from scipy.sparse import csr_matrix
from scipy.stats import rankdata


def stratified_split_indices(
    y: np.ndarray, test_size: float = 0.2, seed: int = 42
) -> tuple[np.ndarray, np.ndarray]:
    """Return deterministic stratified (train_idx, test_idx) arrays."""
    rng = np.random.default_rng(seed)
    train_parts: list[np.ndarray] = []
    test_parts: list[np.ndarray] = []
    for cls in np.unique(y):
        cls_idx = np.where(y == cls)[0]
        rng.shuffle(cls_idx)
        n_test = max(1, int(round(len(cls_idx) * test_size)))
        test_parts.append(cls_idx[:n_test])
        train_parts.append(cls_idx[n_test:])
    train_idx = np.concatenate(train_parts)
    test_idx = np.concatenate(test_parts)
    rng.shuffle(train_idx)
    rng.shuffle(test_idx)
    return train_idx, test_idx


@dataclass
class DenseScaler:
    mean_: np.ndarray | None = None
    scale_: np.ndarray | None = None

    def fit_transform(self, X: np.ndarray) -> np.ndarray:
        self.mean_ = X.mean(axis=0)
        std = X.std(axis=0)
        self.scale_ = np.where(std < 1e-12, 1.0, std)
        return (X - self.mean_) / self.scale_

    def transform(self, X: np.ndarray) -> np.ndarray:
        assert self.mean_ is not None and self.scale_ is not None
        return (X - self.mean_) / self.scale_


def _sigmoid(z: np.ndarray) -> np.ndarray:
    z_clip = np.clip(z, -40.0, 40.0)
    return 1.0 / (1.0 + np.exp(-z_clip))


class LogisticRegressionL2:
    """Binary L2-regularized Logistic Regression solved via SciPy L-BFGS-B."""

    def __init__(self, c_reg: float = 1.0, class_weight: str | None = None, max_iter: int = 500):
        self.c_reg = c_reg
        self.class_weight = class_weight
        self.max_iter = max_iter
        self.coef_: np.ndarray | None = None
        self.intercept_: float = 0.0

    def fit(self, X: np.ndarray | csr_matrix, y: np.ndarray) -> "LogisticRegressionL2":
        n_samples, n_features = X.shape
        y_f = y.astype(np.float64)

        if self.class_weight == "balanced":
            n_pos = max(1.0, float((y_f == 1.0).sum()))
            n_neg = max(1.0, float((y_f == 0.0).sum()))
            w_pos = n_samples / (2.0 * n_pos)
            w_neg = n_samples / (2.0 * n_neg)
            sample_weights = np.where(y_f == 1.0, w_pos, w_neg)
        else:
            sample_weights = np.ones(n_samples, dtype=np.float64)

        reg_strength = 1.0 / self.c_reg

        def loss_and_grad(params: np.ndarray) -> tuple[float, np.ndarray]:
            w = params[:-1]
            b = params[-1]
            logits = X @ w + b
            probs = _sigmoid(logits)
            eps = 1e-12
            bce = -(
                y_f * np.log(np.clip(probs, eps, 1.0))
                + (1.0 - y_f) * np.log(np.clip(1.0 - probs, eps, 1.0))
            )
            loss = float(np.sum(sample_weights * bce) + 0.5 * reg_strength * np.dot(w, w))
            err = sample_weights * (probs - y_f)
            grad_w = np.asarray(X.T @ err).ravel() + reg_strength * w
            grad_b = float(np.sum(err))
            return loss, np.append(grad_w, grad_b)

        init = np.zeros(n_features + 1, dtype=np.float64)
        res = minimize(
            loss_and_grad,
            init,
            jac=True,
            method="L-BFGS-B",
            options={"maxiter": self.max_iter},
        )
        self.coef_ = res.x[:-1].copy()
        self.intercept_ = float(res.x[-1])
        return self

    def predict_proba(self, X: np.ndarray | csr_matrix) -> np.ndarray:
        assert self.coef_ is not None
        return _sigmoid(np.asarray(X @ self.coef_).ravel() + self.intercept_)


class CompactMlpClassifier:
    """2-hidden-layer ReLU + Sigmoid MLP trained with Adam and validation early stopping."""

    def __init__(
        self,
        hidden_dims: tuple[int, int] = (32, 16),
        lr: float = 1e-3,
        l2: float = 1e-4,
        batch_size: int = 256,
        max_epochs: int = 35,
        patience: int = 5,
        seed: int = 42,
    ):
        self.hidden_dims = hidden_dims
        self.lr = lr
        self.l2 = l2
        self.batch_size = batch_size
        self.max_epochs = max_epochs
        self.patience = patience
        self.seed = seed
        self.coefs_: list[np.ndarray] = []
        self.intercepts_: list[np.ndarray] = []

    def fit(self, X: np.ndarray, y: np.ndarray) -> "CompactMlpClassifier":
        tr_idx, val_idx = stratified_split_indices(y, test_size=0.1, seed=self.seed)
        X_tr, y_tr = X[tr_idx], y[tr_idx].astype(np.float64)
        X_val, y_val = X[val_idx], y[val_idx].astype(np.float64)

        rng = np.random.default_rng(self.seed)
        dims = [X.shape[1], self.hidden_dims[0], self.hidden_dims[1], 1]
        weights = [
            rng.normal(0.0, math.sqrt(2.0 / dims[i]), size=(dims[i], dims[i + 1]))
            for i in range(len(dims) - 1)
        ]
        biases = [np.zeros(dims[i + 1], dtype=np.float64) for i in range(len(dims) - 1)]

        m_w = [np.zeros_like(w) for w in weights]
        v_w = [np.zeros_like(w) for w in weights]
        m_b = [np.zeros_like(b) for b in biases]
        v_b = [np.zeros_like(b) for b in biases]

        best_val_loss = float("inf")
        best_params = ([w.copy() for w in weights], [b.copy() for b in biases])
        wait = 0
        step = 0
        beta1, beta2, eps = 0.9, 0.999, 1e-8

        for _epoch in range(self.max_epochs):
            perm = rng.permutation(len(X_tr))
            for start in range(0, len(X_tr), self.batch_size):
                batch = perm[start : start + self.batch_size]
                xb = X_tr[batch]
                yb = y_tr[batch, None]
                n_b = len(batch)

                # Forward pass
                a0 = xb
                z1 = a0 @ weights[0] + biases[0]
                a1 = np.maximum(0.0, z1)
                z2 = a1 @ weights[1] + biases[1]
                a2 = np.maximum(0.0, z2)
                z3 = a2 @ weights[2] + biases[2]
                out = _sigmoid(z3)

                # Backward pass
                dz3 = (out - yb) / n_b
                gw2 = a2.T @ dz3 + self.l2 * weights[2]
                gb2 = dz3.sum(axis=0)

                da2 = dz3 @ weights[2].T
                dz2 = da2 * (z2 > 0.0)
                gw1 = a1.T @ dz2 + self.l2 * weights[1]
                gb1 = dz2.sum(axis=0)

                da1 = dz2 @ weights[1].T
                dz1 = da1 * (z1 > 0.0)
                gw0 = a0.T @ dz1 + self.l2 * weights[0]
                gb0 = dz1.sum(axis=0)

                step += 1
                grads_w = [gw0, gw1, gw2]
                grads_b = [gb0, gb1, gb2]
                for i in range(3):
                    m_w[i] = beta1 * m_w[i] + (1.0 - beta1) * grads_w[i]
                    v_w[i] = beta2 * v_w[i] + (1.0 - beta2) * (grads_w[i] ** 2)
                    m_hat = m_w[i] / (1.0 - beta1**step)
                    v_hat = v_w[i] / (1.0 - beta2**step)
                    weights[i] -= self.lr * m_hat / (np.sqrt(v_hat) + eps)

                    m_b[i] = beta1 * m_b[i] + (1.0 - beta1) * grads_b[i]
                    v_b[i] = beta2 * v_b[i] + (1.0 - beta2) * (grads_b[i] ** 2)
                    mb_hat = m_b[i] / (1.0 - beta1**step)
                    vb_hat = v_b[i] / (1.0 - beta2**step)
                    biases[i] -= self.lr * mb_hat / (np.sqrt(vb_hat) + eps)

            # Validation BCE
            self.coefs_ = weights
            self.intercepts_ = biases
            val_p = np.clip(self.predict_proba(X_val), 1e-12, 1.0 - 1e-12)
            val_loss = float(-np.mean(y_val * np.log(val_p) + (1.0 - y_val) * np.log(1.0 - val_p)))
            if val_loss < best_val_loss - 1e-5:
                best_val_loss = val_loss
                best_params = ([w.copy() for w in weights], [b.copy() for b in biases])
                wait = 0
            else:
                wait += 1
                if wait >= self.patience:
                    break

        self.coefs_, self.intercepts_ = best_params
        return self

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        a = X
        for i in range(len(self.coefs_) - 1):
            a = np.maximum(0.0, a @ self.coefs_[i] + self.intercepts_[i])
        logits = a @ self.coefs_[-1] + self.intercepts_[-1]
        return _sigmoid(logits.ravel())


class SublinearTfidfVectorizer:
    """Matches scikit-learn TfidfVectorizer(sublinear_tf=True, smooth_idf=True, norm='l2')."""

    def __init__(self, tokenizer: Callable[[str], list[str]], max_features: int = 3000):
        self.tokenizer = tokenizer
        self.max_features = max_features
        self.vocabulary_: dict[str, int] = {}
        self.idf_: np.ndarray = np.array([], dtype=np.float64)

    def fit_transform(self, texts: Iterable[str]) -> csr_matrix:
        docs = list(texts)
        n_docs = len(docs)
        df_counts: dict[str, int] = {}
        tf_counts_all: dict[str, int] = {}
        doc_tokens: list[list[str]] = []

        for text in docs:
            toks = self.tokenizer(text)
            doc_tokens.append(toks)
            seen: set[str] = set()
            for t in toks:
                tf_counts_all[t] = tf_counts_all.get(t, 0) + 1
                if t not in seen:
                    df_counts[t] = df_counts.get(t, 0) + 1
                    seen.add(t)

        # Keep top max_features by total term frequency (tie-break lexicographically)
        top_terms = sorted(
            tf_counts_all.keys(), key=lambda t: (-tf_counts_all[t], t)
        )[: self.max_features]
        top_terms.sort()
        self.vocabulary_ = {term: i for i, term in enumerate(top_terms)}
        self.idf_ = np.array(
            [math.log((1.0 + n_docs) / (1.0 + df_counts[t])) + 1.0 for t in top_terms],
            dtype=np.float64,
        )
        return self._build_matrix(doc_tokens)

    def transform(self, texts: Iterable[str]) -> csr_matrix:
        doc_tokens = [self.tokenizer(t) for t in texts]
        return self._build_matrix(doc_tokens)

    def _build_matrix(self, doc_tokens: list[list[str]]) -> csr_matrix:
        rows: list[int] = []
        cols: list[int] = []
        vals: list[float] = []
        vocab = self.vocabulary_
        idf = self.idf_

        for r, toks in enumerate(doc_tokens):
            counts: dict[int, int] = {}
            for t in toks:
                idx = vocab.get(t)
                if idx is not None:
                    counts[idx] = counts.get(idx, 0) + 1
            if not counts:
                continue
            vec = [(c_idx, (1.0 + math.log(cnt)) * idf[c_idx]) for c_idx, cnt in counts.items()]
            norm = math.sqrt(sum(v * v for _, v in vec))
            if norm > 0.0:
                for c_idx, v in vec:
                    rows.append(r)
                    cols.append(c_idx)
                    vals.append(v / norm)

        return csr_matrix((vals, (rows, cols)), shape=(len(doc_tokens), len(vocab)), dtype=np.float64)


def compute_binary_metrics(name: str, y_true: np.ndarray, y_prob: np.ndarray, threshold: float = 0.5) -> dict:
    y_hat = (y_prob >= threshold).astype(int)
    tp = int(((y_true == 1) & (y_hat == 1)).sum())
    tn = int(((y_true == 0) & (y_hat == 0)).sum())
    fp = int(((y_true == 0) & (y_hat == 1)).sum())
    fn = int(((y_true == 1) & (y_hat == 0)).sum())

    acc = (tp + tn) / max(1, len(y_true))
    prec = tp / max(1, tp + fp)
    rec = tp / max(1, tp + fn)
    f1 = (2.0 * prec * rec) / max(1e-12, prec + rec)

    # Exact ROC-AUC using average ranks (handles ties properly)
    n_pos = int((y_true == 1).sum())
    n_neg = int((y_true == 0).sum())
    if n_pos == 0 or n_neg == 0:
        roc_auc = 0.0
    else:
        ranks = rankdata(y_prob)
        pos_rank_sum = float(ranks[y_true == 1].sum())
        roc_auc = (pos_rank_sum - n_pos * (n_pos + 1) / 2.0) / (n_pos * n_neg)

    return {
        "model": name,
        "accuracy": round(acc, 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "roc_auc": round(float(roc_auc), 4),
        "confusion_matrix": [[tn, fp], [fn, tp]],
    }
