"""
ml_classifier.py
================
Advanced ML-Based Wormhole Attack Classification — UPGRADED.

Classifiers:
  - Random Forest
  - Support Vector Machine (SVM)
  - XGBoost (Extreme Gradient Boosting) — NEW

Additional Features:
  - Trust-score feature added to feature matrix
  - SHAP explainability (feature importance values) — NEW
  - Ensemble voting across RF + SVM + XGB — NEW

Features used:
  1. hop_count         – number of hops in the path
  2. end_to_end_delay  – estimated delay (seconds)
  3. src_dst_distance  – Euclidean distance between source & dest
  4. hop_ratio         – actual hops / expected hops (geometric)
  5. delay_per_hop     – delay / hop_count
  6. energy_consumed   – total energy consumed by packet (Joules) — NEW
  7. trust_score       – min trust score of nodes in path — NEW

Labels:
  0 = normal packet
  1 = packet traversed the wormhole tunnel
"""

import numpy as np
from sklearn.ensemble import RandomForestClassifier, VotingClassifier
from sklearn.svm import SVC
from sklearn.model_selection import train_test_split
from sklearn.metrics import (accuracy_score, precision_score,
                             recall_score, f1_score,
                             classification_report, confusion_matrix)
from sklearn.preprocessing import StandardScaler

from wsn_network import euclidean_distance
from detection import expected_hops

# XGBoost – gracefully handle if not installed
try:
    from xgboost import XGBClassifier
    XGBOOST_AVAILABLE = True
except ImportError:
    XGBClassifier = None
    XGBOOST_AVAILABLE = False

# SHAP – gracefully handle if not installed
try:
    import shap
    SHAP_AVAILABLE = True
except ImportError:
    shap = None
    SHAP_AVAILABLE = False


# ---------------------------------------------------------------------------
# Feature extraction
# ---------------------------------------------------------------------------

def extract_features(packets: list, positions: dict,
                     trust_scores: dict = None) -> tuple:
    """
    Build a feature matrix X and label vector y from the packet list.

    Only delivered packets are included.

    Parameters
    ----------
    packets : list[Packet]
    positions : dict  node_id -> (x, y)
    trust_scores : dict  node_id -> float (0–1), optional

    Returns
    -------
    X : np.ndarray  shape (n_samples, 7)
    y : np.ndarray  shape (n_samples,)
    indices : list  – original packet indices
    feature_names : list[str]
    """
    feature_names = [
        'hop_count',
        'end_to_end_delay',
        'src_dst_distance',
        'hop_ratio',
        'delay_per_hop',
        'energy_consumed',
        'min_trust_score',
    ]
    X, y, indices = [], [], []

    for idx, pkt in enumerate(packets):
        if not pkt.delivered:
            continue

        dist = euclidean_distance(positions[pkt.source],
                                  positions[pkt.destination])
        exp = expected_hops(dist)
        hop_ratio = pkt.hops / exp if exp > 0 else 1.0
        delay_per_hop = pkt.delay / pkt.hops if pkt.hops > 0 else pkt.delay

        # Energy feature (may be 0 if using older Packet without energy model)
        energy = getattr(pkt, 'energy_consumed', 0.0)

        # Trust score feature
        if trust_scores and pkt.path:
            path_trusts = [trust_scores.get(n, 1.0) for n in pkt.path]
            min_trust = min(path_trusts)
        else:
            min_trust = 1.0

        features = [
            pkt.hops,
            pkt.delay,
            dist,
            hop_ratio,
            delay_per_hop,
            energy,
            min_trust,
        ]
        X.append(features)
        y.append(int(pkt.through_wormhole))
        indices.append(idx)

    return np.array(X), np.array(y), indices, feature_names


# ---------------------------------------------------------------------------
# SHAP explainability
# ---------------------------------------------------------------------------

def compute_shap_values(model, X_test: np.ndarray,
                        feature_names: list) -> dict:
    """
    Compute SHAP values for the given model and test set.

    Returns
    -------
    dict with keys:
        'shap_values'     – np.ndarray (n_samples, n_features)
        'mean_abs_shap'   – per-feature mean |SHAP| value
        'feature_names'   – list of feature names
        'available'       – bool
    """
    if not SHAP_AVAILABLE:
        return {
            'shap_values': None,
            'mean_abs_shap': [0.0] * len(feature_names),
            'feature_names': feature_names,
            'available': False,
        }

    try:
        if hasattr(model, 'estimators_'):
            # Tree-based model → TreeExplainer (fast)
            explainer = shap.TreeExplainer(model)
            sv = explainer.shap_values(X_test)
            # For binary classification RF returns a list [class0, class1]
            if isinstance(sv, list):
                sv = sv[1]
        else:
            # Fallback: KernelExplainer (slow but universal)
            explainer = shap.KernelExplainer(model.predict_proba,
                                             shap.sample(X_test, 50))
            sv = explainer.shap_values(X_test)
            if isinstance(sv, list):
                sv = sv[1]

        mean_abs = np.abs(sv).mean(axis=0).tolist() if sv is not None else [0.0] * len(feature_names)
        return {
            'shap_values': sv.tolist() if sv is not None else None,
            'mean_abs_shap': mean_abs,
            'feature_names': feature_names,
            'available': True,
        }
    except Exception as ex:
        print(f"[SHAP] Warning: {ex}")
        return {
            'shap_values': None,
            'mean_abs_shap': [0.0] * len(feature_names),
            'feature_names': feature_names,
            'available': False,
        }


# ---------------------------------------------------------------------------
# Training & evaluation
# ---------------------------------------------------------------------------

def train_and_evaluate(X: np.ndarray, y: np.ndarray,
                       test_size: float = 0.3,
                       seed: int = 42,
                       trust_scores: dict = None) -> dict:
    """
    Train Random Forest, SVM, and XGBoost classifiers; evaluate on held-out
    test set.  Returns metrics for all models plus ensemble + SHAP.

    Parameters
    ----------
    X : np.ndarray
    y : np.ndarray
    test_size : float
    seed : int
    trust_scores : dict  (unused here, kept for API compatibility)

    Returns
    -------
    dict with keys:
        'random_forest', 'svm', 'xgboost', 'ensemble',
        'shap', 'feature_count', 'sample_count', 'positive_samples'
    """
    # Edge case guard
    unique_classes = np.unique(y)
    if len(unique_classes) < 2:
        print("[ML] Warning: Only one class present – skipping ML training.")
        empty = _empty_result()
        return {
            'random_forest': empty,
            'svm': empty,
            'xgboost': empty,
            'ensemble': empty,
            'shap': {'available': False, 'mean_abs_shap': [], 'feature_names': []},
        }

    if len(y) < 10:
        print("[ML] Warning: Very few samples – results may not be reliable.")

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=test_size, random_state=seed, stratify=y
    )

    # Standardise (important for SVM)
    scaler = StandardScaler()
    X_train_sc = scaler.fit_transform(X_train)
    X_test_sc  = scaler.transform(X_test)

    results = {}

    # ── Random Forest ────────────────────────────────────────────────────────
    rf = RandomForestClassifier(n_estimators=150, random_state=seed,
                                max_depth=10, min_samples_split=4)
    rf.fit(X_train, y_train)
    y_pred_rf = rf.predict(X_test)
    results['random_forest'] = _build_result(y_test, y_pred_rf, rf)
    results['random_forest']['feature_importances'] = rf.feature_importances_.tolist()

    # ── SVM ─────────────────────────────────────────────────────────────────
    svm = SVC(kernel='rbf', C=1.0, gamma='scale', random_state=seed,
              probability=True)
    svm.fit(X_train_sc, y_train)
    y_pred_svm = svm.predict(X_test_sc)
    results['svm'] = _build_result(y_test, y_pred_svm, svm)

    # ── XGBoost ─────────────────────────────────────────────────────────────
    if XGBOOST_AVAILABLE:
        xgb = XGBClassifier(
            n_estimators=150, max_depth=6, learning_rate=0.1,
            subsample=0.8, colsample_bytree=0.8,
            use_label_encoder=False, eval_metric='logloss',
            random_state=seed, verbosity=0,
        )
        xgb.fit(X_train, y_train)
        y_pred_xgb = xgb.predict(X_test)
        results['xgboost'] = _build_result(y_test, y_pred_xgb, xgb)
        results['xgboost']['feature_importances'] = xgb.feature_importances_.tolist()
    else:
        results['xgboost'] = _empty_result()
        results['xgboost']['note'] = 'XGBoost not installed. pip install xgboost'

    # ── Ensemble (majority vote: RF + SVM + XGB if available) ───────────────
    if XGBOOST_AVAILABLE:
        # Soft voting ensemble
        ens_preds = []
        for pred in [y_pred_rf, y_pred_svm, y_pred_xgb if XGBOOST_AVAILABLE else y_pred_rf]:
            ens_preds.append(pred)
        stacked = np.array(ens_preds)           # (3, n_test)
        y_pred_ens = np.round(stacked.mean(axis=0)).astype(int)
    else:
        # Two-model majority vote
        stacked = np.array([y_pred_rf, y_pred_svm])
        # Tie-break toward positive (security-first)
        y_pred_ens = np.where(stacked.sum(axis=0) >= 1, 1, 0)
    results['ensemble'] = _build_result(y_test, y_pred_ens, None)

    # ── SHAP (computed on Random Forest as representative tree model) ────────
    shap_result = compute_shap_values(rf, X_test, _feature_names())
    results['shap'] = shap_result

    return results


def _feature_names():
    return [
        'hop_count', 'end_to_end_delay', 'src_dst_distance',
        'hop_ratio', 'delay_per_hop', 'energy_consumed', 'min_trust_score',
    ]


def _build_result(y_true, y_pred, model) -> dict:
    """Pack evaluation metrics into a dictionary."""
    return {
        'accuracy':  accuracy_score(y_true, y_pred),
        'precision': precision_score(y_true, y_pred, zero_division=0),
        'recall':    recall_score(y_true, y_pred, zero_division=0),
        'f1':        f1_score(y_true, y_pred, zero_division=0),
        'confusion_matrix':      confusion_matrix(y_true, y_pred),
        'classification_report': classification_report(
            y_true, y_pred, zero_division=0),
        'model': model,
    }


def _empty_result() -> dict:
    """Return an empty result dict (used when training is skipped)."""
    return {
        'accuracy':  0.0,
        'precision': 0.0,
        'recall':    0.0,
        'f1':        0.0,
        'confusion_matrix':      None,
        'classification_report': 'N/A – insufficient data',
        'model': None,
    }
