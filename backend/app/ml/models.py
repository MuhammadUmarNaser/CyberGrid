"""Train and run CyberGrid's three-model hybrid ML detector.

Random Forest uses explicitly documented synthetic behavioural training profiles.
It is a demonstration classifier, not a model trained on externally verified attack labels.
"""
from __future__ import annotations
import time
from typing import Any
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.neighbors import LocalOutlierFactor
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from app.ml.feature_engineering import FEATURE_COLUMNS, build_ip_features

def _synthetic_training_profiles(seed: int = 462, per_class: int = 1200):
    """Create reproducible normal/attack feature profiles for supervised demonstration."""
    rng = np.random.default_rng(seed)
    normal = np.column_stack([
        rng.poisson(12, per_class), rng.poisson(1.2, per_class),
        rng.poisson(8, per_class), rng.poisson(.3, per_class),
        rng.beta(1.2, 8, per_class), rng.beta(5, 2, per_class),
        rng.integers(1, 3, per_class), rng.integers(1, 4, per_class),
        rng.gamma(1.2, .15, per_class), rng.uniform(.2, 48, per_class),
        rng.beta(1, 8, per_class),
    ])
    attack = np.column_stack([
        rng.poisson(45, per_class)+12, rng.poisson(30, per_class)+8,
        rng.poisson(3, per_class), rng.poisson(8, per_class),
        rng.uniform(.55, 1, per_class), rng.beta(1, 8, per_class),
        rng.integers(1, 12, per_class), rng.integers(1, 5, per_class),
        rng.gamma(3.5, 1.2, per_class)+.5, rng.uniform(.01, 4, per_class),
        rng.beta(2, 3, per_class),
    ])
    X = np.vstack([normal, attack]).astype(float)
    y = np.concatenate([np.zeros(per_class, dtype=int), np.ones(per_class, dtype=int)])
    return X, y

def run_hybrid_ml(df: pd.DataFrame, contamination: float = 0.08) -> dict[str, Any]:
    """Fit unsupervised detectors on this run and score IP behaviour; RF uses synthetic profiles."""
    start = time.perf_counter()
    features = build_ip_features(df)
    if features.empty:
        return {"models": {}, "records_scored": 0, "anomalies": [], "feature_columns": FEATURE_COLUMNS}
    X = features[FEATURE_COLUMNS].to_numpy(dtype=float)
    # Robust clipping prevents extreme values from destabilizing distance-based LOF.
    X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
    model_timings = {}
    scaler = StandardScaler()
    Xs = scaler.fit_transform(X)
    if len(X) < 3:
        if_scores = np.zeros(len(X))
        lof_scores = np.zeros(len(X))
        if_flags = np.zeros(len(X), dtype=int)
        lof_flags = np.zeros(len(X), dtype=int)
    else:
        model_start = time.perf_counter()
        iso = IsolationForest(n_estimators=150, contamination=float(min(max(contamination, .01), .35)), random_state=462, n_jobs=1)
        if_flags = (iso.fit_predict(Xs) == -1).astype(int)
        if_scores = -iso.score_samples(Xs)
        model_timings["isolation_forest_ms"] = round((time.perf_counter()-model_start)*1000, 3)
        model_start = time.perf_counter()
        neighbors = min(20, len(X)-1)
        lof = LocalOutlierFactor(n_neighbors=max(2, neighbors), contamination=float(min(max(contamination, .01), .35)))
        lof_flags = (lof.fit_predict(Xs) == -1).astype(int)
        lof_scores = -lof.negative_outlier_factor_
        model_timings["local_outlier_factor_ms"] = round((time.perf_counter()-model_start)*1000, 3)
    train_x, train_y = _synthetic_training_profiles()
    model_start = time.perf_counter()
    rf = make_pipeline(StandardScaler(), RandomForestClassifier(n_estimators=160, max_depth=12, min_samples_leaf=2, class_weight="balanced", random_state=462, n_jobs=1))
    rf.fit(train_x, train_y)
    rf_prob = rf.predict_proba(X)[:, 1]
    model_timings["random_forest_fit_and_inference_ms"] = round((time.perf_counter()-model_start)*1000, 3)
    # Normalize unsupervised scores within the current run for display/correlation only.
    def norm(a):
        lo, hi = float(np.min(a)), float(np.max(a))
        return np.zeros_like(a) if hi-lo < 1e-12 else (a-lo)/(hi-lo)
    if_norm, lof_norm = norm(if_scores), norm(lof_scores)
    rows=[]
    for i, row in features.iterrows():
        score = float(100 * (0.35*if_norm[i] + 0.25*lof_norm[i] + 0.40*rf_prob[i]))
        fired=[]
        if if_flags[i]: fired.append("ISOLATION_FOREST")
        if lof_flags[i]: fired.append("LOCAL_OUTLIER_FACTOR")
        if rf_prob[i] >= 0.60: fired.append("RANDOM_FOREST")
        if score >= 65: severity="HIGH"
        elif score >= 40: severity="MEDIUM"
        else: severity="LOW"
        rows.append({
            "source_ip": str(row["source_ip"]), "anomaly_score": round(float(if_scores[i]),5),
            "lof_score": round(float(lof_scores[i]),5), "rf_attack_probability": round(float(rf_prob[i]),5),
            "hybrid_score": round(score,2), "severity": severity,
            "is_anomaly": bool(if_flags[i] or lof_flags[i] or rf_prob[i]>=0.60),
            "models_triggered": fired, "features": {k: (int(row[k]) if k in {"event_count","failed_count","success_count","denied_count","unique_users","unique_services"} else round(float(row[k]),5)) for k in FEATURE_COLUMNS},
        })
    rows.sort(key=lambda r:r["hybrid_score"], reverse=True)
    elapsed=(time.perf_counter()-start)*1000
    return {
        "model_version":"cybergrid-hybrid-ml-1.0",
        "records_scored":int(len(features)),
        "anomalies":rows,
        "anomaly_count":sum(1 for r in rows if r["is_anomaly"]),
        "models":{
            "isolation_forest":{"type":"unsupervised","flagged":int(sum(if_flags)),"estimators":150},
            "local_outlier_factor":{"type":"unsupervised","flagged":int(sum(lof_flags)),"neighbors":min(20,max(2,len(X)-1))},
            "random_forest":{"type":"supervised_demo","flagged":int(sum(rf_prob>=.60)),"training_note":"Trained on reproducible synthetic normal/attack feature profiles; not externally validated labels.","estimators":160},
        },
        "feature_columns":FEATURE_COLUMNS,
        "inference_time_ms":round(elapsed,3),
        "model_timings": model_timings,
        "notice":"Anomaly scores are relative to this dataset. ML flags are investigation signals, not proof of malicious activity.",
    }
