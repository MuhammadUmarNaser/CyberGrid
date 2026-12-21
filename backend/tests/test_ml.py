import pandas as pd
from app.ml.feature_engineering import build_ip_features
from app.ml.models import run_hybrid_ml

def sample_logs():
    return pd.DataFrame([
        {"timestamp":"2026-12-01 01:00:00","source_ip":"192.0.2.10","username":"alice","event_type":"LOGIN_FAILED","status":"FAILED","service":"ssh"},
        {"timestamp":"2026-12-01 01:01:00","source_ip":"192.0.2.10","username":"alice","event_type":"LOGIN_FAILED","status":"FAILED","service":"ssh"},
        {"timestamp":"2026-12-01 01:02:00","source_ip":"192.0.2.10","username":"alice","event_type":"LOGIN_SUCCESS","status":"SUCCESS","service":"ssh"},
        {"timestamp":"2026-12-01 12:00:00","source_ip":"198.51.100.20","username":"bob","event_type":"LOGIN_SUCCESS","status":"SUCCESS","service":"web"},
        {"timestamp":"2026-12-01 12:04:00","source_ip":"198.51.100.20","username":"bob","event_type":"LOGIN_SUCCESS","status":"SUCCESS","service":"web"},
        {"timestamp":"2026-12-01 12:08:00","source_ip":"198.51.100.20","username":"bob","event_type":"LOGIN_SUCCESS","status":"SUCCESS","service":"web"},
    ])

def test_feature_engineering_returns_one_row_per_ip():
    features = build_ip_features(sample_logs())
    assert len(features) == 2
    assert set(features.columns) >= {"source_ip","event_count","failure_ratio"}
    attacker = features.set_index("source_ip").loc["192.0.2.10"]
    assert attacker["failed_count"] == 2
    assert attacker["failure_ratio"] > 0.5

def test_hybrid_ml_returns_all_three_model_outputs():
    result = run_hybrid_ml(sample_logs())
    assert result["records_scored"] == 2
    assert set(result["models"]) == {"isolation_forest","local_outlier_factor","random_forest"}
    assert len(result["anomalies"]) == 2
    assert all(0 <= row["hybrid_score"] <= 100 for row in result["anomalies"])
