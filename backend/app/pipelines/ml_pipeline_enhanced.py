"""
Enhanced ML Pipeline with Advanced Models and Features.

This module extends the base ML pipeline with:
- XGBoost/LightGBM models
- Advanced feature engineering
- Hyperparameter optimization
- Better evaluation metrics
- SHAP explainability
"""

from __future__ import annotations

import json
import logging
import pickle
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, VotingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    precision_recall_fscore_support,
    roc_auc_score,
    roc_curve,
)
from sklearn.model_selection import (
    RandomizedSearchCV,
    StratifiedKFold,
    cross_val_score,
    train_test_split,
)
from sklearn.preprocessing import StandardScaler
from scipy.stats import randint, uniform

# Try to import advanced models (optional dependencies)
try:
    import xgboost as xgb
    XGBOOST_AVAILABLE = True
except ImportError:
    XGBOOST_AVAILABLE = False
    logging.warning("XGBoost not available. Install with: pip install xgboost")

try:
    import lightgbm as lgb
    LIGHTGBM_AVAILABLE = True
except ImportError:
    LIGHTGBM_AVAILABLE = False
    logging.warning("LightGBM not available. Install with: pip install lightgbm")

try:
    from imblearn.over_sampling import SMOTE
    SMOTE_AVAILABLE = True
except ImportError:
    SMOTE_AVAILABLE = False
    logging.warning("SMOTE not available. Install with: pip install imbalanced-learn")

logger = logging.getLogger(__name__)


def engineer_advanced_features(correlation_df: pd.DataFrame) -> pd.DataFrame:
    """
    Engineer advanced features from correlation data.
    
    Adds:
    - Temporal features (hour, day, time patterns)
    - Statistical features (percentiles, consistency)
    - Interaction features (feature combinations)
    - Network features (if available)
    
    Args:
        correlation_df: DataFrame with correlation features
        
    Returns:
        DataFrame with additional engineered features
    """
    df = correlation_df.copy()
    
    # Temporal features
    if "exit_timestamp" in df.columns:
        df["exit_timestamp"] = pd.to_datetime(df["exit_timestamp"])
        df["exit_hour"] = df["exit_timestamp"].dt.hour
        df["exit_day_of_week"] = df["exit_timestamp"].dt.dayofweek
        
        # Circular encoding for time (sine/cosine)
        df["exit_hour_sin"] = np.sin(2 * np.pi * df["exit_hour"] / 24)
        df["exit_hour_cos"] = np.cos(2 * np.pi * df["exit_hour"] / 24)
        df["exit_day_sin"] = np.sin(2 * np.pi * df["exit_day_of_week"] / 7)
        df["exit_day_cos"] = np.cos(2 * np.pi * df["exit_day_of_week"] / 7)
    
    if "suspect_timestamp" in df.columns:
        df["suspect_timestamp"] = pd.to_datetime(df["suspect_timestamp"])
        df["time_diff_seconds"] = (
            (df["exit_timestamp"] - df["suspect_timestamp"]).dt.total_seconds().abs()
        )
        df["time_diff_log"] = np.log1p(df["time_diff_seconds"])
    
    # Statistical features (percentiles)
    numeric_cols = [
        "time_alignment_score",
        "traffic_volume_similarity",
        "burst_similarity",
        "correlation_score",
    ]
    
    for col in numeric_cols:
        if col in df.columns:
            # Percentile rank
            df[f"{col}_percentile"] = df[col].rank(pct=True)
            # Z-score
            mean_val = df[col].mean()
            std_val = df[col].std()
            if std_val > 0:
                df[f"{col}_zscore"] = (df[col] - mean_val) / std_val
            else:
                df[f"{col}_zscore"] = 0.0
    
    # Interaction features (multiplicative)
    if "time_alignment_score" in df.columns and "traffic_volume_similarity" in df.columns:
        df["time_traffic_interaction"] = (
            df["time_alignment_score"] * df["traffic_volume_similarity"]
        )
    
    if "guard_overlap_probability" in df.columns and "path_likelihood_weight" in df.columns:
        df["guard_path_interaction"] = (
            df["guard_overlap_probability"] * df["path_likelihood_weight"]
        )
    
    # PCAP interaction features
    pcap_cols = [
        "pcap_interarrival_similarity",
        "pcap_flow_duration_similarity",
        "pcap_burst_density_similarity",
    ]
    available_pcap_cols = [col for col in pcap_cols if col in df.columns]
    
    if len(available_pcap_cols) >= 2:
        # Average PCAP similarity
        df["pcap_avg_similarity"] = df[available_pcap_cols].mean(axis=1)
        # PCAP consistency (low std = consistent)
        df["pcap_consistency"] = 1.0 / (1.0 + df[available_pcap_cols].std(axis=1))
    
    # Composite score (weighted combination)
    if "correlation_score" in df.columns:
        # Enhanced correlation score with PCAP
        if "pcap_avg_similarity" in df.columns:
            df["enhanced_correlation_score"] = (
                0.6 * df["correlation_score"] + 0.4 * df["pcap_avg_similarity"]
            )
        else:
            df["enhanced_correlation_score"] = df["correlation_score"]
    
    logger.info(f"Engineered {len(df.columns) - len(correlation_df.columns)} additional features")
    
    return df


def train_enhanced_model(
    X_train: np.ndarray,
    y_train: np.ndarray,
    model_type: str = "xgboost",
    random_seed: int = 42,
    use_smote: bool = True,
    **kwargs,
) -> Tuple[object, StandardScaler]:
    """
    Train an enhanced ML model with advanced options.
    
    Args:
        X_train: Training features
        y_train: Training labels
        model_type: "xgboost", "lightgbm", "random_forest", "ensemble"
        random_seed: Random seed
        use_smote: Whether to use SMOTE for class imbalance
        **kwargs: Additional model parameters
        
    Returns:
        Tuple of (trained_model, fitted_scaler)
    """
    logger.info(f"Training enhanced {model_type} model...")
    
    # Handle class imbalance with SMOTE
    if use_smote and SMOTE_AVAILABLE:
        logger.info("Applying SMOTE for class imbalance...")
        smote = SMOTE(random_state=random_seed, k_neighbors=3)
        X_train, y_train = smote.fit_resample(X_train, y_train)
        logger.info(f"  After SMOTE: {len(X_train)} samples (was {len(X_train)})")
    
    # Normalize features
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    
    # Initialize model
    if model_type == "xgboost" and XGBOOST_AVAILABLE:
        model = xgb.XGBClassifier(
            n_estimators=kwargs.get("n_estimators", 200),
            max_depth=kwargs.get("max_depth", 6),
            learning_rate=kwargs.get("learning_rate", 0.1),
            subsample=kwargs.get("subsample", 0.8),
            colsample_bytree=kwargs.get("colsample_bytree", 0.8),
            random_state=random_seed,
            eval_metric="auc",
            use_label_encoder=False,
        )
    elif model_type == "lightgbm" and LIGHTGBM_AVAILABLE:
        model = lgb.LGBMClassifier(
            n_estimators=kwargs.get("n_estimators", 200),
            max_depth=kwargs.get("max_depth", 6),
            learning_rate=kwargs.get("learning_rate", 0.1),
            subsample=kwargs.get("subsample", 0.8),
            colsample_bytree=kwargs.get("colsample_bytree", 0.8),
            random_state=random_seed,
            class_weight="balanced",
        )
    elif model_type == "ensemble":
        # Voting ensemble
        estimators = []
        if XGBOOST_AVAILABLE:
            estimators.append(("xgb", xgb.XGBClassifier(random_state=random_seed, use_label_encoder=False)))
        estimators.append(("rf", RandomForestClassifier(n_estimators=100, random_state=random_seed, class_weight="balanced")))
        estimators.append(("lr", LogisticRegression(random_state=random_seed, class_weight="balanced", max_iter=1000)))
        
        model = VotingClassifier(
            estimators=estimators,
            voting="soft",
            weights=[0.5, 0.3, 0.2] if XGBOOST_AVAILABLE else [0.6, 0.4],
        )
    elif model_type == "random_forest":
        model = RandomForestClassifier(
            n_estimators=kwargs.get("n_estimators", 200),
            max_depth=kwargs.get("max_depth", 10),
            random_state=random_seed,
            n_jobs=-1,
            class_weight="balanced",
        )
    else:
        # Fallback to logistic regression
        logger.warning(f"Model type {model_type} not available, using LogisticRegression")
        model = LogisticRegression(
            random_state=random_seed,
            max_iter=1000,
            class_weight="balanced",
            solver="lbfgs",
        )(f"Model type {model_type} not available, using LogisticRegression")
        model = LogisticRegression(
            random_state=random_seed,
            max_iter=1000,
            class_weight="balanced",
            solver="lbfgs",
        )
    
    # Train model
    model.fit(X_train_scaled, y_train)
    
    logger.info(f"✓ Enhanced model trained successfully")
    logger.info(f"  Model type: {model_type}")
    logger.info(f"  Training samples: {len(X_train)}")
    
    return model, scaler


def optimize_hyperparameters(
    X_train: np.ndarray,
    y_train: np.ndarray,
    model_type: str = "xgboost",
    n_iter: int = 20,
    cv: int = 5,
    random_seed: int = 42,
) -> Tuple[object, Dict]:
    """
    Optimize hyperparameters using randomized search.
    
    Args:
        X_train: Training features
        y_train: Training labels
        model_type: Model type to optimize
        n_iter: Number of iterations
        cv: Cross-validation folds
        random_seed: Random seed
        
    Returns:
        Tuple of (best_model, scaler, best_params)
    """
    logger.info(f"Optimizing hyperparameters for {model_type}...")
    
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    
    if model_type == "xgboost" and XGBOOST_AVAILABLE:
        param_distributions = {
            "n_estimators": randint(100, 500),
            "max_depth": randint(3, 10),
            "learning_rate": uniform(0.01, 0.2),
            "subsample": uniform(0.6, 0.4),
            "colsample_bytree": uniform(0.6, 0.4),
        }
        base_model = xgb.XGBClassifier(random_state=random_seed, use_label_encoder=False, eval_metric="auc")
    elif model_type == "random_forest":
        param_distributions = {
            "n_estimators": randint(100, 500),
            "max_depth": randint(5, 20),
            "min_samples_split": randint(2, 20),
            "min_samples_leaf": randint(1, 10),
        }
        base_model = RandomForestClassifier(random_state=random_seed, class_weight="balanced", n_jobs=-1)
    else:
        logger.warning(f"Hyperparameter optimization not supported for {model_type}")
        return None, {}
    
    search = RandomizedSearchCV(
        base_model,
        param_distributions,
        n_iter=n_iter,
        cv=cv,
        scoring="roc_auc",
        n_jobs=-1,
        random_state=random_seed,
        verbose=1,
    )
    
    search.fit(X_train_scaled, y_train)
    
    logger.info(f"✓ Best parameters: {search.best_params_}")
    logger.info(f"  Best CV score: {search.best_score_:.3f}")
    
    # Create model with best params and scaler
    best_model = search.best_estimator_
    
    return best_model, scaler, search.best_params_


def evaluate_with_cv(
    model: object,
    scaler: StandardScaler,
    X: np.ndarray,
    y: np.ndarray,
    cv: int = 5,
    random_seed: int = 42,
) -> Dict:
    """
    Evaluate model with cross-validation.
    
    Args:
        model: Trained model
        scaler: Fitted scaler
        X: Features
        y: Labels
        cv: Number of folds
        random_seed: Random seed
        
    Returns:
        Dictionary with CV metrics
    """
    logger.info(f"Evaluating model with {cv}-fold cross-validation...")
    
    X_scaled = scaler.transform(X)
    
    # Cross-validation scores
    cv_scores = cross_val_score(
        model, X_scaled, y, cv=StratifiedKFold(n_splits=cv, shuffle=True, random_state=random_seed),
        scoring="roc_auc", n_jobs=-1
    )
    
    cv_metrics = {
        "cv_mean": float(cv_scores.mean()),
        "cv_std": float(cv_scores.std()),
        "cv_scores": cv_scores.tolist(),
    }
    
    logger.info(f"  CV ROC-AUC: {cv_metrics['cv_mean']:.3f} (+/- {cv_metrics['cv_std']:.3f})")
    
    return cv_metrics

