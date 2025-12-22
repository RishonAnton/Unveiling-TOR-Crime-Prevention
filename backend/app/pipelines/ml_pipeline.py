"""
ML/DL Pipeline for Suspect Ranking (Phase 4).

IMPORTANT LEGAL/ETHICAL DISCLAIMER:
===================================
This system does NOT identify criminals.
It produces confidence scores to assist investigators.

Correlation ≠ Identification.

ML output is probabilistic.
Final attribution requires human investigation.

Purpose:
--------
- Consume correlation-engine outputs (Phase 3)
- Train an ML model to rank suspects probabilistically
- Produce explainable confidence scores
- Generate ranked suspect lists for investigator review

Model Requirements:
------------------
- Logistic Regression or Random Forest
- Feature normalization
- Train-test split
- Cross-validation
- Output probabilities (not class labels)

Outputs:
-------
- Ranked suspect list with confidence scores
- Feature importance / coefficients
- Saved model (model.pkl)
- Evaluation metrics (ROC-AUC, Precision/Recall, Confusion Matrix)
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
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    precision_recall_fscore_support,
    roc_auc_score,
    roc_curve,
)
from sklearn.model_selection import cross_val_score, train_test_split
from sklearn.preprocessing import StandardScaler

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


def generate_synthetic_correlation_data(
    num_samples: int = 1000,
    random_seed: int = 42,
) -> pd.DataFrame:
    """
    Generate synthetic correlation feature data for testing/demo.

    This function creates realistic correlation features when Phase 3
    output is unavailable or empty.

    IMPORTANT:
    ----------
    This is SYNTHETIC data for DEMO purposes only.

    Args:
        num_samples: Number of correlation feature vectors to generate
        random_seed: Random seed for reproducibility

    Returns:
        DataFrame with correlation features matching Phase 3 schema
    """
    logger.warning("=" * 60)
    logger.warning("GENERATING SYNTHETIC CORRELATION DATA FOR DEMO")
    logger.warning("This data is NOT from real correlation analysis.")
    logger.warning("=" * 60)

    np.random.seed(random_seed)

    # Generate synthetic correlation features
    data = {
        "suspect_id": [f"SUSPECT_{i+1:04d}" for i in range(num_samples)],
        "exit_event_id": [f"EXIT_{i+1:06d}" for i in range(num_samples)],
        "time_alignment_score": np.random.beta(2, 5, num_samples),  # Skewed towards lower values
        "traffic_volume_similarity": np.random.beta(3, 4, num_samples),
        "burst_similarity": np.random.beta(2, 6, num_samples),
        "guard_overlap_probability": np.random.beta(2, 8, num_samples),
        "path_likelihood_weight": np.random.beta(3, 5, num_samples),
        # PCAP-derived features (automatically included in correlation pipeline)
        "pcap_interarrival_similarity": np.random.beta(2, 5, num_samples),
        "pcap_flow_duration_similarity": np.random.beta(2, 6, num_samples),
        "pcap_packet_count_similarity": np.random.beta(2, 6, num_samples),
        "pcap_directionality_similarity": np.random.beta(2, 7, num_samples),
        "pcap_burst_density_similarity": np.random.beta(2, 6, num_samples),
        "correlation_score": np.random.beta(2, 5, num_samples),
    }

    # Add some correlation between features (realistic)
    # Higher correlation_score should correlate with other features
    correlation_score = data["correlation_score"]
    data["time_alignment_score"] = np.clip(
        correlation_score * 0.7 + np.random.normal(0, 0.2, num_samples), 0, 1
    )
    data["traffic_volume_similarity"] = np.clip(
        correlation_score * 0.6 + np.random.normal(0, 0.25, num_samples), 0, 1
    )
    data["burst_similarity"] = np.clip(
        correlation_score * 0.5 + np.random.normal(0, 0.3, num_samples), 0, 1
    )
    # PCAP features also correlate with overall correlation score
    data["pcap_interarrival_similarity"] = np.clip(
        correlation_score * 0.65 + np.random.normal(0, 0.22, num_samples), 0, 1
    )
    data["pcap_flow_duration_similarity"] = np.clip(
        correlation_score * 0.6 + np.random.normal(0, 0.25, num_samples), 0, 1
    )
    data["pcap_packet_count_similarity"] = np.clip(
        correlation_score * 0.55 + np.random.normal(0, 0.28, num_samples), 0, 1
    )
    data["pcap_directionality_similarity"] = np.clip(
        correlation_score * 0.5 + np.random.normal(0, 0.3, num_samples), 0, 1
    )
    data["pcap_burst_density_similarity"] = np.clip(
        correlation_score * 0.6 + np.random.normal(0, 0.25, num_samples), 0, 1
    )

    # Add timestamps
    base_time = datetime.now().replace(microsecond=0)
    data["exit_timestamp"] = [
        base_time - timedelta(seconds=np.random.randint(0, 3600))
        for _ in range(num_samples)
    ]
    data["suspect_timestamp"] = [
        base_time - timedelta(seconds=np.random.randint(0, 3600))
        for _ in range(num_samples)
    ]

    # Add exit IP and port
    data["exit_ip"] = [
        f"192.168.{np.random.randint(1,255)}.{np.random.randint(1,255)}"
        for _ in range(num_samples)
    ]
    data["exit_port"] = np.random.choice([80, 443, 22, 21, 25, 53], num_samples)

    df = pd.DataFrame(data)

    logger.info(f"Generated {num_samples} synthetic correlation feature vectors")

    return df


def generate_synthetic_labels(
    correlation_df: pd.DataFrame,
    positive_ratio: float = 0.15,
    random_seed: int = 42,
) -> pd.DataFrame:
    """
    Generate synthetic ground-truth labels for training/demo.

    IMPORTANT:
    ----------
    These labels are SYNTHETIC and for DEMO purposes only.
    In production, labels would come from verified investigations.

    Label generation strategy:
    - High correlation_score + high feature values → label = 1 (high-confidence suspect)
    - Low correlation_score or low feature values → label = 0 (background noise)

    Args:
        correlation_df: DataFrame with correlation features
        positive_ratio: Target ratio of positive labels (default: 0.15 = 15%)
        random_seed: Random seed for reproducibility

    Returns:
        DataFrame with added 'label' column (0 or 1)

    Note:
        Labels are synthetic and should NOT be used for real investigations.
    """
    logger.warning("=" * 60)
    logger.warning("GENERATING SYNTHETIC LABELS FOR DEMO")
    logger.warning("These labels are NOT from real investigations.")
    logger.warning("=" * 60)

    df = correlation_df.copy()
    np.random.seed(random_seed)

    # Use correlation_score and feature values to generate realistic labels
    # Higher correlation scores are more likely to be positive
    correlation_scores = df["correlation_score"].values

    # Create a probability distribution based on correlation score
    # Higher correlation → higher probability of positive label
    base_prob = correlation_scores * 0.7  # Scale correlation to probability
    base_prob = np.clip(base_prob, 0.0, 0.9)  # Cap at 90%

    # Add some randomness to avoid perfect correlation
    noise = np.random.normal(0, 0.1, len(df))
    prob = np.clip(base_prob + noise, 0.0, 1.0)

    # Generate labels based on probabilities
    labels = (np.random.random(len(df)) < prob).astype(int)

    # Adjust to match target positive ratio
    current_positive_ratio = labels.sum() / len(labels)
    if current_positive_ratio > 0:
        # Scale probabilities to match target ratio
        scale_factor = positive_ratio / current_positive_ratio
        prob = np.clip(prob * scale_factor, 0.0, 1.0)
        labels = (np.random.random(len(df)) < prob).astype(int)

    # Ensure at least some positive labels
    if labels.sum() == 0:
        # Select top correlation_score entries as positive
        n_positive = max(1, int(len(df) * positive_ratio))
        top_indices = df.nlargest(n_positive, "correlation_score").index
        labels[top_indices] = 1

    df["label"] = labels

    logger.info(f"Generated synthetic labels:")
    logger.info(f"  Total samples: {len(df)}")
    logger.info(f"  Positive labels (1): {labels.sum()} ({100*labels.sum()/len(df):.1f}%)")
    logger.info(f"  Negative labels (0): {(labels==0).sum()} ({100*(labels==0).sum()/len(df):.1f}%)")

    return df


def prepare_features(
    correlation_df: pd.DataFrame,
    feature_columns: Optional[List[str]] = None,
) -> Tuple[pd.DataFrame, np.ndarray, List[str]]:
    """
    Prepare features for ML model training.

    Args:
        correlation_df: DataFrame with correlation features and labels
        feature_columns: Optional list of feature column names to use

    Returns:
        Tuple of (feature_df, labels_array, feature_names)
    """
    if feature_columns is None:
        # Default feature columns (excluding metadata)
        # Now includes PCAP-derived features
        feature_columns = [
            "time_alignment_score",
            "traffic_volume_similarity",
            "burst_similarity",
            "guard_overlap_probability",
            "path_likelihood_weight",
            "pcap_interarrival_similarity",
            "pcap_flow_duration_similarity",
            "pcap_packet_count_similarity",
            "pcap_directionality_similarity",
            "pcap_burst_density_similarity",
            "correlation_score",
        ]

    # Select features
    feature_df = correlation_df[feature_columns].copy()

    # Handle missing values
    feature_df = feature_df.fillna(0.0)

    # Extract labels if present
    if "label" in correlation_df.columns:
        labels = correlation_df["label"].values
    else:
        labels = None

    return feature_df, labels, feature_columns


def train_ml_model(
    X_train: np.ndarray,
    y_train: np.ndarray,
    model_type: str = "random_forest",
    random_seed: int = 42,
    **kwargs,
) -> Tuple[object, StandardScaler]:
    """
    Train an ML model for suspect ranking.

    Args:
        X_train: Training features
        y_train: Training labels
        model_type: "random_forest" or "logistic_regression"
        random_seed: Random seed for reproducibility
        **kwargs: Additional model parameters

    Returns:
        Tuple of (trained_model, fitted_scaler)
    """
    logger.info(f"Training {model_type} model...")

    # Normalize features
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)

    # Initialize model
    if model_type == "random_forest":
        model = RandomForestClassifier(
            n_estimators=kwargs.get("n_estimators", 100),
            max_depth=kwargs.get("max_depth", 10),
            random_state=random_seed,
            n_jobs=-1,
            class_weight="balanced",  # Handle class imbalance
        )
    elif model_type == "logistic_regression":
        model = LogisticRegression(
            random_state=random_seed,
            max_iter=kwargs.get("max_iter", 1000),
            class_weight="balanced",
            solver="lbfgs",
        )
    else:
        raise ValueError(f"Unknown model_type: {model_type}")

    # Train model
    model.fit(X_train_scaled, y_train)

    logger.info(f"✓ Model trained successfully")
    logger.info(f"  Model type: {model_type}")
    logger.info(f"  Training samples: {len(X_train)}")

    return model, scaler


def evaluate_model(
    model: object,
    scaler: StandardScaler,
    X_test: np.ndarray,
    y_test: np.ndarray,
) -> Dict[str, any]:
    """
    Evaluate ML model performance.

    Args:
        model: Trained model
        scaler: Fitted scaler
        X_test: Test features
        y_test: Test labels

    Returns:
        Dictionary with evaluation metrics
    """
    logger.info("Evaluating model...")

    # Scale test features
    X_test_scaled = scaler.transform(X_test)

    # Predictions
    y_pred = model.predict(X_test_scaled)
    y_pred_proba = model.predict_proba(X_test_scaled)[:, 1]  # Probability of positive class

    # Calculate metrics
    accuracy = accuracy_score(y_test, y_pred)
    precision, recall, f1, _ = precision_recall_fscore_support(
        y_test, y_pred, average="binary", zero_division=0
    )

    # ROC-AUC
    try:
        roc_auc = roc_auc_score(y_test, y_pred_proba)
    except ValueError:
        # Handle case where only one class is present
        roc_auc = 0.0

    # Confusion matrix
    cm = confusion_matrix(y_test, y_pred)
    tn, fp, fn, tp = cm.ravel() if cm.size == 4 else (0, 0, 0, 0)

    metrics = {
        "accuracy": float(accuracy),
        "precision": float(precision),
        "recall": float(recall),
        "f1_score": float(f1),
        "roc_auc": float(roc_auc),
        "confusion_matrix": {
            "true_negative": int(tn),
            "false_positive": int(fp),
            "false_negative": int(fn),
            "true_positive": int(tp),
        },
        "classification_report": classification_report(y_test, y_pred, output_dict=True),
    }

    logger.info("=" * 60)
    logger.info("Model Evaluation Metrics:")
    logger.info(f"  Accuracy: {accuracy:.3f}")
    logger.info(f"  Precision: {precision:.3f}")
    logger.info(f"  Recall: {recall:.3f}")
    logger.info(f"  F1-Score: {f1:.3f}")
    logger.info(f"  ROC-AUC: {roc_auc:.3f}")
    logger.info("=" * 60)

    return metrics


def get_feature_importance(
    model: object, feature_names: List[str]
) -> Dict[str, float]:
    """
    Extract feature importance from trained model.

    Args:
        model: Trained model (RandomForest or LogisticRegression)
        feature_names: List of feature names

    Returns:
        Dictionary mapping feature names to importance scores
    """
    if hasattr(model, "feature_importances_"):
        # RandomForest
        importances = model.feature_importances_
    elif hasattr(model, "coef_"):
        # LogisticRegression (use absolute coefficients)
        importances = np.abs(model.coef_[0])
    else:
        raise ValueError("Model does not support feature importance extraction")

    # Normalize to [0, 1]
    importances = importances / importances.sum()

    importance_dict = dict(zip(feature_names, importances.tolist()))
    return importance_dict


def rank_suspects(
    model: object,
    scaler: StandardScaler,
    correlation_df: pd.DataFrame,
    feature_columns: List[str],
    top_k: int = 10,
) -> pd.DataFrame:
    """
    Rank suspects by ML confidence scores.

    IMPORTANT:
    ----------
    These scores indicate likelihood, NOT identity.
    Final attribution requires human investigation.

    Args:
        model: Trained model
        scaler: Fitted scaler
        correlation_df: DataFrame with correlation features
        feature_columns: List of feature column names
        top_k: Number of top suspects to return

    Returns:
        DataFrame with ranked suspects and confidence scores
    """
    logger.info("Ranking suspects by ML confidence scores...")

    # Prepare features
    X = correlation_df[feature_columns].fillna(0.0).values
    X_scaled = scaler.transform(X)

    # Get probability predictions
    y_proba = model.predict_proba(X_scaled)[:, 1]  # Probability of positive class

    # Create ranking DataFrame
    ranking_df = correlation_df[["suspect_id", "exit_event_id"]].copy()
    ranking_df["confidence_score"] = y_proba
    ranking_df["rank"] = ranking_df["confidence_score"].rank(
        ascending=False, method="dense"
    ).astype(int)

    # Sort by confidence (descending)
    ranking_df = ranking_df.sort_values("confidence_score", ascending=False)

    # Get top suspects (grouped by suspect_id, take highest confidence)
    top_suspects = (
        ranking_df.groupby("suspect_id")
        .agg({"confidence_score": "max", "rank": "min"})
        .reset_index()
        .sort_values("confidence_score", ascending=False)
        .head(top_k)
    )

    logger.info("=" * 60)
    logger.info("Top Ranked Suspects:")
    for idx, row in top_suspects.iterrows():
        logger.info(f"  {int(row['rank'])}. {row['suspect_id']} — Confidence: {row['confidence_score']:.3f}")
    logger.info("=" * 60)
    logger.info("IMPORTANT: These scores indicate likelihood, not identity.")

    return top_suspects


def save_model_and_metrics(
    model: object,
    scaler: StandardScaler,
    metrics: Dict[str, any],
    feature_importance: Dict[str, float],
    output_dir: Path,
    model_name: str = "model",
) -> Dict[str, str]:
    """
    Save trained model, scaler, metrics, and feature importance.

    Args:
        model: Trained model
        scaler: Fitted scaler
        metrics: Evaluation metrics dictionary
        feature_importance: Feature importance dictionary
        output_dir: Directory to save outputs
        model_name: Base name for saved files

    Returns:
        Dictionary with paths to saved files
    """
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    # Save model
    model_path = output_dir / f"{model_name}.pkl"
    with open(model_path, "wb") as f:
        pickle.dump({"model": model, "scaler": scaler}, f)

    # Save metrics
    metrics_path = output_dir / "metrics.json"
    with open(metrics_path, "w", encoding="utf-8") as f:
        json.dump(metrics, f, indent=2, default=str)

    # Save feature importance
    importance_path = output_dir / "feature_importance.json"
    with open(importance_path, "w", encoding="utf-8") as f:
        json.dump(feature_importance, f, indent=2)

    logger.info(f"Saved model and metrics:")
    logger.info(f"  Model: {model_path}")
    logger.info(f"  Metrics: {metrics_path}")
    logger.info(f"  Feature importance: {importance_path}")

    return {
        "model_path": str(model_path),
        "metrics_path": str(metrics_path),
        "importance_path": str(importance_path),
    }


def run_ml_pipeline(
    correlation_df: pd.DataFrame,
    model_type: str = "random_forest",
    test_size: float = 0.2,
    random_seed: int = 42,
    output_dir: Optional[Path] = None,
    top_k: int = 10,
) -> Dict[str, any]:
    """
    Main entry point for ML pipeline.

    This function orchestrates the full ML pipeline:
    1. Generate synthetic labels (if not present)
    2. Prepare features
    3. Train-test split
    4. Train model
    5. Evaluate model
    6. Rank suspects
    7. Save outputs

    IMPORTANT:
    ----------
    ML output is probabilistic.
    Final attribution requires human investigation.

    Args:
        correlation_df: DataFrame with correlation features from Phase 3
        model_type: "random_forest" or "logistic_regression"
        test_size: Fraction of data for testing (default: 0.2)
        random_seed: Random seed for reproducibility
        output_dir: Optional directory to save outputs
        top_k: Number of top suspects to rank

    Returns:
        Dictionary with model, metrics, rankings, and paths
    """
    logger.info("=" * 60)
    logger.info("Phase 4: ML Confidence Scoring")
    logger.info("=" * 60)
    logger.info("IMPORTANT: ML output is probabilistic.")
    logger.info("Final attribution requires human investigation.")
    logger.info("=" * 60)

    # Step 1: Generate synthetic labels if not present
    if "label" not in correlation_df.columns:
        logger.info("Generating synthetic labels...")
        correlation_df = generate_synthetic_labels(correlation_df, random_seed=random_seed)
    else:
        logger.info("Using existing labels in dataset")

    # Step 2: Prepare features
    feature_df, labels, feature_names = prepare_features(correlation_df)

    if len(feature_df) == 0:
        raise ValueError("No features found in correlation DataFrame")

    # Step 3: Train-test split
    X_train, X_test, y_train, y_test = train_test_split(
        feature_df.values,
        labels,
        test_size=test_size,
        random_state=random_seed,
        stratify=labels if labels is not None else None,
    )

    logger.info(f"Training samples: {len(X_train)}")
    logger.info(f"Test samples: {len(X_test)}")

    # Step 4: Train model
    model, scaler = train_ml_model(
        X_train, y_train, model_type=model_type, random_seed=random_seed
    )

    # Step 5: Evaluate model
    metrics = evaluate_model(model, scaler, X_test, y_test)

    # Step 6: Get feature importance
    feature_importance = get_feature_importance(model, feature_names)

    # Step 7: Rank suspects
    ranked_suspects = rank_suspects(
        model, scaler, correlation_df, feature_names, top_k=top_k
    )

    # Step 8: Save outputs
    output_info = {}
    if output_dir:
        output_info = save_model_and_metrics(
            model, scaler, metrics, feature_importance, output_dir
        )

    # Summary
    summary = {
        "model_type": model_type,
        "training_samples": len(X_train),
        "test_samples": len(X_test),
        "metrics": metrics,
        "feature_importance": feature_importance,
        "ranked_suspects": ranked_suspects.to_dict("records"),
        "output_info": output_info,
    }

    logger.info("=" * 60)
    logger.info("ML Pipeline Summary:")
    logger.info(f"  Model: {model_type}")
    logger.info(f"  Training samples: {len(X_train)}")
    logger.info(f"  ROC-AUC: {metrics['roc_auc']:.3f}")
    logger.info(f"  Top ranked suspects: {len(ranked_suspects)}")
    logger.info("=" * 60)
    logger.info("IMPORTANT REMINDER:")
    logger.info("ML output is probabilistic.")
    logger.info("Final attribution requires human investigation.")
    logger.info("=" * 60)

    return summary
