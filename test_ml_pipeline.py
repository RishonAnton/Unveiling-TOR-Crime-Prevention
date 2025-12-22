"""
Test script for Phase 4: ML/DL Pipeline for Suspect Ranking.

This script demonstrates the full ML pipeline:
1. Load correlation features from Phase 3
2. Generate synthetic labels (if needed)
3. Train ML model
4. Evaluate model
5. Rank suspects
6. Save outputs

IMPORTANT:
ML output is probabilistic.
Final attribution requires human investigation.

Run from project root with:
    python test_ml_pipeline.py
"""

import pandas as pd
from pathlib import Path

from backend.app.pipelines.ml_pipeline import run_ml_pipeline


def main():
    """Run the full ML pipeline."""
    print("=" * 60)
    print("Phase 4: ML Confidence Scoring Test")
    print("=" * 60)
    print("\nIMPORTANT:")
    print("ML output is probabilistic.")
    print("Final attribution requires human investigation.\n")

    # Step 1: Load correlation features from Phase 3
    print("[1/4] Loading correlation features from Phase 3...")
    correlation_path = Path("data/correlation/correlation_features.csv")
    
    correlation_df = None
    
    if correlation_path.exists():
        try:
            correlation_df = pd.read_csv(correlation_path)
            if len(correlation_df) == 0 or len(correlation_df.columns) == 0:
                print(f"⚠ Correlation features file is empty: {correlation_path}")
                print("  Generating synthetic correlation data for demo...")
                correlation_df = None
            else:
                print(f"✓ Loaded {len(correlation_df)} correlation feature vectors")
        except Exception as e:
            print(f"⚠ Error reading correlation features: {e}")
            print("  Generating synthetic correlation data for demo...")
            correlation_df = None
    
    if correlation_df is None:
        print("  Generating synthetic correlation data for demo...")
        from backend.app.pipelines.ml_pipeline import generate_synthetic_correlation_data
        correlation_df = generate_synthetic_correlation_data(num_samples=1000, random_seed=42)
        print(f"✓ Generated {len(correlation_df)} synthetic correlation feature vectors")

    # Step 2: Run ML pipeline
    print("\n[2/4] Running ML pipeline...")
    summary = run_ml_pipeline(
        correlation_df=correlation_df,
        model_type="random_forest",  # or "logistic_regression"
        test_size=0.2,
        random_seed=42,
        output_dir=Path("data/ml"),
        top_k=10,
    )

    # Step 3: Display results
    print("\n[3/4] ML Pipeline Results:")
    print(f"  Model: {summary['model_type']}")
    print(f"  Training samples: {summary['training_samples']}")
    print(f"  Test samples: {summary['test_samples']}")
    print(f"  ROC-AUC: {summary['metrics']['roc_auc']:.3f}")
    print(f"  Precision: {summary['metrics']['precision']:.3f}")
    print(f"  Recall: {summary['metrics']['recall']:.3f}")
    print(f"  F1-Score: {summary['metrics']['f1_score']:.3f}")

    # Step 4: Display feature importance
    print("\n[4/4] Feature Importance:")
    feature_importance = summary["feature_importance"]
    sorted_features = sorted(
        feature_importance.items(), key=lambda x: x[1], reverse=True
    )
    for feature, importance in sorted_features:
        print(f"  {feature}: {importance:.3f}")

    # Display top ranked suspects
    print("\n" + "=" * 60)
    print("Top Ranked Suspects:")
    print("=" * 60)
    ranked_suspects = summary["ranked_suspects"]
    for suspect in ranked_suspects[:10]:
        print(
            f"  {suspect['rank']}. {suspect['suspect_id']} — "
            f"Confidence: {suspect['confidence_score']:.3f}"
        )

    print("\n" + "=" * 60)
    print("IMPORTANT:")
    print("These scores indicate likelihood, not identity.")
    print("Final attribution requires human investigation.")
    print("=" * 60)

    # Output file paths
    if summary.get("output_info"):
        print("\nOutput files:")
        print(f"  Model: {summary['output_info'].get('model_path')}")
        print(f"  Metrics: {summary['output_info'].get('metrics_path')}")
        print(f"  Feature importance: {summary['output_info'].get('importance_path')}")


if __name__ == "__main__":
    main()

