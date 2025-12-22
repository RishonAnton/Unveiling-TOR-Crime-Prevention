"""
Test script for Enhanced ML Pipeline with Advanced Features.

This script demonstrates:
1. Baseline model (Random Forest)
2. Enhanced model (XGBoost with feature engineering)
3. Performance comparison
4. Feature importance analysis

Run from project root with:
    python test_ml_pipeline_enhanced.py
"""

import pandas as pd
from pathlib import Path

from backend.app.pipelines.ml_pipeline import (
    evaluate_model,
    generate_synthetic_labels,
    get_feature_importance,
    prepare_features,
    rank_suspects,
    save_model_and_metrics,
    train_ml_model,
)
from backend.app.pipelines.ml_pipeline_enhanced import (
    engineer_advanced_features,
    evaluate_with_cv,
    optimize_hyperparameters,
    train_enhanced_model,
)
from sklearn.model_selection import train_test_split


def main():
    """Run enhanced ML pipeline comparison."""
    print("=" * 70)
    print("Enhanced ML Pipeline Test - Baseline vs Advanced")
    print("=" * 70)
    print("\nIMPORTANT:")
    print("ML output is probabilistic.")
    print("Final attribution requires human investigation.\n")

    # Step 1: Load or generate correlation features
    print("[1/6] Loading correlation features...")
    correlation_path = Path("data/correlation/correlation_features.csv")
    
    correlation_df = None
    
    if correlation_path.exists():
        try:
            correlation_df = pd.read_csv(correlation_path)
            if len(correlation_df) == 0 or len(correlation_df.columns) == 0:
                print(f"⚠ Correlation features file is empty")
                correlation_df = None
            else:
                print(f"✓ Loaded {len(correlation_df)} correlation feature vectors")
        except Exception as e:
            print(f"⚠ Error reading correlation features: {e}")
            correlation_df = None
    
    if correlation_df is None:
        print("  Generating synthetic correlation data for demo...")
        from backend.app.pipelines.ml_pipeline import generate_synthetic_correlation_data
        correlation_df = generate_synthetic_correlation_data(num_samples=1000, random_seed=42)
        print(f"✓ Generated {len(correlation_df)} synthetic correlation feature vectors")

    # Step 2: Engineer advanced features
    print("\n[2/6] Engineering advanced features...")
    enhanced_df = engineer_advanced_features(correlation_df.copy())
    print(f"✓ Original features: {len(correlation_df.columns)}")
    print(f"✓ Enhanced features: {len(enhanced_df.columns)}")
    print(f"✓ Added {len(enhanced_df.columns) - len(correlation_df.columns)} new features")

    # Step 3: Generate labels
    print("\n[3/6] Generating synthetic labels...")
    baseline_df = generate_synthetic_labels(correlation_df.copy(), random_seed=42)
    enhanced_df = generate_synthetic_labels(enhanced_df.copy(), random_seed=42)
    print(f"✓ Labels generated for both datasets")

    # Step 4: Train baseline model
    print("\n[4/6] Training BASELINE model (Random Forest)...")
    baseline_features, baseline_labels, baseline_feature_names = prepare_features(baseline_df)
    
    X_train_base, X_test_base, y_train_base, y_test_base = train_test_split(
        baseline_features.values,
        baseline_labels,
        test_size=0.2,
        random_state=42,
        stratify=baseline_labels,
    )
    
    baseline_model, baseline_scaler = train_ml_model(
        X_train_base, y_train_base, model_type="random_forest", random_seed=42
    )
    
    baseline_metrics = evaluate_model(
        baseline_model, baseline_scaler, X_test_base, y_test_base
    )
    
    baseline_importance = get_feature_importance(baseline_model, baseline_feature_names)
    
    print(f"✓ Baseline model trained")
    print(f"  ROC-AUC: {baseline_metrics['roc_auc']:.3f}")
    print(f"  Precision: {baseline_metrics['precision']:.3f}")
    print(f"  Recall: {baseline_metrics['recall']:.3f}")

    # Step 5: Train enhanced model
    print("\n[5/6] Training ENHANCED model (XGBoost + Feature Engineering)...")
    
    # Prepare enhanced features
    enhanced_feature_cols = [
        col for col in enhanced_df.columns 
        if col not in ['suspect_id', 'exit_event_id', 'exit_timestamp', 'suspect_timestamp', 
                       'exit_ip', 'exit_port', 'label']
        and not col.endswith('_normalized')
    ]
    
    enhanced_features = enhanced_df[enhanced_feature_cols].fillna(0.0)
    enhanced_labels = enhanced_df['label'].values
    
    X_train_enh, X_test_enh, y_train_enh, y_test_enh = train_test_split(
        enhanced_features.values,
        enhanced_labels,
        test_size=0.2,
        random_state=42,
        stratify=enhanced_labels,
    )
    
    # Try XGBoost, fallback to Random Forest if not available
    try:
        enhanced_model, enhanced_scaler = train_enhanced_model(
            X_train_enh, y_train_enh, 
            model_type="xgboost", 
            random_seed=42,
            use_smote=True,
        )
        model_name = "XGBoost"
    except Exception as e:
        print(f"⚠ XGBoost not available ({e}), using Random Forest...")
        enhanced_model, enhanced_scaler = train_enhanced_model(
            X_train_enh, y_train_enh,
            model_type="random_forest",
            random_seed=42,
            use_smote=True,
        )
        model_name = "Random Forest (Enhanced)"
    
    enhanced_metrics = evaluate_model(
        enhanced_model, enhanced_scaler, X_test_enh, y_test_enh
    )
    
    enhanced_importance = get_feature_importance(enhanced_model, enhanced_feature_cols)
    
    # Cross-validation
    cv_metrics = evaluate_with_cv(
        enhanced_model, enhanced_scaler, 
        X_train_enh, y_train_enh,
        cv=5, random_seed=42
    )
    
    print(f"✓ Enhanced model trained ({model_name})")
    print(f"  ROC-AUC: {enhanced_metrics['roc_auc']:.3f}")
    print(f"  Precision: {enhanced_metrics['precision']:.3f}")
    print(f"  Recall: {enhanced_metrics['recall']:.3f}")
    print(f"  CV ROC-AUC: {cv_metrics['cv_mean']:.3f} (+/- {cv_metrics['cv_std']:.3f})")

    # Step 6: Compare results
    print("\n" + "=" * 70)
    print("PERFORMANCE COMPARISON")
    print("=" * 70)
    
    improvement_auc = enhanced_metrics['roc_auc'] - baseline_metrics['roc_auc']
    improvement_precision = enhanced_metrics['precision'] - baseline_metrics['precision']
    improvement_recall = enhanced_metrics['recall'] - baseline_metrics['recall']
    
    print(f"\n{'Metric':<20} {'Baseline':<15} {'Enhanced':<15} {'Improvement':<15}")
    print("-" * 70)
    print(f"{'ROC-AUC':<20} {baseline_metrics['roc_auc']:<15.3f} {enhanced_metrics['roc_auc']:<15.3f} {improvement_auc:+.3f}")
    print(f"{'Precision':<20} {baseline_metrics['precision']:<15.3f} {enhanced_metrics['precision']:<15.3f} {improvement_precision:+.3f}")
    print(f"{'Recall':<20} {baseline_metrics['recall']:<15.3f} {enhanced_metrics['recall']:<15.3f} {improvement_recall:+.3f}")
    print(f"{'F1-Score':<20} {baseline_metrics['f1_score']:<15.3f} {enhanced_metrics['f1_score']:<15.3f} {enhanced_metrics['f1_score'] - baseline_metrics['f1_score']:+.3f}")
    
    if improvement_auc > 0:
        print(f"\n✅ Enhanced model shows {improvement_auc*100:.1f}% improvement in ROC-AUC!")
    else:
        print(f"\n⚠ Enhanced model performance similar to baseline")

    # Feature importance comparison
    print("\n" + "=" * 70)
    print("TOP FEATURES (Enhanced Model)")
    print("=" * 70)
    
    sorted_enhanced = sorted(
        enhanced_importance.items(), key=lambda x: x[1], reverse=True
    )[:15]
    
    print(f"\n{'Feature':<40} {'Importance':<15}")
    print("-" * 70)
    for feature, importance in sorted_enhanced:
        print(f"{feature:<40} {importance:<15.4f}")

    # Rank suspects with enhanced model
    print("\n" + "=" * 70)
    print("TOP RANKED SUSPECTS (Enhanced Model)")
    print("=" * 70)
    
    ranked_suspects = rank_suspects(
        enhanced_model, enhanced_scaler, enhanced_df, enhanced_feature_cols, top_k=10
    )
    
    print(f"\n{'Rank':<6} {'Suspect ID':<20} {'Confidence':<15}")
    print("-" * 70)
    for idx, row in ranked_suspects.iterrows():
        print(f"{int(row['rank']):<6} {row['suspect_id']:<20} {row['confidence_score']:<15.3f}")

    # Save enhanced model
    print("\n[6/6] Saving enhanced model...")
    output_dir = Path("data/ml_enhanced")
    output_info = save_model_and_metrics(
        enhanced_model,
        enhanced_scaler,
        {**enhanced_metrics, **cv_metrics},
        enhanced_importance,
        output_dir,
        model_name="enhanced_model",
    )
    
    print(f"✓ Enhanced model saved:")
    print(f"  Model: {output_info.get('model_path')}")
    print(f"  Metrics: {output_info.get('metrics_path')}")
    print(f"  Feature importance: {output_info.get('importance_path')}")

    # Summary
    print("\n" + "=" * 70)
    print("SUMMARY")
    print("=" * 70)
    print(f"Baseline Model: Random Forest")
    print(f"  - Features: {len(baseline_feature_names)}")
    print(f"  - ROC-AUC: {baseline_metrics['roc_auc']:.3f}")
    print(f"\nEnhanced Model: {model_name}")
    print(f"  - Features: {len(enhanced_feature_cols)} (+{len(enhanced_feature_cols) - len(baseline_feature_names)})")
    print(f"  - ROC-AUC: {enhanced_metrics['roc_auc']:.3f}")
    print(f"  - CV ROC-AUC: {cv_metrics['cv_mean']:.3f} (+/- {cv_metrics['cv_std']:.3f})")
    print(f"  - Improvement: {improvement_auc*100:+.1f}%")
    
    print("\n" + "=" * 70)
    print("IMPORTANT:")
    print("These scores indicate likelihood, not identity.")
    print("Final attribution requires human investigation.")
    print("=" * 70)


if __name__ == "__main__":
    main()

