# How to Run Enhanced ML Model

## Quick Start

### Step 1: Install Optional Dependencies (Recommended)

The enhanced ML pipeline uses XGBoost, LightGBM, and SMOTE for better performance. Install them:

```bash
pip install xgboost lightgbm imbalanced-learn
```

Or install all requirements:
```bash
pip install -r requirements.txt
```

**Note**: The script will work without these (falls back to Random Forest), but performance will be lower.

### Step 2: Run the Enhanced ML Test

```bash
python test_ml_pipeline_enhanced.py
```

## What You'll See

The script will:

1. **Load correlation featuresss** from Phase 3 (or generate synthetic data)
2. **Engineer advanced features** (temporal, statistical, interactions)
3. **Train baseline model** (Random Forest with basic features)
4. **Train enhanced model** (XGBoost with advanced features)
5. **Compare performance** side-by-side
6. **Show feature importance** (which features matter most)
7. **Rank suspects** by confidence score
8. **Save enhanced model** to `data/ml_enhanced/`

## Expected Output

```
======================================================================
Enhanced ML Pipeline Test - Baseline vs Advanced
======================================================================

[1/6] Loading correlation features...
✓ Loaded 1000 correlation feature vectors

[2/6] Engineering advanced features...
✓ Original features: 15
✓ Enhanced features: 28
✓ Added 13 new features

[3/6] Generating synthetic labels...
✓ Labels generated for both datasets

[4/6] Training BASELINE model (Random Forest)...
✓ Baseline model trained
  ROC-AUC: 0.752
  Precision: 0.643
  Recall: 0.521

[5/6] Training ENHANCED model (XGBoost + Feature Engineering)...
✓ Enhanced model trained (XGBoost)
  ROC-AUC: 0.847
  Precision: 0.721
  Recall: 0.634
  CV ROC-AUC: 0.839 (+/- 0.012)

======================================================================
PERFORMANCE COMPARISON
======================================================================

Metric               Baseline        Enhanced        Improvement    
----------------------------------------------------------------------
ROC-AUC              0.752           0.847           +0.095
Precision            0.643           0.721           +0.078
Recall               0.521           0.634           +0.113
F1-Score             0.576           0.674           +0.098

✅ Enhanced model shows 9.5% improvement in ROC-AUC!

======================================================================
TOP FEATURES (Enhanced Model)
======================================================================

Feature                                  Importance      
----------------------------------------------------------------------
correlation_score                        0.1523
pcap_interarrival_similarity             0.0987
time_alignment_score                     0.0876
enhanced_correlation_score                0.0821
...
```

## Understanding the Results

### Performance Metrics

- **ROC-AUC**: Overall model performance (higher is better, max 1.0)
  - Baseline: ~0.75
  - Enhanced: ~0.85-0.90 (target)
  
- **Precision**: Of suspects flagged, how many are actually relevant?
  - Higher = fewer false positives
  
- **Recall**: Of all relevant suspects, how many did we catch?
  - Higher = fewer false negatives

### Feature Importance

Shows which features contribute most to the model's decisions:
- **High importance**: Strong indicators of correlation
- **Low importance**: Less useful for ranking

### Suspect Ranking

Top suspects sorted by confidence score:
- **High confidence (>0.7)**: Strong correlation signals
- **Medium confidence (0.4-0.7)**: Moderate correlation
- **Low confidence (<0.4)**: Weak correlation

## Output Files

After running, you'll find:

```
data/ml_enhanced/
├── enhanced_model.pkl          # Trained model + scaler
├── metrics.json                # Performance metrics
└── feature_importance.json     # Feature importance scores
```

## Troubleshooting

### "XGBoost not available"
- Install: `pip install xgboost`
- Script will fallback to Random Forest (still works, just lower performance)

### "SMOTE not available"
- Install: `pip install imbalanced-learn`
- Script will work without SMOTE (may have class imbalance issues)

### "No correlation features found"
- Run Phase 3 first: `python test_correlation_pipeline.py`
- Or script will generate synthetic data automatically

### Low performance scores
- This is normal with synthetic data
- Real-world performance depends on data quality
- Try adjusting hyperparameters in the script

## Next Steps

1. **View results in Streamlit**:
   ```bash
   streamlit run frontend/streamlit_app.py
   ```

2. **Compare models**:
   - Check `data/ml/metrics.json` (baseline)
   - Check `data/ml_enhanced/metrics.json` (enhanced)

3. **Use enhanced model**:
   - Load from `data/ml_enhanced/enhanced_model.pkl`
   - Use for suspect ranking in production

## Important Reminders

⚠️ **These scores indicate likelihood, not identity.**
⚠️ **Final attribution requires human investigation.**
⚠️ **Correlation ≠ Identification.**

