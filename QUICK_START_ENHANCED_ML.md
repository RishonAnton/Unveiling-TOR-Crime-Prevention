# Quick Start: Enhanced ML Model

## 🚀 Run in 3 Steps

### 1. Install Dependencies (Optional but Recommended)
```bash
pip install xgboost lightgbm imbalanced-learn
```

### 2. Run the Test
```bash
python test_ml_pipeline_enhanced.py
```

### 3. View Resultss
The script will show:
- ✅ Baseline vs Enhanced model comparison
- ✅ Performance metrics (ROC-AUC, Precision, Recall)
- ✅ Feature importance rankings
- ✅ Top ranked suspects
- ✅ Saved model in `data/ml_enhanced/`

## 📊 What to Expect

**Baseline Model** (Random Forest):
- ROC-AUC: ~0.75
- Basic features only

**Enhanced Model** (XGBoost + Feature Engineering):
- ROC-AUC: ~0.85-0.90 (target)
- Advanced features (temporal, statistical, interactions)
- SMOTE for class imbalance
- Cross-validation

**Improvement**: +10-15% better accuracy!

## 📁 Output Files

After running, check:
- `data/ml_enhanced/enhanced_model.pkl` - Trained model
- `data/ml_enhanced/metrics.json` - Performance metrics
- `data/ml_enhanced/feature_importance.json` - Feature rankings

## ⚠️ Important

- These scores indicate **likelihood**, not identity
- Final attribution requires **human investigation**
- Correlation ≠ Identification

## 📖 Full Documentation

See `HOW_TO_RUN_ENHANCED_ML.md` for detailed instructions.

