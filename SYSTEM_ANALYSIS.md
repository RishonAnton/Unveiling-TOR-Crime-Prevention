# TOR Metadata Correlation Systems - Analysis & Answers

## Question 1: What data are we finding from the Consensus file?

### Currently Extracted:
✅ **Nickname** (e.g., "lisdex", "SENDNOOSEplz")  
✅ **Fingerprint** (base64 identity digest, e.g., "AAAErLudKby6FyVrs1ko3b/Iq6k")  
✅ **Flags** (Exit, Guard, Stable, Running, Fast, HSDir, V2Dir, Valid)  
✅ **Bandwidth** (e.g., 100000 bytes)  
✅ **Validity Timestamps** (valid_after, fresh_until, valid_until)  
✅ **Engineered Features**:
   - `is_exit`, `is_guard`, `is_stable`, `is_running` (boolean flags)
   - `role` (entry/middle/exit)
   - `selection_prob` (bandwidth-weighted probability)
   - `stability_score` (heuristic score combining flags + bandwidth)

### ❌ MISSING: IP Addresses
**Critical Issue**: The consensus `r` line contains IP addresses:
```
r lisdex AAAEr... 1Woc... 2025-12-22 11:00:03 152.53.144.50 8443 0
                                                      ^^^^^^^^^^
                                                      IP:PORT
```

But the parser only extracts `parts[1]` (nickname) and `parts[2]` (fingerprint).  
**The IP address is in `parts[6]` but is NOT being extracted.**

---

## Question 2: Are we able to find Guard/Exit/Middle nodes and their IPs?

### Node Roles: ✅ YES
- **Guard nodes**: Identified via `is_guard=True` flag
- **Exit nodes**: Identified via `is_exit=True` flag  
- **Middle nodes**: All others (non-guard, non-exit)
- **Role encoding**: `role` column categorizes as "entry", "middle", or "exit"

### IP Addresses: ❌ NO
- **IPs are NOT extracted** from consensus (see Issue #1 above)
- Guard/Exit identification uses **fingerprints**, not IPs
- This limits real-world correlation capabilities

---

## Question 3: Can we correlate and find the IP which would have done the crime?

### ❌ NO - System Does NOT Identify Criminal IPs

**What the system ACTUALLY does:**

1. **Correlates suspect metadata with exit events** based on:
   - Time alignment (within ±30 minutes)
   - Traffic volume similarity
   - Burst pattern matching
   - Guard node overlap probability
   - Path likelihood weighting

2. **Ranks suspects by correlation scores** (0-1 likelihood)

3. **Outputs**: "Suspect_042 has 0.87 correlation score"

**What it DOES NOT do:**
- ❌ Does not identify the actual criminal's IP address
- ❌ Does not deanonymize TOR users
- ❌ Does not prove identity (only correlation)
- ❌ Exit IPs come from synthetic victim logs, not real consensus

**Important**: The system produces **probabilistic rankings**, not deterministic identification.  
Final attribution requires human investigation + additional evidence.

---

## Question 4: What's the accuracy of the ML model?

### Current Performance (from `data/ml/metrics.json`):

| Metric | Value | Interpretation |
|--------|-------|----------------|
| **ROC-AUC** | **0.505** | ⚠️ **Essentially random** (0.5 = no predictive power) |
| **Precision** (positive) | **0.0** | Model predicts 0 true positives |
| **Recall** (positive) | **0.0** | Model misses all positive cases |
| **F1-Score** (positive) | **0.0** | No positive predictions |
| **Accuracy** | 0.835 | Misleading (due to class imbalance) |
| **True Positives** | **0** | Model predicts all negatives |

### Why Performance is Poor:

1. **Synthetic Labels**: Labels are generated algorithmically, not from real investigations
2. **Class Imbalance**: 170 negatives vs 30 positives (85% vs 15%)
3. **Model Issues**: Model defaults to predicting all negatives (safe but useless)
4. **Feature Quality**: Features may not be discriminative enough

### Feature Importance (from `data/ml/feature_importance.json`):
- `time_alignment_score`: 16.0%
- `traffic_volume_similarity`: 14.1%
- `burst_similarity`: 14.2%
- `guard_overlap_probability`: 15.7%
- `path_likelihood_weight`: 17.7%
- `correlation_score`: 22.4%

**Note**: Feature importance is relatively balanced, suggesting features are somewhat useful, but the model needs tuning.

---

## Question 5: How is the quality of what has been built so far?

### ✅ **Strengths** (What's Good):

1. **Architecture**: Clean, modular, well-organized
   - Separate pipelines for each phase
   - Clear separation of concerns
   - Easy to extend

2. **End-to-End Pipeline**: Complete workflow
   - Phase 1: Consensus collection ✅
   - Phase 2: Exit evidence ingestion ✅
   - Phase 3: Correlation engine ✅
   - Phase 4: ML ranking ✅
   - Phase 5: Visualization dashboard ✅

3. **Ethical Safeguards**: Excellent
   - Disclaimers throughout code
   - Clear "Correlation ≠ Identification" messaging
   - No false claims of deanonymization

4. **Documentation**: Good
   - Docstrings explain forensic relevance
   - Comments clarify intent
   - README explains system

5. **Visualization**: Working Streamlit dashboard
   - Topology graphs
   - Timeline reconstruction
   - Suspect rankings
   - Feature contributions

### ⚠️ **Limitations** (What Needs Improvement):

1. **Missing IP Extraction** 🔴 **CRITICAL**
   - IPs exist in consensus but aren't parsed
   - Limits real-world correlation capabilities

2. **Synthetic Data Throughout** 🟡 **PROTOTYPE LIMITATION**
   - Exit events: Synthetic
   - Suspect metadata: Synthetic
   - ML labels: Synthetic
   - **Not suitable for real investigations** without real data

3. **ML Model Performance** 🔴 **POOR**
   - ROC-AUC = 0.505 (random)
   - No positive predictions
   - Needs retraining with better features/labels

4. **No Real TOR Path Reconstruction** 🟡
   - Doesn't build actual Entry→Middle→Exit paths
   - Uses heuristics, not full TOR path selection model

5. **Guard Node Matching** 🟡
   - Uses fingerprints, not IPs
   - Limited correlation capability

6. **Exit IP Validation** 🟡
   - Placeholder implementation
   - Only checks IP format, not actual consensus matching

---

## Overall Assessment

### **Grade: B- (Prototype Level)**

**What you have:**
- ✅ Solid foundation and architecture
- ✅ Complete pipeline from data collection to visualization
- ✅ Good ethical/legal framing
- ✅ Working end-to-end demo

**What's missing for production:**
- 🔴 IP address extraction from consensus
- 🔴 Real data integration (not synthetic)
- 🔴 Functional ML model (currently random)
- 🔴 Real TOR path reconstruction
- 🔴 Production-ready validation

**Recommendation:**
This is an **excellent hackathon prototype** that demonstrates the concept.  
For real-world use, you'd need:
1. Fix IP extraction (critical)
2. Integrate real investigation data
3. Retrain ML model with real labels
4. Implement full TOR path selection model
5. Add production validation and error handling

---

## Next Steps to Improve Quality

1. **Fix IP Extraction** (High Priority)
   - Extract IP from `parts[6]` in consensus `r` line
   - Add IP column to consensus DataFrame
   - Use IPs for real exit node validation

2. **Improve ML Model** (High Priority)
   - Address class imbalance (SMOTE, class weights)
   - Feature engineering improvements
   - Hyperparameter tuning
   - Cross-validation

3. **Real Data Integration** (Medium Priority)
   - Replace synthetic generators with real data loaders
   - Add data validation pipelines
   - Handle missing/incomplete data

4. **TOR Path Reconstruction** (Medium Priority)
   - Implement NetworkX graph with actual edges
   - Use consensus bandwidth/selection probabilities
   - Build realistic path candidates

5. **Production Hardening** (Low Priority)
   - Error handling and logging
   - Performance optimization
   - Security review
   - Legal compliance checks

