# PCAP Integration Upgrade Plan

## Overview
Enhance the TOR Metadata Correlation System by integrating PCAP file processing to extract additional correlation features.

## Architecture

```
Phase 2.5: PCAP Processing (NEW)
    ↓
    Extract: Packet timing, Flow duration, Packet count, Directionality, Burst signatures
    ↓
Phase 3: Enhanced Correlation Engine
    ↓
    Add PCAP-derived features to correlation vectors
    ↓
Phase 4: ML Pipeline (uses enhanced features)
```

## New Components

### 1. PCAP Processing Pipeline (`pcap_pipeline.py`)
- **Input**: PCAP files (synthetic for demo)
- **Output**: `PcapMetadata` objects with:
  - Packet inter-arrival times
  - Flow duration
  - Packet count (total, per direction)
  - Upload/download ratio
  - Burst density signatures
  - Flow directionality patterns

### 2. PCAP Metadata Model (`pcap_metadata.py`)
- Structured Pydantic model for PCAP-derived features
- Links to suspect metadata by timestamp/IP

### 3. Synthetic PCAP Generator
- Generate realistic PCAP files using Scapy
- Simulate TOR-like traffic patterns
- Create burst patterns matching exit events

### 4. Enhanced Correlation Features
Add to existing correlation vectors:
- `packet_interarrival_similarity`: Time between packets
- `flow_duration_similarity`: Session duration matching
- `packet_count_similarity`: Total packet count comparison
- `directionality_similarity`: Upload/download ratio matching
- `burst_density_similarity`: PCAP burst patterns vs exit bursts

## Implementation Steps

1. ✅ Create `PcapMetadata` model
2. ✅ Create PCAP processing pipeline
3. ✅ Create synthetic PCAP generator
4. ✅ Integrate PCAP features into correlation engine
5. ✅ Update ML pipeline to use new features
6. ✅ Update Streamlit dashboard

## Feature Integration Matrix

| PCAP Feature | Correlation Dimension | Weight |
|-------------|----------------------|--------|
| Packet inter-arrival | Time alignment | 0.15 |
| Flow duration | Session matching | 0.10 |
| Packet count | Traffic volume | 0.10 |
| Directionality | Traffic shape | 0.10 |
| Burst density | Burst similarity | 0.15 |

**Total PCAP contribution: 60% of correlation score**
**Existing features: 40% of correlation score**

## Files to Create/Modify

### New Files:
- `backend/app/models/pcap_metadata.py`
- `backend/app/pipelines/pcap_pipeline.py`
- `data/pcaps/synthetic/` (directory)

### Modified Files:
- `backend/app/pipelines/correlation_pipeline.py` (add PCAP features)
- `backend/app/pipelines/ml_pipeline.py` (update feature list)
- `frontend/streamlit_app.py` (add PCAP visualization)

## Benefits

1. **Enhanced Time Alignment**: Packet-level timing provides finer granularity
2. **Better Burst Detection**: PCAP burst signatures more accurate than metadata
3. **Traffic Shape Matching**: Directionality patterns help identify TOR flows
4. **Flow Duration Correlation**: Session length matching improves confidence
5. **More Discriminative Features**: Additional dimensions improve ML model performance

