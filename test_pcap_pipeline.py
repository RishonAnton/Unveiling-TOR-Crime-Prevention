"""
Test script for PCAP processing and enhanced correlation.

This script demonstrates:
1. Generating synthetic PCAP files
2. Extracting PCAP metadata
3. Integrating PCAP features into correlation
"""

import json
import sys
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent))

from datetime import datetime, timezone

import pandas as pd

from backend.app.pipelines.correlation_pipeline import (
    correlate_exit_events_with_suspects,
    generate_synthetic_suspect_metadata,
)
from backend.app.pipelines.exit_evidence_pipeline import (
    build_exit_event_objects,
    detect_traffic_bursts,
    generate_synthetic_victim_logs,
    load_victim_logs,
    normalize_timestamps,
    validate_exit_ips,
)
from backend.app.models.exit_event import ExitEvent
from backend.app.pipelines.pcap_pipeline import (
    extract_pcap_metadata,
    generate_synthetic_pcap,
)
from backend.app.pipelines.tor_consensus_pipeline import collect_latest_consensus


def main():
    print("=" * 60)
    print("PCAP Integration Test")
    print("=" * 60)
    print()
    
    # Step 1: Loading consensuS
    print("[1/5] Loading TOR consensus...")
    consensus_df, _ = collect_latest_consensus(Path("data/tor_consensus"))
    print(f"✓ Loaded consensus with {len(consensus_df)} relays")
    print()
    
    # Step 2: Load or generate exit events
    print("[2/5] Loading exit events...")
    exit_events_path = Path("data/victim_logs/processed/processed_exit_events.json")
    if exit_events_path.exists():
        # Load from JSON
        with open(exit_events_path, 'r') as f:
            events_data = json.load(f)
        exit_events = [ExitEvent(**event) for event in events_data]
    else:
        print("  Generating synthetic exit events...")
        # Generate synthetic logs and process them
        synthetic_path = Path("data/victim_logs/synthetic/synthetic_exit_logs.csv")
        synthetic_df = generate_synthetic_victim_logs(
            consensus_df=consensus_df,
            output_path=synthetic_path,
            num_records=100,
        )
        # Process through pipeline
        victim_df = load_victim_logs(synthetic_path)
        victim_df = normalize_timestamps(victim_df)
        victim_df = validate_exit_ips(victim_df, consensus_df)
        victim_df = detect_traffic_bursts(victim_df, time_window_seconds=60, volume_threshold=5)
        exit_events, _ = build_exit_event_objects(victim_df)
    print(f"✓ Loaded {len(exit_events)} exit events")
    print()
    
    # Step 3: Generate suspect metadata
    print("[3/5] Generating suspect metadata...")
    # Align time range with exit events
    if exit_events:
        exit_times = [e.timestamp for e in exit_events]
        start_time = min(exit_times) - pd.Timedelta(minutes=30)
        end_time = max(exit_times) + pd.Timedelta(minutes=30)
    else:
        start_time = None
        end_time = None
    
    suspect_metadata = generate_synthetic_suspect_metadata(
        num_suspects=20,
        start_time=start_time,
        end_time=end_time,
        consensus_df=consensus_df,
    )
    print(f"✓ Generated {len(suspect_metadata)} suspect observations")
    print()
    
    # Step 4: Generate and process PCAP files (NEW)
    print("[4/5] Generating and processing PCAP files...")
    pcap_dir = Path("data/pcaps/synthetic")
    pcap_dir.mkdir(parents=True, exist_ok=True)
    
    pcap_metadata_map = {}
    
    # Generate PCAP for each suspect
    for suspect in suspect_metadata[:10]:  # Generate for first 10 suspects
        pcap_path = pcap_dir / f"{suspect.suspect_id}.pcap"
        
        # Generate synthetic PCAP
        generate_synthetic_pcap(
            output_path=pcap_path,
            num_flows=3,
            packets_per_flow=30,
            start_time=suspect.timestamp,
            suspect_id=suspect.suspect_id,
        )
        
        # Extract metadata
        pcap_metadata = extract_pcap_metadata(
            pcap_path=pcap_path,
            suspect_id=suspect.suspect_id,
        )
        
        if pcap_metadata:
            pcap_metadata_map[suspect.suspect_id] = pcap_metadata
            print(f"  ✓ {suspect.suspect_id}: {len(pcap_metadata)} flows")
    
    print(f"✓ Processed PCAPs for {len(pcap_metadata_map)} suspects")
    print()
    
    # Step 5: Run enhanced correlation
    print("[5/5] Running enhanced correlation with PCAP features...")
    feature_df, summary = correlate_exit_events_with_suspects(
        exit_events=exit_events,
        suspect_metadata=suspect_metadata,
        consensus_df=consensus_df,
        time_window_seconds=300,
        output_dir=Path("data/correlation"),
        pcap_metadata_map=pcap_metadata_map,
    )
    
    print()
    print("=" * 60)
    print("Results Summary")
    print("=" * 60)
    print(f"Total correlated pairs: {summary['total_correlated_pairs']}")
    print(f"Average correlation score: {summary['average_correlation_score']:.3f}")
    print()
    
    if len(feature_df) > 0:
        print("Feature columns (including PCAP):")
        pcap_features = [col for col in feature_df.columns if col.startswith("pcap_")]
        print(f"  PCAP features: {len(pcap_features)}")
        for feat in pcap_features:
            avg_val = feature_df[feat].mean()
            print(f"    - {feat}: {avg_val:.3f}")
        print()
        
        print("Top 5 correlations (by score):")
        top_corr = feature_df.nlargest(5, "correlation_score")[
            ["suspect_id", "exit_event_id", "correlation_score"]
        ]
        print(top_corr.to_string(index=False))
        print()
    
    print("=" * 60)
    print("✓ PCAP integration test complete!")
    print("=" * 60)


if __name__ == "__main__":
    main()

