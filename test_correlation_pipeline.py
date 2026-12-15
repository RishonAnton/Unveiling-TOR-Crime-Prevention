"""
Test script for Phase 3: Correlation Engine.

This script demonstrates the full correlation pipeline:
1. Load exit events from Phase 2
2. Generate synthetic suspect metadata
3. Load TOR consensus
4. Run correlation engine
5. Save feature vectors

IMPORTANT:
Correlation ≠ Identification.
Correlation increases confidence; it does not prove identity.

Run from project root with:
    python test_correlation_pipeline.py
"""

import json
from datetime import timedelta
from pathlib import Path

from backend.app.models.exit_event import ExitEvent
from backend.app.pipelines.correlation_pipeline import (
    correlate_exit_events_with_suspects,
    generate_synthetic_suspect_metadata,
)
from backend.app.pipelines.tor_consensus_pipeline import collect_latest_consensus


def load_exit_events_from_json(json_path: Path) -> list[ExitEvent]:
    """Load ExitEvent objects from JSON file."""
    with open(json_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    return [ExitEvent(**item) for item in data]


def main():
    """Run the full correlation engine pipeline."""
    print("=" * 60)
    print("Phase 3: Correlation Engine Test")
    print("=" * 60)
    print("\nIMPORTANT: Correlation ≠ Identification")
    print("Correlation increases confidence; it does not prove identity.\n")

    # Step 1: Load TOR consensus
    print("[1/5] Loading TOR consensus...")
    consensus_df, consensus_meta = collect_latest_consensus(
        output_dir=Path("data/tor_consensus")
    )
    print(f"✓ Loaded consensus with {len(consensus_df)} relays")
    print(f"  Valid after: {consensus_meta['valid_after']}")

    # Step 2: Load exit events from Phase 2
    print("\n[2/5] Loading exit events from Phase 2...")
    exit_events_path = Path("data/victim_logs/processed/processed_exit_events.json")
    if not exit_events_path.exists():
        print(f"⚠ Exit events file not found: {exit_events_path}")
        print("  Please run Phase 2 pipeline first (test_exit_evidence_pipeline.py)")
        return

    exit_events = load_exit_events_from_json(exit_events_path)
    print(f"✓ Loaded {len(exit_events)} exit events")

    # Extract timestamp range from exit events to align suspect metadata
    if exit_events:
        exit_timestamps = [e.timestamp for e in exit_events]
        min_exit_time = min(exit_timestamps)
        max_exit_time = max(exit_timestamps)
        # Extend range slightly to ensure overlap
        time_range = (max_exit_time - min_exit_time).total_seconds()
        start_time = min_exit_time - timedelta(seconds=time_range * 0.1)  # 10% before
        end_time = max_exit_time + timedelta(seconds=time_range * 0.1)  # 10% after
        print(f"  Exit event time range: {min_exit_time} to {max_exit_time}")
    else:
        start_time = None
        end_time = None
    # Step 3: generating synthetic suspect metadata aligned with exit event timestamps
    print("\n[3/5] Generating synthetic suspect metadata...")
    suspect_metadata = generate_synthetic_suspect_metadata(
        num_suspects=100,
        start_time=start_time,
        end_time=end_time,
        consensus_df=consensus_df,
    )
    print(f"✓ Generated {len(suspect_metadata)} suspect observations")
    if suspect_metadata:
        suspect_timestamps = [s.timestamp for s in suspect_metadata]
        print(f"  Suspect time range: {min(suspect_timestamps)} to {max(suspect_timestamps)}")

    # Step 4: Run correlation engine (PCAP metadata will be auto-generated)
    print("\n[4/5] Running correlation engine with PCAP integration...")
    # Use larger time window to ensure correlations (30 minutes)
    time_window = 1800  # 30 minutes
    print(f"  Using time window: {time_window} seconds ({time_window/60:.0f} minutes)")
    print("  Note: PCAP metadata will be auto-generated if not provided")
    feature_df, summary = correlate_exit_events_with_suspects(
        exit_events=exit_events,
        suspect_metadata=suspect_metadata,
        consensus_df=consensus_df,
        time_window_seconds=time_window,
        output_dir=Path("data/correlation"),
        # pcap_metadata_map=None will trigger auto-generation
    )

    print(f"✓ Correlation complete")
    print(f"  Correlated pairs: {summary['total_correlated_pairs']}")
    print(f"  Average correlation score: {summary['average_correlation_score']:.3f}")

    # Step 5: Display sample feature vectors
    print("\n[5/5] Sample feature vectors:")
    if len(feature_df) > 0:
        print("\nTop 5 correlated pairs (by correlation_score):")
        # Show PCAP features if available
        feature_cols = [
            "suspect_id",
            "exit_event_id",
            "correlation_score",
            "time_alignment_score",
            "traffic_volume_similarity",
            "burst_similarity",
        ]
        # Add PCAP features if they exist
        pcap_cols = [
            "pcap_interarrival_similarity",
            "pcap_flow_duration_similarity",
            "pcap_packet_count_similarity",
            "pcap_directionality_similarity",
            "pcap_burst_density_similarity",
        ]
        for col in pcap_cols:
            if col in feature_df.columns:
                feature_cols.append(col)
        
        top_pairs = feature_df.nlargest(5, "correlation_score")[feature_cols]
        print(top_pairs.to_string(index=False))
    else:
        print("  No correlated pairs found (try adjusting time_window_seconds)")

    # Summary
    print("\n" + "=" * 60)
    print("Correlation Summary")
    print("=" * 60)
    print(f"Exit events: {summary['total_exit_events']}")
    print(f"Suspects: {summary['total_suspects']}")
    print(f"Correlated pairs: {summary['total_correlated_pairs']}")
    print(f"Average correlation score: {summary['average_correlation_score']:.3f}")

    if summary.get("output_info"):
        print(f"\nOutput files:")
        print(f"  CSV: {summary['output_info'].get('csv_path')}")
        print(f"  Schema: {summary['output_info'].get('schema_path')}")

    print("\n" + "=" * 60)
    print("IMPORTANT REMINDER:")
    print("Correlation ≠ Identification.")
    print("Correlation increases confidence; it does not prove identity.")
    print("Final attribution is performed only by ML models and human investigators.")
    print("=" * 60)


if __name__ == "__main__":
    main()

