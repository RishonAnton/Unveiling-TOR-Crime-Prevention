"""
Test script for Phase 2: Exit Node Evidence Ingestion Pipeline.

This script demonstrates the full pipeline:
1. Load TOR consensus
2. Generate synthetic victim logs
3. Process logs through the pipeline
4. Save outputs

Run from project root with:
    python test_exit_evidence_pipeline.py
"""

from pathlib import Path

from backend.app.pipelines.exit_evidence_pipeline import (
    build_exit_event_objects,
    detect_traffic_bursts,
    generate_synthetic_victim_logs,
    load_victim_logs,
    normalize_timestamps,
    save_processed_outputs,
    validate_exit_ips,
)
from backend.app.pipelines.tor_consensus_pipeline import collect_latest_consensus


def main():
    """Run the full exit evidence ingestion pipeline."""
    print("=" * 60)
    print("Phase 2: Exit Node Evidence Ingestion Pipeline Test")
    print("=" * 60)

    # Step 1: Loading TOr consensuS
    print("\n[1/6] Loading TOR consensus...")
    consensus_df, consensus_meta = collect_latest_consensus(
        output_dir=Path("data/tor_consensus")
    )
    print(f"✓ Loaded consensus with {len(consensus_df)} relays")
    print(f"  Valid after: {consensus_meta['valid_after']}")

    # Step 2: Generate synthetic victim logs
    print("\n[2/6] Generating synthetic victim logs...")
    synthetic_path = Path("data/victim_logs/synthetic/synthetic_exit_logs.csv")
    synthetic_df = generate_synthetic_victim_logs(
        consensus_df=consensus_df,
        output_path=synthetic_path,
        num_records=500,
        burst_probability=0.15,
    )
    print(f"✓ Generated {len(synthetic_df)} synthetic log entries")
    print(f"  Saved to: {synthetic_path}")

    # Step 3: Load victim logs
    print("\n[3/6] Loading victim logs...")
    victim_df = load_victim_logs(synthetic_path)
    print(f"✓ Loaded {len(victim_df)} log entries")

    # Step 4: Normalize timestamps
    print("\n[4/6] Normalizing timestamps...")
    victim_df = normalize_timestamps(victim_df)
    print(f"✓ Timestamps normalized to UTC")
    print(f"  Time range: {victim_df['timestamp'].min()} to {victim_df['timestamp'].max()}")

    # Step 5: Validate exit IPs
    print("\n[5/6] Validating exit IPs against consensus...")
    victim_df = validate_exit_ips(victim_df, consensus_df)
    valid_count = victim_df["is_valid_exit"].sum()
    print(f"✓ Validated exit IPs")
    print(f"  Valid exits: {valid_count}/{len(victim_df)} ({100*valid_count/len(victim_df):.1f}%)")

    # Step 6: Detect traffic bursts
    print("\n[6/6] Detecting traffic bursts...")
    victim_df = detect_traffic_bursts(victim_df, time_window_seconds=60, volume_threshold=5)
    burst_count = victim_df["burst_id"].notna().sum()
    num_bursts = victim_df["burst_id"].nunique() - (1 if victim_df["burst_id"].isna().all() else 0)
    print(f"✓ Burst detection complete")
    print(f"  Events in bursts: {burst_count}/{len(victim_df)}")
    print(f"  Number of bursts detected: {num_bursts}")

    # Step 7: Build ExitEvent objects
    print("\n[7/7] Building ExitEvent objects...")
    events, errors = build_exit_event_objects(victim_df)
    print(f"✓ Created {len(events)} ExitEvent objects")
    if errors:
        print(f"  ⚠ {len(errors)} rows had validation errors (see details below)")

    # Step 8: Save processed outputs
    print("\n[8/8] Saving processed outputs...")
    output_info = save_processed_outputs(
        df=victim_df,
        events=events,
        output_dir=Path("data/victim_logs/processed"),
        base_name="processed_exit_events",
    )
    print(f"✓ Saved processed data")
    print(f"  CSV: {output_info['csv_path']}")
    print(f"  JSON: {output_info['json_path']}")
    print(f"  Events: {output_info['event_count']}")

    # Summary
    print("\n" + "=" * 60)
    print("Pipeline Summary")
    print("=" * 60)
    print(f"Input logs: {len(victim_df)} entries")
    print(f"Valid exit IPs: {valid_count}")
    print(f"Bursts detected: {num_bursts}")
    print(f"ExitEvent objects: {len(events)}")
    print(f"Validation errors: {len(errors)}")
    print("\n✓ Phase 2 pipeline test completed successfully!")

    # Show sample ExitEvent
    if events:
        print("\nSample ExitEvent:")
        print(events[0].model_dump_json(indent=2))


if __name__ == "__main__":
    main()

