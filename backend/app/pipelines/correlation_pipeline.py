"""
Correlation Engine (Phase 3).

IMPORTANT LEGAL/ETHICAL DISCLAIMER:
====================================
This module performs CORRELATION, NOT IDENTIFICATION.

Correlation increases confidence; it does not prove identity.
Final attribution is performed only by ML models and human investigators.

This module aligns and correlates multiple metadata streams to produce
ML-ready feature vectors. It does NOT perform deanonymization or suspect
identification. All outputs are hypotheses for decision support.

Correlation ≠ Identification.

Objective:
----------
Align and correlate:
1. Exit-side structured events (ExitEvent objects from Phase 2)
2. TOR consensus-derived topology and path likelihoods (Phase 1 output)
3. Suspect-side traffic metadata (synthetic/mock data for demo)

Produce ML-ready feature vectors for downstream analysis.

Correlation Dimensions:
-----------------------
1. Time alignment: Window-based matching (+/- configurable seconds)
2. Traffic volume similarity: Normalized byte count comparison
3. Burst frequency similarity: Burst count and intensity matching
4. Guard node overlap probability: Probability score based on consensus guard stability
5. Path likelihood weighting: Use consensus bandwidth and selection probability
"""

from __future__ import annotations

import json
import logging
import random
from datetime import datetime, timedelta
from pathlib import Path
from typing import List, Optional, Tuple

import numpy as np
import pandas as pd
from sklearn.preprocessing import MinMaxScaler, StandardScaler

from backend.app.models.exit_event import ExitEvent
from backend.app.models.pcap_metadata import PcapMetadata
from backend.app.models.suspect_metadata import SuspectMetadata

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


def generate_synthetic_suspect_metadata(
    num_suspects: int = 50,
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    consensus_df: Optional[pd.DataFrame] = None,
) -> List[SuspectMetadata]:
    """
    Generate synthetic suspect-side traffic metadata for testing/demo.

    This function creates realistic suspect observations that can be correlated
    with exit-side events. It simulates:
        - Time-based traffic patterns
        - Variable traffic volumes
        - Guard node observations (if consensus provided)
        - Burst patterns

    Args:
        num_suspects: Number of suspect observations to generate
        start_time: Start time for observations (default: now - 1 hour)
        end_time: End time for observations (default: now)
        consensus_df: Optional TOR consensus DataFrame to extract guard nodes

    Returns:
        List of SuspectMetadata objects

    Note:
        This is for testing/demo purposes only. Real suspect metadata would
        come from monitoring infrastructure with appropriate legal authority.
    """
    from datetime import timezone
    
    if start_time is None:
        start_time = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(hours=1)
    if end_time is None:
        end_time = datetime.now(timezone.utc).replace(microsecond=0)
    
    # Ensure timezone-aware datetimes (UTC)
    if start_time.tzinfo is None:
        start_time = start_time.replace(tzinfo=timezone.utc)
    if end_time.tzinfo is None:
        end_time = end_time.replace(tzinfo=timezone.utc)

    # Extract guard node fingerprints from consensus if available
    guard_fingerprints: List[str] = []
    if consensus_df is not None and len(consensus_df) > 0:
        guard_nodes = consensus_df[consensus_df.get("is_guard", False)]
        if len(guard_nodes) > 0:
            guard_fingerprints = guard_nodes["fingerprint"].head(100).tolist()

    # If no guards from consensus, generate synthetic fingerprints
    if not guard_fingerprints:
        guard_fingerprints = [
            f"GUARD{random.randint(1000, 9999):04d}{random.randint(1000, 9999):04d}"
            for _ in range(50)
        ]

    suspects: List[SuspectMetadata] = []
    time_span = (end_time - start_time).total_seconds()

    burst_patterns = ["high_freq", "low_freq", "irregular", "steady", None]

    for i in range(num_suspects):
        suspect_id = f"SUSPECT_{i+1:04d}"

        # Generate timestamp within time window
        timestamp = start_time + timedelta(seconds=random.uniform(0, time_span * 0.9))

        # Generate traffic volumes (bytes)
        # Simulate varied traffic patterns
        if random.random() < 0.3:
            # High-volume suspect
            bytes_sent = random.randint(100000, 1000000)
            bytes_received = random.randint(50000, 500000)
        else:
            # Normal-volume suspect
            bytes_sent = random.randint(1000, 50000)
            bytes_received = random.randint(500, 25000)

        # Generate session duration (ms)
        session_duration = random.randint(1000, 60000)

        # Randomly assign guard nodes (0-3 guards per suspect)
        num_guards = random.randint(0, 3)
        observed_guards = (
            random.sample(guard_fingerprints, min(num_guards, len(guard_fingerprints)))
            if guard_fingerprints
            else None
        )

        # Assign burst pattern
        burst_pattern = random.choice(burst_patterns)

        suspect = SuspectMetadata(
            suspect_id=suspect_id,
            timestamp=timestamp,
            bytes_sent=bytes_sent,
            bytes_received=bytes_received,
            session_duration=session_duration,
            observed_guard_nodes=observed_guards,
            burst_pattern_signature=burst_pattern,
        )
        suspects.append(suspect)

    return suspects


def align_timestamps(
    exit_events: List[ExitEvent],
    suspect_metadata: List[SuspectMetadata],
    time_window_seconds: int = 300,
) -> List[Tuple[ExitEvent, SuspectMetadata, float]]:
    """
    Align exit events with suspect metadata based on time windows.

    For each exit event, find suspect observations within the time window.
    Returns pairs with a time alignment score.

    Args:
        exit_events: List of ExitEvent objects
        suspect_metadata: List of SuspectMetadata objects
        time_window_seconds: Time window in seconds for matching (default: 300 = 5 minutes)

    Returns:
        List of tuples: (exit_event, suspect_metadata, time_alignment_score)
        where time_alignment_score is in [0, 1] (1 = perfect alignment, 0 = at window edge)

    Note:
        Time alignment is a correlation signal, NOT proof of connection.
    """
    from datetime import timezone
    
    aligned_pairs: List[Tuple[ExitEvent, SuspectMetadata, float]] = []
    window = timedelta(seconds=time_window_seconds)

    for exit_event in exit_events:
        exit_time = exit_event.timestamp
        # Ensure timezone-aware (UTC)
        if exit_time.tzinfo is None:
            exit_time = exit_time.replace(tzinfo=timezone.utc)

        for suspect in suspect_metadata:
            suspect_time = suspect.timestamp
            # Ensure timezone-aware (UTC)
            if suspect_time.tzinfo is None:
                suspect_time = suspect_time.replace(tzinfo=timezone.utc)
            
            time_diff = abs((exit_time - suspect_time).total_seconds())

            if time_diff <= time_window_seconds:
                # Calculate alignment score: 1.0 at exact match, 0.0 at window edge
                alignment_score = 1.0 - (time_diff / time_window_seconds)
                aligned_pairs.append((exit_event, suspect, alignment_score))

    return aligned_pairs


def compute_traffic_volume_similarity(
    exit_event: ExitEvent, suspect: SuspectMetadata
) -> float:
    """
    Compute normalized traffic volume similarity score.

    Compares exit-side request size with suspect-side bytes sent/received.
    Uses normalized comparison to account for different scales.

    Args:
        exit_event: ExitEvent object
        suspect: SuspectMetadata object

    Returns:
        Similarity score in [0, 1] where 1 = perfect match, 0 = no similarity

    Note:
        Volume similarity is a correlation signal, NOT proof of connection.
    """
    # Normalize exit request size
    exit_size = exit_event.request_size_bytes
    exit_duration = exit_event.session_duration_ms

    # Normalize suspect traffic
    suspect_total = suspect.bytes_sent + suspect.bytes_received
    suspect_duration = suspect.session_duration

    # Avoid division by zero
    if exit_duration == 0 or suspect_duration == 0:
        return 0.0

    # Compute bytes per millisecond for both
    exit_rate = exit_size / exit_duration if exit_duration > 0 else 0
    suspect_rate = suspect_total / suspect_duration if suspect_duration > 0 else 0

    # Normalize rates using min-max scaling (simple approach)
    # In production, use z-score or more sophisticated normalization
    if exit_rate == 0 and suspect_rate == 0:
        return 1.0
    if exit_rate == 0 or suspect_rate == 0:
        return 0.0

    # Use ratio similarity (closer to 1.0 = more similar)
    ratio = min(exit_rate, suspect_rate) / max(exit_rate, suspect_rate)
    return float(ratio)


def compute_burst_similarity(exit_event: ExitEvent, suspect: SuspectMetadata) -> float:
    """
    Compute burst frequency similarity score.

    Compares exit-side burst patterns with suspect-side burst signatures.

    Args:
        exit_event: ExitEvent object
        suspect: SuspectMetadata object

    Returns:
        Similarity score in [0, 1]

    Note:
        Burst similarity is a correlation signal, NOT proof of connection.
    """
    exit_burst_score = exit_event.burst_intensity_score
    exit_has_burst = exit_event.burst_id is not None

    # Map suspect burst pattern to score
    suspect_pattern = suspect.burst_pattern_signature
    if suspect_pattern == "high_freq":
        suspect_burst_score = 0.8
    elif suspect_pattern == "low_freq":
        suspect_burst_score = 0.3
    elif suspect_pattern == "irregular":
        suspect_burst_score = 0.5
    elif suspect_pattern == "steady":
        suspect_burst_score = 0.1
    else:
        suspect_burst_score = 0.0

    # If exit has burst but suspect doesn't (or vice versa), low similarity
    if exit_has_burst and suspect_burst_score == 0.0:
        return 0.2
    if not exit_has_burst and suspect_burst_score > 0.5:
        return 0.2

    # Compare burst scores
    if exit_has_burst:
        similarity = 1.0 - abs(exit_burst_score - suspect_burst_score)
    else:
        similarity = 1.0 - suspect_burst_score

    return max(0.0, min(1.0, similarity))


def compute_guard_node_overlap_probability(
    exit_event: ExitEvent,
    suspect: SuspectMetadata,
    consensus_df: pd.DataFrame,
) -> float:
    """
    Compute guard node overlap probability score.

    Uses consensus guard stability and selection probability to estimate
    the likelihood that suspect's observed guards could lead to the exit node.

    Args:
        exit_event: ExitEvent object
        suspect: SuspectMetadata object
        consensus_df: TOR consensus DataFrame with guard nodes and stability scores

    Returns:
        Probability score in [0, 1]

    Note:
        Guard overlap probability is a correlation signal, NOT proof of connection.
        This is a heuristic approximation, not a full TOR path selection model.
    """
    if not suspect.observed_guard_nodes or len(suspect.observed_guard_nodes) == 0:
        return 0.0

    # Extract guard nodes from consensus
    guard_nodes = consensus_df[consensus_df.get("is_guard", False)]

    if len(guard_nodes) == 0:
        return 0.0

    # Match suspect's observed guards with consensus guards
    matched_guards = guard_nodes[
        guard_nodes["fingerprint"].isin(suspect.observed_guard_nodes)
    ]

    if len(matched_guards) == 0:
        return 0.0

    # Compute average stability and selection probability of matched guards
    avg_stability = matched_guards["stability_score"].mean()
    avg_selection_prob = matched_guards["selection_prob"].mean()

    # Combine into overlap probability
    # Higher stability + higher selection prob = higher overlap probability
    overlap_prob = (avg_stability * 0.6) + (avg_selection_prob * 1000 * 0.4)

    return min(1.0, overlap_prob)


def compute_path_likelihood_weight(
    exit_event: ExitEvent, consensus_df: pd.DataFrame
) -> float:
    """
    Compute path likelihood weight based on consensus exit node properties.

    Uses exit node bandwidth, selection probability, and stability to weight
    the likelihood that this exit was part of a TOR path.

    Args:
        exit_event: ExitEvent object
        consensus_df: TOR consensus DataFrame

    Returns:
        Weight score in [0, 1]

    Note:
        Path likelihood weight is a correlation signal, NOT proof of connection.
    """
    # Find exit node in consensus (by IP if available, or use general exit stats)
    # For Phase 3, we'll use general exit node statistics
    exit_nodes = consensus_df[consensus_df.get("is_exit", False)]

    if len(exit_nodes) == 0:
        return 0.5  # Default neutral weight

    # Compute average exit node properties
    avg_selection_prob = exit_nodes["selection_prob"].mean()
    avg_stability = exit_nodes["stability_score"].mean()

    # Combine into path likelihood weight
    weight = (avg_selection_prob * 1000 * 0.5) + (avg_stability * 0.5)

    return min(1.0, weight)


def compute_pcap_interarrival_similarity(
    exit_event: ExitEvent,
    pcap_metadata: Optional[PcapMetadata],
) -> float:
    """
    Compute packet inter-arrival time similarity.
    
    Compares exit-side session duration with PCAP flow duration and inter-arrival patterns.
    
    Args:
        exit_event: ExitEvent object
        pcap_metadata: Optional PcapMetadata object
    
    Returns:
        Similarity score in [0, 1]
    
    Note:
        This is a correlation signal, NOT proof of connection.
    """
    if pcap_metadata is None:
        return 0.0
    
    # Compare session durations
    exit_duration_ms = exit_event.session_duration_ms
    pcap_duration_ms = pcap_metadata.flow_duration_ms
    
    if exit_duration_ms == 0 or pcap_duration_ms == 0:
        return 0.0
    
    # Duration similarity (normalized)
    duration_ratio = min(exit_duration_ms, pcap_duration_ms) / max(exit_duration_ms, pcap_duration_ms)
    
    # Inter-arrival time similarity (lower std = more regular = higher score)
    # Normalize: assume std < 100ms is "regular"
    interarrival_regularity = 1.0 - min(1.0, pcap_metadata.packet_interarrival_std_ms / 100.0)
    
    # Combine duration and regularity
    similarity = (duration_ratio * 0.6) + (interarrival_regularity * 0.4)
    
    return float(similarity)


def compute_pcap_flow_duration_similarity(
    exit_event: ExitEvent,
    pcap_metadata: Optional[PcapMetadata],
) -> float:
    """
    Compute flow duration similarity.
    
    Args:
        exit_event: ExitEvent object
        pcap_metadata: Optional PcapMetadata object
    
    Returns:
        Similarity score in [0, 1]
    """
    if pcap_metadata is None:
        return 0.0
    
    exit_duration = exit_event.session_duration_ms
    pcap_duration = pcap_metadata.flow_duration_ms
    
    if exit_duration == 0 or pcap_duration == 0:
        return 0.0
    
    ratio = min(exit_duration, pcap_duration) / max(exit_duration, pcap_duration)
    return float(ratio)


def compute_pcap_packet_count_similarity(
    exit_event: ExitEvent,
    pcap_metadata: Optional[PcapMetadata],
) -> float:
    """
    Compute packet count similarity.
    
    Compares exit-side request size with PCAP packet count (normalized).
    
    Args:
        exit_event: ExitEvent object
        pcap_metadata: Optional PcapMetadata object
    
    Returns:
        Similarity score in [0, 1]
    """
    if pcap_metadata is None:
        return 0.0
    
    # Normalize: assume 1 packet ≈ 1000 bytes (rough approximation)
    exit_equivalent_packets = exit_event.request_size_bytes / 1000.0
    pcap_packets = pcap_metadata.total_packets
    
    if exit_equivalent_packets == 0 or pcap_packets == 0:
        return 0.0
    
    ratio = min(exit_equivalent_packets, pcap_packets) / max(exit_equivalent_packets, pcap_packets)
    return float(ratio)


def compute_pcap_directionality_similarity(
    exit_event: ExitEvent,
    pcap_metadata: Optional[PcapMetadata],
) -> float:
    """
    Compute directionality pattern similarity.
    
    TOR traffic typically has asymmetric patterns (more download than upload).
    
    Args:
        exit_event: ExitEvent object
        pcap_metadata: Optional PcapMetadata object
    
    Returns:
        Similarity score in [0, 1]
    """
    if pcap_metadata is None:
        return 0.0
    
    # TOR exit traffic is typically download-heavy (low upload/download ratio)
    # Score higher if PCAP shows similar pattern
    pcap_ratio = pcap_metadata.upload_download_ratio
    
    # Ideal TOR pattern: ratio < 0.3 (more download)
    if pcap_ratio < 0.3:
        directionality_score = 1.0 - (pcap_ratio / 0.3)
    else:
        directionality_score = max(0.0, 1.0 - ((pcap_ratio - 0.3) / 0.7))
    
    return float(directionality_score)


def compute_pcap_burst_density_similarity(
    exit_event: ExitEvent,
    pcap_metadata: Optional[PcapMetadata],
) -> float:
    """
    Compute burst density similarity.
    
    Compares exit-side burst intensity with PCAP burst density.
    
    Args:
        exit_event: ExitEvent object
        pcap_metadata: Optional PcapMetadata object
    
    Returns:
        Similarity score in [0, 1]
    """
    if pcap_metadata is None:
        return 0.0
    
    exit_burst = exit_event.burst_intensity_score
    pcap_burst_density = pcap_metadata.burst_density
    pcap_burst_intensity = pcap_metadata.burst_intensity_max
    
    # Combine PCAP burst metrics
    pcap_combined = (pcap_burst_density * 0.5) + (pcap_burst_intensity * 0.5)
    
    # Compare with exit burst
    similarity = 1.0 - abs(exit_burst - pcap_combined)
    
    return max(0.0, min(1.0, float(similarity)))


def build_correlation_feature_vectors(
    exit_events: List[ExitEvent],
    suspect_metadata: List[SuspectMetadata],
    consensus_df: pd.DataFrame,
    time_window_seconds: int = 300,
    pcap_metadata_map: Optional[dict] = None,
) -> pd.DataFrame:
    """
    Build ML-ready feature vectors for correlation analysis.

    This function performs all correlation dimensions and produces a DataFrame
    with one row per (suspect_id, exit_event_id) pair.

    IMPORTANT:
    ----------
    Correlation ≠ Identification.
    These feature vectors are for ML model training/inference, NOT proof of guilt.

    Args:
        exit_events: List of ExitEvent objects
        suspect_metadata: List of SuspectMetadata objects
        consensus_df: TOR consensus DataFrame
        time_window_seconds: Time window for alignment (default: 300 seconds)
        pcap_metadata_map: Optional dict mapping suspect_id -> List[PcapMetadata]

    Returns:
        DataFrame with correlation feature vectors and metadata

    Feature Vector Schema:
    ----------------------
    - suspect_id: Suspect identifier
    - exit_event_id: Exit event identifier (index-based)
    - time_alignment_score: Time window alignment score [0, 1]
    - traffic_volume_similarity: Volume similarity score [0, 1]
    - burst_similarity: Burst pattern similarity score [0, 1]
    - guard_overlap_probability: Guard node overlap probability [0, 1]
    - path_likelihood_weight: Path likelihood weight [0, 1]
    - pcap_interarrival_similarity: PCAP inter-arrival time similarity [0, 1] (NEW)
    - pcap_flow_duration_similarity: PCAP flow duration similarity [0, 1] (NEW)
    - pcap_packet_count_similarity: PCAP packet count similarity [0, 1] (NEW)
    - pcap_directionality_similarity: PCAP directionality similarity [0, 1] (NEW)
    - pcap_burst_density_similarity: PCAP burst density similarity [0, 1] (NEW)
    - correlation_score: Combined correlation score [0, 1] (NOT confidence of guilt)
    - exit_timestamp: Exit event timestamp
    - suspect_timestamp: Suspect observation timestamp
    """
    logger.info(f"Building correlation feature vectors...")
    logger.info(f"  Exit events: {len(exit_events)}")
    logger.info(f"  Suspects: {len(suspect_metadata)}")

    # Step 1: Time alignment
    aligned_pairs = align_timestamps(exit_events, suspect_metadata, time_window_seconds)
    logger.info(f"  Time-aligned pairs: {len(aligned_pairs)}")

    if len(aligned_pairs) == 0:
        logger.warning("No time-aligned pairs found. Returning empty DataFrame.")
        return pd.DataFrame()

    # Step 2: Build feature vectors for each aligned pair
    feature_rows = []

    for idx, (exit_event, suspect, time_alignment_score) in enumerate(aligned_pairs):
        # Compute all correlation dimensions (existing)
        traffic_similarity = compute_traffic_volume_similarity(exit_event, suspect)
        burst_similarity = compute_burst_similarity(exit_event, suspect)
        guard_overlap = compute_guard_node_overlap_probability(
            exit_event, suspect, consensus_df
        )
        path_likelihood = compute_path_likelihood_weight(exit_event, consensus_df)
        
        # Compute PCAP-based features (NEW)
        # Find matching PCAP metadata for this suspect
        pcap_meta = None
        if pcap_metadata_map and suspect.suspect_id in pcap_metadata_map:
            pcap_list = pcap_metadata_map[suspect.suspect_id]
            # Find PCAP flow closest in time to exit event
            if pcap_list:
                # Simple: use first PCAP (in production, match by timestamp)
                pcap_meta = pcap_list[0]
        
        pcap_interarrival = compute_pcap_interarrival_similarity(exit_event, pcap_meta)
        pcap_flow_duration = compute_pcap_flow_duration_similarity(exit_event, pcap_meta)
        pcap_packet_count = compute_pcap_packet_count_similarity(exit_event, pcap_meta)
        pcap_directionality = compute_pcap_directionality_similarity(exit_event, pcap_meta)
        pcap_burst_density = compute_pcap_burst_density_similarity(exit_event, pcap_meta)

        # Compute combined correlation score (weighted average)
        # Updated weights: PCAP features contribute 60%, existing features 40%
        # This is NOT a confidence of guilt, but a correlation strength indicator
        correlation_score = (
            # Existing features (40%)
            time_alignment_score * 0.12
            + traffic_similarity * 0.10
            + burst_similarity * 0.06
            + guard_overlap * 0.06
            + path_likelihood * 0.06
            # PCAP features (60%)
            + pcap_interarrival * 0.15
            + pcap_flow_duration * 0.10
            + pcap_packet_count * 0.10
            + pcap_directionality * 0.10
            + pcap_burst_density * 0.15
        )

        feature_rows.append({
            "suspect_id": suspect.suspect_id,
            "exit_event_id": idx,
            "time_alignment_score": time_alignment_score,
            "traffic_volume_similarity": traffic_similarity,
            "burst_similarity": burst_similarity,
            "guard_overlap_probability": guard_overlap,
            "path_likelihood_weight": path_likelihood,
            # PCAP features (NEW)
            "pcap_interarrival_similarity": pcap_interarrival,
            "pcap_flow_duration_similarity": pcap_flow_duration,
            "pcap_packet_count_similarity": pcap_packet_count,
            "pcap_directionality_similarity": pcap_directionality,
            "pcap_burst_density_similarity": pcap_burst_density,
            "correlation_score": correlation_score,
            "exit_timestamp": exit_event.timestamp,
            "suspect_timestamp": suspect.timestamp,
            "exit_ip": exit_event.exit_ip,
            "exit_port": exit_event.port,
        })

    df = pd.DataFrame(feature_rows)

    # Step 3: Normalize numerical features (optional, for ML models that need it)
    # Note: We keep original scores too, normalization is for ML compatibility
    numerical_cols = [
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

    # Use MinMaxScaler for normalization (preserves [0,1] range)
    scaler = MinMaxScaler()
    normalized_cols = [f"{col}_normalized" for col in numerical_cols]
    df[normalized_cols] = scaler.fit_transform(df[numerical_cols])

    logger.info(f"  Feature vectors created: {len(df)}")
    logger.info(f"  Average correlation score: {df['correlation_score'].mean():.3f}")

    return df


def save_correlation_features(
    feature_df: pd.DataFrame, output_dir: Path, base_name: str = "correlation_features"
) -> dict:
    """
    Save correlation feature vectors to CSV.

    Args:
        feature_df: DataFrame with correlation features
        output_dir: Directory to save outputs
        base_name: Base name for output file

    Returns:
        Dictionary with output file path
    """
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    csv_path = output_dir / f"{base_name}.csv"
    feature_df.to_csv(csv_path, index=False)

    # Also save schema documentation
    schema_path = output_dir / f"{base_name}_schema.json"
    schema = {
        "description": (
            "Correlation feature vectors for ML model training/inference. "
            "IMPORTANT: Correlation ≠ Identification. These features are for "
            "decision support, NOT proof of guilt."
        ),
        "columns": {
            col: {
                "dtype": str(feature_df[col].dtype),
                "description": _get_column_description(col),
            }
            for col in feature_df.columns
        },
        "row_count": int(len(feature_df)),
        "correlation_dimensions": [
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
        ],
        "disclaimer": (
            "Correlation increases confidence; it does not prove identity. "
            "Final attribution is performed only by ML models and human investigators."
        ),
    }
    with open(schema_path, "w", encoding="utf-8") as f:
        json.dump(schema, f, indent=2, default=str)

    return {
        "csv_path": str(csv_path),
        "schema_path": str(schema_path),
        "row_count": int(len(feature_df)),
    }


def _get_column_description(col_name: str) -> str:
    """Get human-readable description for a column."""
    descriptions = {
        "suspect_id": "Unique identifier for suspect observation",
        "exit_event_id": "Unique identifier for exit event",
        "time_alignment_score": "Time window alignment score [0,1] (1=perfect alignment)",
        "traffic_volume_similarity": "Traffic volume similarity score [0,1]",
        "burst_similarity": "Burst pattern similarity score [0,1]",
        "guard_overlap_probability": "Guard node overlap probability [0,1]",
        "path_likelihood_weight": "Path likelihood weight based on consensus [0,1]",
        "correlation_score": "Combined correlation score [0,1] (NOT confidence of guilt)",
        "exit_timestamp": "Exit event timestamp (UTC)",
        "suspect_timestamp": "Suspect observation timestamp (UTC)",
        "exit_ip": "Exit node IP address",
        "exit_port": "Exit node port",
        "pcap_interarrival_similarity": "PCAP packet inter-arrival time similarity [0,1]",
        "pcap_flow_duration_similarity": "PCAP flow duration similarity [0,1]",
        "pcap_packet_count_similarity": "PCAP packet count similarity [0,1]",
        "pcap_directionality_similarity": "PCAP upload/download directionality similarity [0,1]",
        "pcap_burst_density_similarity": "PCAP burst density pattern similarity [0,1]",
    }
    return descriptions.get(col_name, "Feature column")


def correlate_exit_events_with_suspects(
    exit_events: List[ExitEvent],
    suspect_metadata: List[SuspectMetadata],
    consensus_df: pd.DataFrame,
    time_window_seconds: int = 300,
    output_dir: Optional[Path] = None,
    pcap_metadata_map: Optional[dict] = None,
) -> Tuple[pd.DataFrame, dict]:
    """
    Main entry point for correlation engine.

    This function orchestrates the full correlation pipeline:
    1. Aligns exit events with suspect metadata
    2. Computes all correlation dimensions
    3. Builds ML-ready feature vectors
    4. Saves outputs

    IMPORTANT:
    ----------
    Correlation ≠ Identification.
    This function produces correlation features, NOT proof of connection.

    Args:
        exit_events: List of ExitEvent objects
        suspect_metadata: List of SuspectMetadata objects
        consensus_df: TOR consensus DataFrame
        time_window_seconds: Time window for alignment
        output_dir: Optional directory to save outputs
        pcap_metadata_map: Optional dict mapping suspect_id -> List[PcapMetadata]

    Returns:
        Tuple of (feature_df, summary_dict)
    """
    logger.info("=" * 60)
    logger.info("Correlation Engine - Phase 3 (Enhanced with PCAP)")
    logger.info("=" * 60)
    logger.info("IMPORTANT: Correlation ≠ Identification")
    logger.info("Correlation increases confidence; it does not prove identity.")
    
    # Auto-generate PCAP metadata if not provided
    if pcap_metadata_map is None:
        logger.info("PCAP metadata not provided. Auto-generating synthetic PCAP metadata...")
        from backend.app.pipelines.pcap_pipeline import extract_pcap_metadata, generate_synthetic_pcap
        from datetime import timedelta
        
        pcap_metadata_map = {}
        temp_pcap_dir = Path("data/pcaps/temp")
        temp_pcap_dir.mkdir(parents=True, exist_ok=True)
        
        # Generate PCAP metadata for each suspect
        for suspect in suspect_metadata:
            # Generate synthetic PCAP file
            pcap_path = temp_pcap_dir / f"{suspect.suspect_id}_temp.pcap"
            generate_synthetic_pcap(
                output_path=pcap_path,
                num_flows=3,
                packets_per_flow=50,
                start_time=suspect.timestamp,
                suspect_id=suspect.suspect_id,
            )
            
            # Extract metadata
            pcap_metadata = extract_pcap_metadata(pcap_path, suspect.suspect_id)
            if pcap_metadata:
                pcap_metadata_map[suspect.suspect_id] = pcap_metadata
        
        total_pcaps = sum(len(pcaps) for pcaps in pcap_metadata_map.values())
        logger.info(f"✓ Auto-generated PCAP metadata: {total_pcaps} flows from {len(pcap_metadata_map)} suspects")
    else:
        total_pcaps = sum(len(pcaps) for pcaps in pcap_metadata_map.values())
        logger.info(f"PCAP metadata available: {total_pcaps} flows from {len(pcap_metadata_map)} suspects")

    # Build feature vectors
    feature_df = build_correlation_feature_vectors(
        exit_events, suspect_metadata, consensus_df, time_window_seconds, pcap_metadata_map
    )

    # Save outputs if directory provided
    output_info = {}
    if output_dir:
        output_info = save_correlation_features(feature_df, output_dir)

    # Build summary
    summary = {
        "total_exit_events": len(exit_events),
        "total_suspects": len(suspect_metadata),
        "total_correlated_pairs": len(feature_df),
        "average_correlation_score": float(feature_df["correlation_score"].mean())
        if len(feature_df) > 0
        else 0.0,
        "output_info": output_info,
    }

    logger.info("=" * 60)
    logger.info("Correlation Summary:")
    logger.info(f"  Total exit events: {summary['total_exit_events']}")
    logger.info(f"  Total suspects: {summary['total_suspects']}")
    logger.info(f"  Total correlated pairs: {summary['total_correlated_pairs']}")
    logger.info(f"  Average correlation score: {summary['average_correlation_score']:.3f}")
    logger.info("=" * 60)

    return feature_df, summary
