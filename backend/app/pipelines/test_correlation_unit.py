"""
Unit tests for correlation pipeline functions.

These tests verify that correlation logic works correctly and that
correlation scores are computed as expected.

IMPORTANT: These tests verify correlation logic, NOT identification accuracy.
"""

from datetime import datetime, timedelta

import pandas as pd
import pytest

from backend.app.models.exit_event import ExitEvent
from backend.app.models.suspect_metadata import SuspectMetadata
from backend.app.pipelines.correlation_pipeline import (
    align_timestamps,
    compute_burst_similarity,
    compute_guard_node_overlap_probability,
    compute_path_likelihood_weight,
    compute_traffic_volume_similarity,
)


def test_time_alignment():
    """Test time alignment function."""
    # Create exit events
    base_time = datetime.now().replace(microsecond=0)
    exit_events = [
        ExitEvent(
            timestamp=base_time,
            exit_ip="192.168.1.1",
            port=443,
            request_size_bytes=1000,
            session_duration_ms=5000,
            consensus_validated=True,
        ),
        ExitEvent(
            timestamp=base_time + timedelta(seconds=100),
            exit_ip="192.168.1.2",
            port=80,
            request_size_bytes=2000,
            session_duration_ms=3000,
            consensus_validated=True,
        ),
    ]

    # Create suspect metadata
    suspects = [
        SuspectMetadata(
            suspect_id="SUSPECT_001",
            timestamp=base_time + timedelta(seconds=10),  # Within 300s window
            bytes_sent=5000,
            bytes_received=2000,
            session_duration=5000,
        ),
        SuspectMetadata(
            suspect_id="SUSPECT_002",
            timestamp=base_time + timedelta(seconds=400),  # Outside 300s window
            bytes_sent=3000,
            bytes_received=1000,
            session_duration=3000,
        ),
    ]

    # Test alignment with 300s window
    aligned = align_timestamps(exit_events, suspects, time_window_seconds=300)

    # Should find 2 pairs (exit_0 with suspect_0, exit_1 with suspect_0)
    assert len(aligned) == 2

    # Check alignment scores are in [0, 1]
    for _, _, score in aligned:
        assert 0.0 <= score <= 1.0


def test_traffic_volume_similarity():
    """Test traffic volume similarity computation."""
    exit_event = ExitEvent(
        timestamp=datetime.now(),
        exit_ip="192.168.1.1",
        port=443,
        request_size_bytes=1000,
        session_duration_ms=1000,  # 1 byte/ms
        consensus_validated=True,
    )

    # Similar traffic pattern
    suspect_similar = SuspectMetadata(
        suspect_id="SUSPECT_001",
        timestamp=datetime.now(),
        bytes_sent=2000,
        bytes_received=1000,
        session_duration=3000,  # 1 byte/ms
    )

    # Different traffic pattern
    suspect_different = SuspectMetadata(
        suspect_id="SUSPECT_002",
        timestamp=datetime.now(),
        bytes_sent=10000,
        bytes_received=5000,
        session_duration=1000,  # 15 bytes/ms
    )

    similarity_similar = compute_traffic_volume_similarity(exit_event, suspect_similar)
    similarity_different = compute_traffic_volume_similarity(
        exit_event, suspect_different
    )

    # Similar patterns should have higher similarity
    assert similarity_similar > similarity_different
    assert 0.0 <= similarity_similar <= 1.0
    assert 0.0 <= similarity_different <= 1.0


def test_burst_similarity():
    """Test burst similarity computation."""
    # Exit event with burst
    exit_with_burst = ExitEvent(
        timestamp=datetime.now(),
        exit_ip="192.168.1.1",
        port=443,
        request_size_bytes=1000,
        session_duration_ms=1000,
        burst_id=1,
        burst_intensity_score=0.8,
        consensus_validated=True,
    )

    # Suspect with high frequency burst
    suspect_high_freq = SuspectMetadata(
        suspect_id="SUSPECT_001",
        timestamp=datetime.now(),
        bytes_sent=1000,
        bytes_received=500,
        session_duration=1000,
        burst_pattern_signature="high_freq",
    )

    # Suspect with no burst
    suspect_no_burst = SuspectMetadata(
        suspect_id="SUSPECT_002",
        timestamp=datetime.now(),
        bytes_sent=1000,
        bytes_received=500,
        session_duration=1000,
        burst_pattern_signature=None,
    )

    similarity_high_freq = compute_burst_similarity(exit_with_burst, suspect_high_freq)
    similarity_no_burst = compute_burst_similarity(exit_with_burst, suspect_no_burst)

    # High frequency burst should match better
    assert similarity_high_freq > similarity_no_burst
    assert 0.0 <= similarity_high_freq <= 1.0
    assert 0.0 <= similarity_no_burst <= 1.0


def test_guard_overlap_probability():
    """Test guard node overlap probability computation."""
    # Create mock consensus DataFrame with guard nodes
    consensus_df = pd.DataFrame({
        "fingerprint": ["GUARD001", "GUARD002", "GUARD003", "EXIT001"],
        "is_guard": [True, True, True, False],
        "is_exit": [False, False, False, True],
        "stability_score": [0.9, 0.8, 0.7, 0.5],
        "selection_prob": [0.001, 0.0008, 0.0006, 0.0005],
    })

    exit_event = ExitEvent(
        timestamp=datetime.now(),
        exit_ip="192.168.1.1",
        port=443,
        request_size_bytes=1000,
        session_duration_ms=1000,
        consensus_validated=True,
    )

    # Suspect with observed guards
    suspect_with_guards = SuspectMetadata(
        suspect_id="SUSPECT_001",
        timestamp=datetime.now(),
        bytes_sent=1000,
        bytes_received=500,
        session_duration=1000,
        observed_guard_nodes=["GUARD001", "GUARD002"],
    )

    # Suspect with no guards
    suspect_no_guards = SuspectMetadata(
        suspect_id="SUSPECT_002",
        timestamp=datetime.now(),
        bytes_sent=1000,
        bytes_received=500,
        session_duration=1000,
        observed_guard_nodes=None,
    )

    overlap_with_guards = compute_guard_node_overlap_probability(
        exit_event, suspect_with_guards, consensus_df
    )
    overlap_no_guards = compute_guard_node_overlap_probability(
        exit_event, suspect_no_guards, consensus_df
    )

    # Suspect with guards should have higher overlap probability
    assert overlap_with_guards > overlap_no_guards
    assert 0.0 <= overlap_with_guards <= 1.0
    assert overlap_no_guards == 0.0


def test_path_likelihood_weight():
    """Test path likelihood weight computation."""
    # Create mock consensus DataFrame with exit nodes
    consensus_df = pd.DataFrame({
        "fingerprint": ["EXIT001", "EXIT002", "EXIT003"],
        "is_exit": [True, True, True],
        "is_guard": [False, False, False],
        "stability_score": [0.9, 0.8, 0.7],
        "selection_prob": [0.001, 0.0008, 0.0006],
    })

    exit_event = ExitEvent(
        timestamp=datetime.now(),
        exit_ip="192.168.1.1",
        port=443,
        request_size_bytes=1000,
        session_duration_ms=1000,
        consensus_validated=True,
    )

    weight = compute_path_likelihood_weight(exit_event, consensus_df)

    # Weight should be in [0, 1]
    assert 0.0 <= weight <= 1.0


if __name__ == "__main__":
    # Run tests if executed directly
    pytest.main([__file__, "-v"])

