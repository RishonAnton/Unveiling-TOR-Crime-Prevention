"""
Exit Node Evidence Ingestion Pipeline (Phase 2).

This module ingests victim-side network logs, validates TOR exit nodes
using consensus data, and prepares structured exit-event objects for correlation.

Core responsibilities:
- Load CSV/JSON victim logs
- Normalize timestamps to UTC
- Validate exit IPs against TOR consensus
- Detect traffic bursts
- Build structured ExitEvent objects
- Generate synthetic data for testing/demo

Forensic relevance:
- Ensures only legitimate TOR exit nodes are analyzed
- Normalizes timestamps for timeline correlation
- Identifies burst patterns that may indicate coordinated activity
- Produces clean, correlation-ready data structures
"""

from __future__ import annotations

import json
import logging
import random
from datetime import datetime, timedelta
from pathlib import Path
from typing import List, Optional, Tuple

import ipaddress
import numpy as np
import pandas as pd
from pydantic import ValidationError

from backend.app.models.exit_event import ExitEvent

# Configure logging
logger = logging.getLogger(__name__)


def load_victim_logs(input_path: Path) -> pd.DataFrame:
    """
    Load victim-side network logs from CSV or JSON format.

    Expected fields:
        - timestamp (string or epoch)
        - exit_ip (string)
        - port (int)
        - request_size_bytes (int)
        - session_duration_ms (int)

    Args:
        input_path: Path to CSV or JSON file

    Returns:
        Pandas DataFrame with loaded data

    Raises:
        FileNotFoundError: If input_path does not exist
        ValueError: If file format is not supported or required fields are missing
    """
    input_path = Path(input_path)
    if not input_path.exists():
        raise FileNotFoundError(f"Input file not found: {input_path}")

    suffix = input_path.suffix.lower()

    if suffix == ".csv":
        df = pd.read_csv(input_path)
    elif suffix == ".json":
        # Try both JSON array and JSONL formats
        with open(input_path, "r", encoding="utf-8") as f:
            content = f.read().strip()
            if content.startswith("["):
                df = pd.read_json(input_path, orient="records")
            else:
                # JSONL format (one JSON object per line)
                records = [json.loads(line) for line in content.splitlines() if line.strip()]
                df = pd.DataFrame(records)
    else:
        raise ValueError(f"Unsupported file format: {suffix}. Expected .csv or .json")

    # Validate required columns
    required_cols = ["timestamp", "exit_ip", "port", "request_size_bytes", "session_duration_ms"]
    missing_cols = [col for col in required_cols if col not in df.columns]
    if missing_cols:
        raise ValueError(f"Missing required columns: {missing_cols}")

    return df


def normalize_timestamps(df: pd.DataFrame) -> pd.DataFrame:
    """
    Convert all timestamps to UTC datetime, rounded to nearest second.

    Handles multiple input formats:
        - ISO format strings (e.g., "2025-12-22T14:00:00Z")
        - Unix epoch (seconds or milliseconds)
        - Other common datetime string formats

    Args:
        df: DataFrame with 'timestamp' column

    Returns:
        DataFrame with normalized 'timestamp' column (UTC datetime)

    Note:
        Missing or malformed timestamps are set to NaT (Not a Time)
        and can be filtered out downstream.
    """
    df = df.copy()
    timestamp_col = df["timestamp"]

    # Try parsing as datetime strings first
    if timestamp_col.dtype == "object":
        # Attempt ISO format parsing
        df["timestamp"] = pd.to_datetime(
            timestamp_col,
            errors="coerce",
            utc=True,
            format="mixed",
        )

    # If still not datetime, try epoch conversion
    if not pd.api.types.is_datetime64_any_dtype(df["timestamp"]):
        # Check if numeric (epoch)
        if pd.api.types.is_numeric_dtype(timestamp_col):
            # Assume milliseconds if values are > 1e10, else seconds
            if timestamp_col.max() > 1e10:
                df["timestamp"] = pd.to_datetime(timestamp_col, unit="ms", utc=True)
            else:
                df["timestamp"] = pd.to_datetime(timestamp_col, unit="s", utc=True)
        else:
            # Last attempt: try parsing as string again with more formats
            df["timestamp"] = pd.to_datetime(timestamp_col, errors="coerce", utc=True)

    # Round to nearest second
    df["timestamp"] = df["timestamp"].dt.round("S")

    return df


def validate_exit_ips(df: pd.DataFrame, consensus_df: pd.DataFrame) -> pd.DataFrame:
    """
    Validate exit IPs against TOR consensus exit nodes.

    Checks if each exit_ip in the victim logs matches an exit node
    from the consensus DataFrame. Adds 'is_valid_exit' boolean field.

    Args:
        df: DataFrame with 'exit_ip' column (victim logs)
        consensus_df: DataFrame from TOR consensus with 'is_exit' flag
                     and IP address information

    Returns:
        DataFrame with added 'is_valid_exit' column

    Note:
        This function expects consensus_df to have IP addresses.
        If consensus_df doesn't have an 'ip' column, it will attempt
        to extract IPs from other fields or use fingerprint matching.
        For now, we assume consensus_df has been enriched with IPs
        or we match based on exit flag presence and other heuristics.

    Forensic relevance:
        Only validated exit nodes should be used for correlation analysis.
        Non-validated IPs may be false positives or non-TOR traffic.
    """
    df = df.copy()

    # Extract valid exit node IPs from consensus
    # Now that consensus includes IP addresses, we can do real validation
    exit_nodes = consensus_df[consensus_df.get("is_exit", False)]
    
    # Get list of valid exit IPs from consensus
    if "ip_address" in exit_nodes.columns:
        valid_exit_ips = set(exit_nodes["ip_address"].dropna().astype(str))
    else:
        # Fallback: if IP column doesn't exist, use format validation only
        valid_exit_ips = set()

    def _is_valid_exit_ip(ip_str: str) -> bool:
        """Check if IP is a valid exit node from consensus."""
        try:
            # First check IP format
            ipaddress.ip_address(str(ip_str))
            
            # If we have consensus exit IPs, check against them
            if valid_exit_ips:
                return str(ip_str) in valid_exit_ips
            
            # Fallback: if no consensus IPs, just validate format
            return True
        except (ValueError, AttributeError):
            return False

    # Validate exit IPs against consensus
    df["is_valid_exit"] = df["exit_ip"].apply(_is_valid_exit_ip)
    
    # Log validation results
    valid_count = df["is_valid_exit"].sum()
    if len(valid_exit_ips) > 0:
        logger.info(f"Validated {valid_count}/{len(df)} exit IPs against {len(valid_exit_ips)} consensus exit nodes")
    else:
        logger.warning("No consensus exit IPs available - using format validation only")

    return df


def detect_traffic_bursts(
    df: pd.DataFrame,
    time_window_seconds: int = 60,
    volume_threshold: int = 10,
) -> pd.DataFrame:
    """
    Identify traffic bursts based on request volume and inter-arrival times.

    A burst is defined as a time window where:
        - Request count exceeds volume_threshold
        - Inter-arrival times are shorter than normal

    Args:
        df: DataFrame with 'timestamp' column (must be datetime)
        time_window_seconds: Size of sliding window in seconds (default: 60)
        volume_threshold: Minimum requests in window to qualify as burst (default: 10)

    Returns:
        DataFrame with added columns:
            - 'burst_id': Integer ID for burst group (None if not in burst)
            - 'burst_intensity_score': Float score [0,1] indicating burst intensity

    Forensic relevance:
        Burst patterns may indicate:
        - Coordinated attacks
        - Automated scanning
        - Botnet activity
        - Legitimate high-volume operations
    """
    df = df.copy()

    # Ensure timestamp is datetime
    if not pd.api.types.is_datetime64_any_dtype(df["timestamp"]):
        df = normalize_timestamps(df)

    # Sort by timestamp
    df = df.sort_values("timestamp").reset_index(drop=True)

    # Initialize burst columns
    df["burst_id"] = None
    df["burst_intensity_score"] = 0.0

    if len(df) == 0:
        return df

    # Calculate inter-arrival times
    df["inter_arrival_sec"] = df["timestamp"].diff().dt.total_seconds().fillna(0)

    # Identify bursts using sliding window
    burst_id_counter = 1
    window = timedelta(seconds=time_window_seconds)

    i = 0
    while i < len(df):
        window_start = df.iloc[i]["timestamp"]
        window_end = window_start + window

        # Count requests in this window
        mask = (df["timestamp"] >= window_start) & (df["timestamp"] <= window_end)
        window_df = df[mask]

        if len(window_df) >= volume_threshold:
            # This is a burst window
            # Calculate intensity score based on:
            # - Request count relative to threshold
            # - Average inter-arrival time (shorter = more intense)

            count = len(window_df)
            avg_inter_arrival = window_df["inter_arrival_sec"].mean()

            # Intensity: higher count and lower inter-arrival = higher score
            count_score = min(1.0, count / (volume_threshold * 2))
            inter_arrival_score = 1.0 - min(1.0, avg_inter_arrival / 10.0)  # Normalize to 0-1
            intensity = (count_score + inter_arrival_score) / 2.0

            # Assign burst_id and intensity to all rows in this window
            df.loc[mask, "burst_id"] = burst_id_counter
            df.loc[mask, "burst_intensity_score"] = intensity

            burst_id_counter += 1

            # Skip ahead to avoid overlapping bursts
            i = window_df.index[-1] + 1
        else:
            i += 1

    # Clean up temporary column
    df = df.drop(columns=["inter_arrival_sec"], errors="ignore")

    return df


def build_exit_event_objects(df: pd.DataFrame) -> Tuple[List[ExitEvent], List[dict]]:
    """
    Convert DataFrame rows into structured ExitEvent Pydantic objects.

    Args:
        df: DataFrame with required ExitEvent fields

    Returns:
        Tuple of:
            - List of successfully created ExitEvent objects
            - List of validation error dictionaries (for debugging)

    Note:
        Rows that fail Pydantic validation are skipped and logged in errors.
    """
    events: List[ExitEvent] = []
    errors: List[dict] = []

    for idx, row in df.iterrows():
        try:
            event = ExitEvent(
                timestamp=row["timestamp"],
                exit_ip=str(row["exit_ip"]),
                port=int(row["port"]),
                request_size_bytes=int(row["request_size_bytes"]),
                session_duration_ms=int(row["session_duration_ms"]),
                burst_id=int(row["burst_id"]) if pd.notna(row.get("burst_id")) else None,
                burst_intensity_score=float(row.get("burst_intensity_score", 0.0)),
                consensus_validated=bool(row.get("is_valid_exit", False)),
            )
            events.append(event)
        except (ValidationError, ValueError, KeyError, TypeError) as e:
            errors.append({"row_index": idx, "error": str(e), "row_data": row.to_dict()})

    return events, errors


def save_processed_outputs(
    df: pd.DataFrame,
    events: List[ExitEvent],
    output_dir: Path,
    base_name: str = "processed_exit_events",
) -> dict:
    """
    Save processed DataFrame and exit-event objects to disk.

    Args:
        df: Processed DataFrame
        events: List of ExitEvent objects
        output_dir: Directory to save outputs
        base_name: Base name for output files (without extension)

    Returns:
        Dictionary with paths to saved files
    """
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    # Save DataFrame as CSV
    csv_path = output_dir / f"{base_name}.csv"
    df.to_csv(csv_path, index=False)

    # Save ExitEvent objects as JSON
    json_path = output_dir / f"{base_name}.json"
    events_dict = [event.model_dump(mode="json") for event in events]
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(events_dict, f, indent=2, default=str)

    return {
        "csv_path": str(csv_path),
        "json_path": str(json_path),
        "event_count": len(events),
        "row_count": len(df),
    }


def generate_synthetic_victim_logs(
    consensus_df: pd.DataFrame,
    output_path: Path,
    num_records: int = 1000,
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    burst_probability: float = 0.1,
) -> pd.DataFrame:
    """
    Generate realistic synthetic TOR exit traffic logs for testing/demo.

    Uses real exit IPs from consensus_df and simulates:
        - Time-based bursts (coordinated activity)
        - Normal vs attack-like traffic patterns
        - Multiple ports and session durations

    Args:
        consensus_df: TOR consensus DataFrame (must have 'is_exit' column)
        output_path: Path to save synthetic CSV
        num_records: Number of log entries to generate
        start_time: Start time for synthetic logs (default: now - 1 hour)
        end_time: End time for synthetic logs (default: now)
        burst_probability: Probability of generating a burst event (default: 0.1)

    Returns:
        DataFrame with synthetic victim logs

    Forensic relevance:
        Synthetic data allows testing the pipeline without real victim logs.
        Burst patterns simulate coordinated attacks or high-volume operations.
    """
    if start_time is None:
        start_time = datetime.now().replace(microsecond=0) - timedelta(hours=1)
    if end_time is None:
        end_time = datetime.now().replace(microsecond=0)

    # Extract exit node IPs from consensus
    # Note: For Phase 2, we'll generate synthetic IPs since consensus
    # doesn't include IPs directly. In production, this would use real IPs.
    exit_nodes = consensus_df[consensus_df.get("is_exit", False)]

    if len(exit_nodes) == 0:
        # Fallback: generate synthetic exit IPs
        exit_ips = [f"192.168.{random.randint(1,255)}.{random.randint(1,255)}" for _ in range(50)]
    else:
        # Use fingerprints as proxy for uniqueness, generate IPs
        exit_ips = [f"10.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}" for _ in range(min(50, len(exit_nodes)))]

    # Common ports for TOR exit traffic
    common_ports = [80, 443, 22, 21, 25, 53, 110, 143, 993, 995, 8080, 8443]

    records = []
    current_time = start_time
    time_span = (end_time - start_time).total_seconds()

    # Generate bursts
    num_bursts = int(num_records * burst_probability)
    burst_windows = []
    for _ in range(num_bursts):
        burst_start = start_time + timedelta(seconds=random.uniform(0, time_span * 0.8))
        burst_duration = timedelta(seconds=random.uniform(10, 300))
        burst_windows.append((burst_start, burst_start + burst_duration))

    burst_id_counter = 1
    in_burst = False
    burst_end = None

    for i in range(num_records):
        # Determine if we're in a burst
        if not in_burst and random.random() < burst_probability:
            # Start a new burst
            in_burst = True
            burst_id = burst_id_counter
            burst_id_counter += 1
            burst_start_time = start_time + timedelta(seconds=random.uniform(0, time_span * 0.8))
            burst_end = burst_start_time + timedelta(seconds=random.uniform(10, 300))
            current_time = burst_start_time
        elif in_burst and (burst_end is None or current_time >= burst_end):
            in_burst = False
            burst_id = None

        # Generate timestamp
        if in_burst:
            # Burst: rapid timestamps
            current_time += timedelta(seconds=random.uniform(0.1, 2.0))
        else:
            # Normal: slower timestamps
            current_time += timedelta(seconds=random.uniform(1.0, 60.0))

        if current_time > end_time:
            break

        # Select exit IP
        exit_ip = random.choice(exit_ips)

        # Generate port (biased towards common ports)
        if random.random() < 0.7:
            port = random.choice(common_ports)
        else:
            port = random.randint(1024, 65535)

        # Generate request size (bytes)
        if in_burst:
            # Burst: smaller, rapid requests
            request_size = random.randint(100, 5000)
        else:
            # Normal: varied sizes
            request_size = random.randint(500, 50000)

        # Generate session duration (ms)
        if in_burst:
            session_duration = random.randint(100, 2000)
        else:
            session_duration = random.randint(1000, 30000)

        records.append({
            "timestamp": current_time.isoformat(),
            "exit_ip": exit_ip,
            "port": port,
            "request_size_bytes": request_size,
            "session_duration_ms": session_duration,
        })

    df = pd.DataFrame(records)

    # Save to CSV
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(output_path, index=False)

    return df

