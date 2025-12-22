"""
TOR consensus engine & consensus data collection.

Responsibilities (Prompt 1):
- Automatically download the latest TOR consensus document
- Parse per-relay attributes:
  - Relay fingerprint (identity digest)
  - Nickname
  - Flags (Exit, Guard, Stable, Running, etc.)
  - Bandwidth weights
  - Validity timestamps (valid-after, fresh-until, valid-until)
- Convert raw consensus text into a structured Pandas DataFrame
- Store cleaned output as CSV and JSON

Feature engineering (per node):
- Node role encoding (Entry / Middle / Exit)
- Approximate selection probability (bandwidth-weighted)
- Stability score (from flags + bandwidth)

Note: This is a **forensic decision-support** feature extractor. It does
not attempt to deanonymize users or decrypt traffic.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Tuple

import pandas as pd
import requests

TOR_CONSENSUS_INDEX_URL = (
    "https://collector.torproject.org/recent/relay-descriptors/consensuses/"
)


def _find_latest_consensus_url(index_url: str = TOR_CONSENSUS_INDEX_URL) -> str:
    """
    Scrape the Tor Project consensus index and return the most recent file URL.

    The index is a simple HTML directory listing where each consensus file
    name embeds its timestamp, e.g. `2025-12-22-14-00-00-consensus`. Newer
    files sort last lexicographically, so we take the max name.
    """
    resp = requests.get(index_url, timeout=30)
    resp.raise_for_status()

    # Extract all href values that end with "-consensus"
    candidates = re.findall(r'href="([^"]+-consensus)"', resp.text)
    if not candidates:
        raise RuntimeError("No consensus files found on Tor collector index page.")

    latest_name = max(candidates)  # lexicographic max == newest timestamp
    return index_url.rstrip("/") + "/" + latest_name


def _download_consensus(url: str) -> str:
    """
    Download the raw consensus text from a given URL.

    Returns the consensus as a single string.
    """
    resp = requests.get(url, timeout=60)
    resp.raise_for_status()
    return resp.text


def _parse_header_validity(consensus_lines: List[str]) -> Dict[str, str]:
    """
    Extract global validity timestamps from the consensus header.

    These apply to **all relays** in the document and are attached as
    columns in the resulting DataFrame for easy time filtering.
    """
    validity: Dict[str, str] = {
        "valid_after": "",
        "fresh_until": "",
        "valid_until": "",
    }

    for line in consensus_lines:
        if line.startswith("valid-after "):
            # Example: valid-after 2025-12-22 14:00:00
            validity["valid_after"] = line.split(" ", 1)[1].strip()
        elif line.startswith("fresh-until "):
            validity["fresh_until"] = line.split(" ", 1)[1].strip()
        elif line.startswith("valid-until "):
            validity["valid_until"] = line.split(" ", 1)[1].strip()
        # Stop once we reach the first router line to keep this cheap.
        elif line.startswith("r "):
            break

    return validity


def _parse_relays(consensus_lines: List[str]) -> List[Dict[str, Any]]:
    """
    Parse per-relay information from the consensus text.

    Each relay is represented by a block starting with an `r` line, followed
    by one or more lines, including:
    - `s` line: whitespace-separated relay flags (Exit, Guard, Stable, Running, …)
    - `w` line: bandwidth weights, e.g. `w Bandwidth=100000`

    We extract the **nickname**, **fingerprint (identity digest)**, flags,
    and **bandwidth**, plus engineered fields defined later.
    """
    relays: List[Dict[str, Any]] = []

    i = 0
    n = len(consensus_lines)
    while i < n:
        line = consensus_lines[i]
        if not line.startswith("r "):
            i += 1
            continue

        # Example r line format:
        # r nickname fingerprint digest_orport published ip orport dirport
        # r lisdex AAAEr... 1Woc... 2025-12-22 11:00:03 152.53.144.50 8443 0
        # Format: r <nickname> <fingerprint> <digest_orport> <published> <ip> <orport> <dirport>
        # where <published> is "YYYY-MM-DD HH:MM:SS" (two space-separated parts)
        parts = line.split()
        if len(parts) < 8:  # Need at least 8 parts: r, nickname, fingerprint, digest_orport, date, time, ip, orport
            i += 1
            continue

        nickname = parts[1]
        fingerprint = parts[2]  # Identity fingerprint (base64-encoded)
        # IP address is in parts[6] (after: r, nickname, fingerprint, digest_orport, date, time)
        ip_address = parts[6] if len(parts) > 6 else None
        # Port is in parts[7] (orport)
        orport = int(parts[7]) if len(parts) > 7 and parts[7].isdigit() else None
        
        # Validate IP address format (basic check)
        if ip_address:
            # Remove any trailing characters that might not be part of the IP
            ip_address = ip_address.strip()
            # Basic validation: should contain dots for IPv4 or colons for IPv6
            if not ('.' in ip_address or ':' in ip_address):
                ip_address = None

        flags: List[str] = []
        bandwidth: int | None = None

        # Scan following lines until the next router (`r`) or header end.
        j = i + 1
        while j < n and not consensus_lines[j].startswith("r "):
            l = consensus_lines[j]
            if l.startswith("s "):
                # Flags are space-separated, e.g. "s Fast Guard Running Stable Valid"
                flags = l.split()[1:]
            elif l.startswith("w "):
                # Bandwidth line: "w Bandwidth=100000"
                m = re.search(r"Bandwidth=(\d+)", l)
                if m:
                    bandwidth = int(m.group(1))
            j += 1

        relays.append(
            {
                "nickname": nickname,
                # Relay fingerprint / identity digest (base64). This uniquely
                # identifies the relay in the consensus.
                "fingerprint": fingerprint,
                # IP address extracted from r line (parts[6])
                "ip_address": ip_address if ip_address else "",
                # ORPort (onion routing port) extracted from r line (parts[7])
                "orport": orport if orport else None,
                "flags": " ".join(flags),
                "bandwidth": bandwidth if bandwidth is not None else 0,
            }
        )

        i = j

    return relays


def _engineer_features(df: pd.DataFrame) -> pd.DataFrame:
    """
    Add engineered features:

    - `is_exit`, `is_guard`, `is_stable`:
        Boolean indicators derived from the relay's consensus flags.
    - `role`:
        High-level node role encoding:
        - 'exit'  → relay has Exit flag
        - 'entry' → relay has Guard but not Exit
        - 'middle' → all others (non-exit, non-guard)
      This is useful when later building path-based models.
    - `selection_prob`:
        Approximate selection probability based on **relative bandwidth**:
        p_i ≈ bw_i / sum_j(bw_j).
        This is not a full Tor path selection model, but a reasonable proxy.
    - `stability_score`:
        Heuristic score in [0,1] combining flags and bandwidth magnitude:
        - +0.5 if Stable flag present
        - +0.3 if Running flag present
        - +0.2 scaled component from log-bandwidth
    """
    flags_series = df["flags"].fillna("")

    df["is_exit"] = flags_series.str.contains(r"\bExit\b")
    df["is_guard"] = flags_series.str.contains(r"\bGuard\b")
    df["is_stable"] = flags_series.str.contains(r"\bStable\b")
    df["is_running"] = flags_series.str.contains(r"\bRunning\b")

    def _role(row: pd.Series) -> str:
        if row["is_exit"]:
            return "exit"
        if row["is_guard"]:
            return "entry"
        return "middle"

    df["role"] = df.apply(_role, axis=1)

    # Approximate selection probability using bandwidth weights
    total_bw = float(df["bandwidth"].sum() or 1.0)
    df["selection_prob"] = df["bandwidth"] / total_bw

    # Stability score combines flags + log-scaled bandwidth
    bw = df["bandwidth"].clip(lower=1).astype(float)

    # Simple log scaling to [0,1] using natural log and a rough max scale.
    # Note: using numpy via pandas for convenience.
    import numpy as _np  # local import to keep top-level deps explicit

    bw_component = (bw.apply(lambda x: min(1.0, (_np.log(x) / _np.log(1e6)))) * 0.2)

    base = 0.0
    base += df["is_stable"].astype(float) * 0.5
    base += df["is_running"].astype(float) * 0.3
    df["stability_score"] = (base + bw_component).clip(upper=1.0)

    return df


def collect_latest_consensus(
    output_dir: Path,
) -> Tuple[pd.DataFrame, Dict[str, Any]]:
    """
    End-to-end TOR consensus collection and feature extraction.

    Steps:
    1. Discover latest consensus file on the Tor Project collector.
    2. Download and parse relay entries into a Pandas DataFrame.
    3. Attach global validity timestamps.
    4. Engineer node-role and stability features.
    5. Persist the result as CSV and JSON for reproducibility.

    Returns:
        (df, meta) where:
        - df: Pandas DataFrame with one row per relay
        - meta: dictionary describing file source and on-disk outputs
    """
    output_dir.mkdir(parents=True, exist_ok=True)

    latest_url = _find_latest_consensus_url()
    raw_text = _download_consensus(latest_url)
    lines = [l.strip() for l in raw_text.splitlines() if l.strip()]

    validity = _parse_header_validity(lines)
    relays = _parse_relays(lines)

    df = pd.DataFrame(relays)
    for key, value in validity.items():
        # These columns make it easy to align consensus snapshots with
        # suspect-side timelines.
        df[key] = value

    df = _engineer_features(df)

    # Derive a filesystem-friendly snapshot label from valid-after.
    snapshot_label = validity.get("valid_after", "unknown").replace(" ", "_").replace(
        ":", "-"
    )
    csv_path = output_dir / f"tor_consensus_{snapshot_label}.csv"
    json_path = output_dir / f"tor_consensus_{snapshot_label}.json"

    df.to_csv(csv_path, index=False)
    df.to_json(json_path, orient="records", lines=False)

    meta: Dict[str, Any] = {
        "source_url": latest_url,
        "row_count": int(len(df)),
        "csv_path": str(csv_path),
        "json_path": str(json_path),
        "valid_after": validity.get("valid_after"),
        "fresh_until": validity.get("fresh_until"),
        "valid_until": validity.get("valid_until"),
    }

    return df, meta


def build_tor_graph() -> Dict[str, Any]:
    """
    Backwards-compatible wrapper for the original `build_tor_graph` stub.

    For now, this simply collects the latest consensus and returns metadata.
    In a later phase, this function will also construct a NetworkX graph
    from the consensus DataFrame and expose a graph reference.
    """
    df, meta = collect_latest_consensus(output_dir=Path("data/tor_consensus"))

    return {
        "node_count": int(len(df)),
        "edge_count": 0,  # Edges will be populated once the graph construction is added.
        "graph_ref": "tor-graph-from-consensus-pending",
        "consensus_meta": meta,
        "notes": (
            "Consensus data collected and features engineered. "
            "NetworkX graph construction to be implemented."
        ),
    }



