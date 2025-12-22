"""
Ingestion pipeline:
- Accepts PCAP / CSV / JSON inputs
- Extracts flow-level metadata suitable for TOR correlation
- Persists normalized data for downstream stages

This is intentionally a placeholder with clear extension points for the hackathon.
"""

from pathlib import Path
from typing import Any, Dict


def run_ingestion(raw_path: Path, source_type: str) -> Dict[str, Any]:
    """
    Run the ingestion stage.

    Args:
        raw_path: Location of the uploaded artifact.
        source_type: 'pcap' or 'metadata'.

    Returns:
        Dictionary with high-level stats and a normalized dataset locator.
    """
    # TODO: Implement PCAP parsing via Scapy and CSV/JSON normalization via pandas
    return {
        "normalized_path": str(raw_path),
        "source_type": source_type,
        "record_count": 0,
        "notes": "Ingestion pipeline not yet implemented – this is a stub.",
    }


