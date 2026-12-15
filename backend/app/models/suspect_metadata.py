"""
Pydantic model for suspect-side traffic metadata.

IMPORTANT LEGAL/ETHICAL NOTE:
This model represents metadata observations, NOT identification.
Correlation increases confidence; it does not prove identity.
Final attribution is performed only by ML models and human investigators.
"""

from datetime import datetime
from typing import List, Optional

from pydantic import BaseModel, Field

#suspect
class SuspectMetadata(BaseModel):
    """
    Structured representation of suspect-side traffic metadata.

    This model captures observations from suspect-side monitoring infrastructure.
    It does NOT identify individuals or prove attribution.

    Fields:
        suspect_id: Unique identifier for the suspect observation (NOT a person ID)
        timestamp: UTC datetime when the traffic was observed
        bytes_sent: Total bytes sent in this session
        bytes_received: Total bytes received in this session
        session_duration: Duration of the session in milliseconds
        observed_guard_nodes: Optional list of guard node fingerprints observed
        burst_pattern_signature: Optional signature describing burst patterns

    Forensic relevance:
        - Timestamps enable time-based correlation with exit-side events
        - Traffic volumes enable volume-based correlation
        - Guard node observations enable topology-based correlation
        - Burst patterns enable behavioral correlation
    """

    suspect_id: str = Field(
        ...,
        description="Unique identifier for this suspect observation (NOT a person identifier)",
    )
    timestamp: datetime = Field(
        ...,
        description="UTC datetime when suspect-side traffic was observed",
    )
    bytes_sent: int = Field(
        ...,
        ge=0,
        description="Total bytes sent in this session (non-negative)",
    )
    bytes_received: int = Field(
        ...,
        ge=0,
        description="Total bytes received in this session (non-negative)",
    )
    session_duration: int = Field(
        ...,
        ge=0,
        description="Duration of the session in milliseconds (non-negative)",
    )
    observed_guard_nodes: Optional[List[str]] = Field(
        None,
        description="Optional list of guard node fingerprints observed (from consensus)",
    )
    burst_pattern_signature: Optional[str] = Field(
        None,
        description="Optional signature describing burst patterns (e.g., 'high_freq', 'low_freq', 'irregular')",
    )

    class Config:
        """Pydantic configuration."""

        json_encoders = {
            datetime: lambda v: v.isoformat(),
        }

