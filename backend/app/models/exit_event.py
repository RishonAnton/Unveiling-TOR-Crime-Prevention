"""
Pydantic model for structured exit-event objects.

Each ExitEvent represents a single observation of TOR exit-node activity
from victim-side network logs. These objects are used downstream for
correlation analysis and ML feature engineering.
"""

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field, field_validator


class ExitEvent(BaseModel):
    """
    Structured representation of a TOR exit-node evidence event.

    Fields:
        timestamp: UTC datetime when the exit activity was observed
        exit_ip: IP address of the TOR exit node (validated against consensus)
        port: Destination port number
        request_size_bytes: Size of the request in bytes
        session_duration_ms: Duration of the session in milliseconds
        burst_id: Optional identifier for traffic burst grouping
        burst_intensity_score: Score indicating intensity of the burst (0-1)
        consensus_validated: Boolean indicating if exit_ip was found in TOR consensus

    Forensic relevance:
        - Timestamps enable timeline correlation with TOR consensus validity windows
        - Exit IP validation ensures we only analyze legitimate TOR exit nodes
        - Burst detection helps identify coordinated or attack-like traffic patterns
        - Session duration and request size are features for ML correlation models
    """

    timestamp: datetime = Field(
        ...,
        description="UTC datetime when exit activity was observed (normalized to nearest second)",
    )
    exit_ip: str = Field(
        ...,
        description="IP address of the TOR exit node (IPv4 or IPv6)",
    )
    port: int = Field(
        ...,
        ge=1,
        le=65535,
        description="Destination port number (1-65535)",
    )
    request_size_bytes: int = Field(
        ...,
        ge=0,
        description="Size of the request in bytes (non-negative)",
    )
    session_duration_ms: int = Field(
        ...,
        ge=0,
        description="Duration of the session in milliseconds (non-negative)",
    )
    burst_id: Optional[int] = Field(
        None,
        description="Optional identifier for traffic burst grouping (None if not part of a burst)",
    )
    burst_intensity_score: float = Field(
        0.0,
        ge=0.0,
        le=1.0,
        description="Score indicating intensity of the burst (0=normal, 1=very intense)",
    )
    consensus_validated: bool = Field(
        ...,
        description="True if exit_ip was found in TOR consensus as a valid exit node",
    )

    @field_validator("exit_ip")
    @classmethod
    def validate_ip(cls, v: str) -> str:
        """Validate that exit_ip is a valid IPv4 or IPv6 address."""
        import ipaddress

        try:
            ipaddress.ip_address(v)
        except ValueError:
            raise ValueError(f"Invalid IP address format: {v}")
        return v

    class Config:
        """Pydantic configuration."""

        json_encoders = {
            datetime: lambda v: v.isoformat(),
        }

