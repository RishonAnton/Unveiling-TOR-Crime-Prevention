"""
PCAP Metadata Model.

This module defines structured data models for PCAP-derived network traffic metadata.

Forensic relevance:
- Packet-level timing provides finer granularity than flow-level metadata
- Flow duration helps match sessions across different observation points
- Packet count and directionality reveal traffic patterns
- Burst density signatures help identify coordinated activity
"""

from __future__ import annotations

from datetime import datetime
from typing import List, Optional

from pydantic import BaseModel, Field

#PcapMetadata
class PcapMetadata(BaseModel):
    """
    Structured metadata extracted from PCAP files.
    
    This model represents network traffic characteristics derived from packet
    capture analysis. It does NOT contain packet payloads or decrypted content.
    
    Forensic use:
    - Correlate suspect-side PCAP traffic with exit-side events
    - Match traffic patterns without decrypting TOR traffic
    - Identify timing signatures and burst patterns
    """
    
    # Timestamp and identification
    timestamp: datetime = Field(..., description="Start timestamp of the flow/session (UTC)")
    suspect_id: str = Field(..., description="Suspect identifier this PCAP is associated with")
    flow_id: str = Field(..., description="Unique flow identifier within the PCAP")
    
    # Timing features
    flow_duration_ms: int = Field(..., ge=0, description="Total flow duration in milliseconds")
    packet_interarrival_mean_ms: float = Field(..., ge=0, description="Mean inter-arrival time between packets (ms)")
    packet_interarrival_std_ms: float = Field(..., ge=0, description="Standard deviation of inter-arrival times (ms)")
    
    # Volume features
    total_packets: int = Field(..., ge=0, description="Total number of packets in flow")
    total_bytes: int = Field(..., ge=0, description="Total bytes transferred (both directions)")
    packets_upload: int = Field(..., ge=0, description="Number of packets in upload direction")
    packets_download: int = Field(..., ge=0, description="Number of packets in download direction")
    bytes_upload: int = Field(..., ge=0, description="Bytes in upload direction")
    bytes_download: int = Field(..., ge=0, description="Bytes in download direction")
    
    # Directionality features
    upload_download_ratio: float = Field(..., ge=0.0, le=1.0, description="Upload/(Upload+Download) ratio [0,1]")
    directionality_score: float = Field(..., ge=0.0, le=1.0, description="Directionality pattern score (0=symmetric, 1=asymmetric)")
    
    # Burst features
    burst_count: int = Field(..., ge=0, description="Number of detected traffic bursts")
    burst_density: float = Field(..., ge=0.0, le=1.0, description="Burst density score (packets per second normalized)")
    burst_intensity_max: float = Field(..., ge=0.0, le=1.0, description="Maximum burst intensity [0,1]")
    
    # Network metadata (non-identifying)
    source_ip: Optional[str] = Field(None, description="Source IP (may be None for privacy)")
    destination_ip: Optional[str] = Field(None, description="Destination IP (may be None for privacy)")
    source_port: Optional[int] = Field(None, ge=1, le=65535, description="Source port")
    destination_port: Optional[int] = Field(None, ge=1, le=65535, description="Destination port")
    protocol: str = Field("TCP", description="Protocol (TCP/UDP)")
    
    class Config:
        json_encoders = {
            datetime: lambda v: v.isoformat(),
        }

