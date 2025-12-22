"""
PCAP Processing Pipeline (Phase 2.5).

This module processes PCAP files to extract network traffic metadata for correlation.

IMPORTANT:
----------
- This module does NOT decrypt TOR traffic
- It extracts metadata only (timing, volume, patterns)
- No packet payloads or content are analyzed
- All features are derived from packet headers and timing

Forensic relevance:
- Packet-level timing provides finer granularity than flow metadata
- Flow duration helps match sessions across observation points
- Packet count and directionality reveal traffic patterns
- Burst density signatures help identify coordinated activity
"""

from __future__ import annotations

import logging
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import List, Optional

import numpy as np
import pandas as pd
from scapy.all import IP, TCP, UDP, Raw, rdpcap, wrpcap
from scapy.packet import Packet

from backend.app.models.pcap_metadata import PcapMetadata

logger = logging.getLogger(__name__)


def extract_pcap_metadata(
    pcap_path: Path,
    suspect_id: str,
    flow_id_prefix: str = "FLOW",
) -> List[PcapMetadata]:
    """
    Extract metadata from a PCAP file.
    
    This function processes PCAP files and extracts timing, volume, and pattern
    features without analyzing packet payloads.
    
    Args:
        pcap_path: Path to PCAP file
        suspect_id: Suspect identifier associated with this PCAP
        flow_id_prefix: Prefix for flow identifiers
    
    Returns:
        List of PcapMetadata objects (one per flow)
    
    Note:
        This function does NOT decrypt or analyze packet content.
        Only metadata (headers, timing) is extracted.
    """
    if not pcap_path.exists():
        logger.warning(f"PCAP file not found: {pcap_path}")
        return []
    
    try:
        packets = rdpcap(str(pcap_path))
        logger.info(f"Loaded {len(packets)} packets from {pcap_path}")
    except Exception as e:
        logger.error(f"Error reading PCAP file {pcap_path}: {e}")
        return []
    
    if len(packets) == 0:
        return []
    
    # Group packets into flows (5-tuple: src_ip, dst_ip, src_port, dst_port, protocol)
    flows = _group_packets_into_flows(packets)
    logger.info(f"Identified {len(flows)} flows")
    
    # Extract metadata for each flow
    metadata_list = []
    for idx, (flow_key, flow_packets) in enumerate(flows.items()):
        flow_id = f"{flow_id_prefix}_{idx:04d}"
        metadata = _extract_flow_metadata(flow_packets, suspect_id, flow_id, flow_key)
        if metadata:
            metadata_list.append(metadata)
    
    return metadata_list


def _group_packets_into_flows(
    packets: List[Packet],
) -> dict:
    """
    Group packets into flows based on 5-tuple.
    
    Returns:
        Dictionary mapping flow_key -> list of packets
    """
    flows = {}
    
    for packet in packets:
        if not packet.haslayer(IP):
            continue
        
        ip_layer = packet[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        
        # Get ports and protocol
        src_port = None
        dst_port = None
        protocol = "UNKNOWN"
        
        if packet.haslayer(TCP):
            tcp_layer = packet[TCP]
            src_port = tcp_layer.sport
            dst_port = tcp_layer.dport
            protocol = "TCP"
        elif packet.haslayer(UDP):
            udp_layer = packet[UDP]
            src_port = udp_layer.sport
            dst_port = udp_layer.dport
            protocol = "UDP"
        
        # Create flow key (normalize direction)
        if src_port and dst_port:
            # Normalize: always use smaller port as "source" for flow identification
            if src_port > dst_port:
                flow_key = (dst_ip, src_ip, dst_port, src_port, protocol)
                is_reversed = True
            else:
                flow_key = (src_ip, dst_ip, src_port, dst_port, protocol)
                is_reversed = False
        else:
            flow_key = (src_ip, dst_ip, None, None, protocol)
            is_reversed = False
        
        if flow_key not in flows:
            flows[flow_key] = []
        
        flows[flow_key].append((packet, is_reversed))
    
    # Convert to list of packets (without direction flag)
    flows_clean = {}
    for flow_key, packet_list in flows.items():
        flows_clean[flow_key] = [pkt for pkt, _ in packet_list]
    
    return flows_clean


def _extract_flow_metadata(
    packets: List[Packet],
    suspect_id: str,
    flow_id: str,
    flow_key: tuple,
) -> Optional[PcapMetadata]:
    """
    Extract metadata from a single flow.
    
    Args:
        packets: List of packets in the flow
        suspect_id: Suspect identifier
        flow_id: Flow identifier
        flow_key: Flow key tuple (src_ip, dst_ip, src_port, dst_port, protocol)
    
    Returns:
        PcapMetadata object or None if extraction fails
    """
    if len(packets) == 0:
        return None
    
    # Extract timing information
    timestamps = [float(pkt.time) for pkt in packets]
    start_time = datetime.fromtimestamp(min(timestamps), tz=timezone.utc)
    end_time = datetime.fromtimestamp(max(timestamps), tz=timezone.utc)
    flow_duration_ms = int((end_time - start_time).total_seconds() * 1000)
    
    # Compute inter-arrival times
    if len(timestamps) > 1:
        interarrivals = np.diff(sorted(timestamps)) * 1000  # Convert to ms
        interarrival_mean = float(np.mean(interarrivals))
        interarrival_std = float(np.std(interarrivals)) if len(interarrivals) > 1 else 0.0
    else:
        interarrival_mean = 0.0
        interarrival_std = 0.0
    
    # Extract volume information
    total_packets = len(packets)
    total_bytes = sum(len(pkt) for pkt in packets)
    
    # Determine direction (simplified: assume first packet direction is "upload")
    # In real implementation, this would use flow state tracking
    packets_upload = 0
    packets_download = 0
    bytes_upload = 0
    bytes_download = 0
    
    src_ip, dst_ip, src_port, dst_port, protocol = flow_key
    
    for pkt in packets:
        if not pkt.haslayer(IP):
            continue
        
        ip_layer = pkt[IP]
        pkt_size = len(pkt)
        
        # Determine direction based on IP match
        if ip_layer.src == src_ip:
            packets_upload += 1
            bytes_upload += pkt_size
        else:
            packets_download += 1
            bytes_download += pkt_size
    
    # Compute directionality features
    total_bytes_both = bytes_upload + bytes_download
    if total_bytes_both > 0:
        upload_download_ratio = bytes_upload / total_bytes_both
    else:
        upload_download_ratio = 0.5  # Symmetric if no data
    
    # Directionality score: 0 = symmetric, 1 = highly asymmetric
    directionality_score = abs(upload_download_ratio - 0.5) * 2.0
    
    # Detect bursts (simplified: packets within 100ms window)
    burst_count, burst_density, burst_intensity_max = _detect_bursts(timestamps, total_packets)
    
    return PcapMetadata(
        timestamp=start_time,
        suspect_id=suspect_id,
        flow_id=flow_id,
        flow_duration_ms=flow_duration_ms,
        packet_interarrival_mean_ms=interarrival_mean,
        packet_interarrival_std_ms=interarrival_std,
        total_packets=total_packets,
        total_bytes=total_bytes,
        packets_upload=packets_upload,
        packets_download=packets_download,
        bytes_upload=bytes_upload,
        bytes_download=bytes_download,
        upload_download_ratio=upload_download_ratio,
        directionality_score=directionality_score,
        burst_count=burst_count,
        burst_density=burst_density,
        burst_intensity_max=burst_intensity_max,
        source_ip=str(src_ip) if src_ip else None,
        destination_ip=str(dst_ip) if dst_ip else None,
        source_port=src_port,
        destination_port=dst_port,
        protocol=protocol,
    )


def _detect_bursts(
    timestamps: List[float],
    total_packets: int,
    burst_window_ms: float = 100.0,
) -> tuple[int, float, float]:
    """
    Detect traffic bursts in packet timestamps.
    
    Args:
        timestamps: List of packet timestamps
        total_packets: Total number of packets
        burst_window_ms: Time window for burst detection (milliseconds)
    
    Returns:
        Tuple of (burst_count, burst_density, max_burst_intensity)
    """
    if len(timestamps) < 2:
        return 0, 0.0, 0.0
    
    sorted_times = sorted(timestamps)
    burst_windows = []
    current_burst = [sorted_times[0]]
    
    for i in range(1, len(sorted_times)):
        time_diff = (sorted_times[i] - sorted_times[i-1]) * 1000  # Convert to ms
        
        if time_diff <= burst_window_ms:
            current_burst.append(sorted_times[i])
        else:
            if len(current_burst) >= 3:  # Minimum 3 packets for a burst
                burst_windows.append(current_burst)
            current_burst = [sorted_times[i]]
    
    # Add final burst if exists
    if len(current_burst) >= 3:
        burst_windows.append(current_burst)
    
    burst_count = len(burst_windows)
    
    # Compute burst density (packets per second, normalized)
    if len(sorted_times) > 1:
        total_duration = (sorted_times[-1] - sorted_times[0])
        if total_duration > 0:
            packets_per_second = total_packets / total_duration
            # Normalize: assume max 1000 packets/sec = 1.0
            burst_density = min(1.0, packets_per_second / 1000.0)
        else:
            burst_density = 1.0
    else:
        burst_density = 0.0
    
    # Compute max burst intensity
    if burst_windows:
        max_burst_size = max(len(burst) for burst in burst_windows)
        # Normalize: assume max 50 packets in burst = 1.0
        burst_intensity_max = min(1.0, max_burst_size / 50.0)
    else:
        burst_intensity_max = 0.0
    
    return burst_count, burst_density, burst_intensity_max


def generate_synthetic_pcap(
    output_path: Path,
    num_flows: int = 5,
    packets_per_flow: int = 50,
    start_time: Optional[datetime] = None,
    suspect_id: str = "SUSPECT_0001",
) -> Path:
    """
    Generate a synthetic PCAP file for testing/demo.
    
    This function creates realistic-looking network traffic patterns that
    simulate TOR-like behavior without actual TOR traffic.
    
    Args:
        output_path: Path where PCAP file will be saved
        num_flows: Number of flows to generate
        packets_per_flow: Average packets per flow
        start_time: Start timestamp (default: now)
        suspect_id: Suspect identifier
    
    Returns:
        Path to generated PCAP file
    
    Note:
        This is for testing/demo purposes only.
        Real PCAPs would come from network monitoring infrastructure.
    """
    if start_time is None:
        start_time = datetime.now(timezone.utc)
    
    output_path.parent.mkdir(parents=True, exist_ok=True)
    
    packets = []
    base_timestamp = start_time.timestamp()
    
    # Generate flows
    for flow_idx in range(num_flows):
        # Random source/destination IPs (private IPs for demo)
        src_ip = f"192.168.1.{random.randint(1, 254)}"
        dst_ip = f"10.0.0.{random.randint(1, 254)}"
        src_port = random.randint(1024, 65535)
        dst_port = random.randint(80, 443)
        
        # Flow duration (1-30 seconds)
        flow_duration = random.uniform(1.0, 30.0)
        num_packets = int(packets_per_flow * random.uniform(0.5, 1.5))
        
        # Generate packets with burst patterns
        packet_times = []
        current_time = base_timestamp + flow_idx * 10  # Stagger flows
        
        for pkt_idx in range(num_packets):
            # Add some randomness to inter-arrival times
            if pkt_idx == 0:
                interarrival = 0.0
            else:
                # Simulate burst patterns: sometimes very short intervals
                if random.random() < 0.3:  # 30% chance of burst
                    interarrival = random.uniform(0.001, 0.01)  # 1-10ms
                else:
                    interarrival = random.uniform(0.1, 1.0)  # 100ms-1s
            
            current_time += interarrival
            packet_times.append(current_time)
        
        # Create packets
        for pkt_time in packet_times:
            # Alternate direction
            if random.random() < 0.5:
                pkt = IP(src=src_ip, dst=dst_ip) / TCP(sport=src_port, dport=dst_port)
            else:
                pkt = IP(src=dst_ip, dst=src_ip) / TCP(sport=dst_port, dport=src_port)
            
            # Add some payload (random size)
            payload_size = random.randint(64, 1500)
            pkt = pkt / Raw(b"X" * payload_size)
            
            # Set timestamp
            pkt.time = pkt_time
            packets.append(pkt)
    
    # Sort packets by timestamp
    packets.sort(key=lambda p: p.time)
    
    # Write PCAP file
    wrpcap(str(output_path), packets)
    logger.info(f"Generated synthetic PCAP: {output_path} ({len(packets)} packets)")
    
    return output_path

