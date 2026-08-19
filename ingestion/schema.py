from datetime import datetime, timezone
from typing import Literal, Optional
from pydantic import BaseModel, Field


class TriageResult(BaseModel):
    """
    Mandatory result schema returned by LLM triage calls.
    verdict_source MUST be specified explicitly ('llm' or 'fallback').
    """
    verdict: str = Field(
        ..., description="Triage verdict, e.g. 'benign' or 'malicious'"
    )
    severity: str = Field(
        ..., description="Severity rating, e.g. 'low', 'medium', 'high', 'critical'"
    )
    confidence: float = Field(
        ..., description="Confidence score between 0.0 and 1.0"
    )
    reasoning: str = Field(
        ..., description="Explanation of why this verdict was reached"
    )
    verdict_source: Literal["llm", "fallback"] = Field(
        ...,
        description="Must be explicitly 'llm' or 'fallback'. No default value.",
    )
    system_fingerprint: Optional[str] = Field(
        default=None,
        description="System fingerprint returned by the LLM backend response",
    )
    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(),
        description="ISO format timestamp generated at call time",
    )


class Alert(BaseModel):
    """
    Canonical Alert schema stub representing a network flow alert (22 fields, CICIDS2017 format).
    """
    alert_id: str = Field(..., description="Unique alert identifier")
    timestamp: str = Field(..., description="ISO format timestamp of alert occurrence")
    source_ip: str = Field(..., description="Source IP address")
    destination_ip: str = Field(..., description="Destination IP address")
    source_port: int = Field(..., description="Source port number")
    destination_port: int = Field(..., description="Destination port number")
    protocol: str = Field(..., description="Transport protocol (e.g. TCP, UDP)")
    flow_duration: float = Field(..., description="Flow duration in microseconds")
    total_fwd_packets: int = Field(..., description="Total forward packets")
    total_bwd_packets: int = Field(..., description="Total backward packets")
    total_length_of_fwd_packets: float = Field(..., description="Total size of forward packets in bytes")
    total_length_of_bwd_packets: float = Field(..., description="Total size of backward packets in bytes")
    fwd_packet_length_max: float = Field(..., description="Maximum forward packet length")
    fwd_packet_length_min: float = Field(..., description="Minimum forward packet length")
    fwd_packet_length_mean: float = Field(..., description="Mean forward packet length")
    bwd_packet_length_max: float = Field(..., description="Maximum backward packet length")
    bwd_packet_length_min: float = Field(..., description="Minimum backward packet length")
    bwd_packet_length_mean: float = Field(..., description="Mean backward packet length")
    flow_bytes_per_sec: float = Field(..., description="Flow throughput in bytes per second")
    flow_packets_per_sec: float = Field(..., description="Flow throughput in packets per second")
    flow_iat_mean: float = Field(..., description="Mean inter-arrival time across the flow")
    label: str = Field(default="BENIGN", description="Ground truth or alert classification label")
    synthetic_fields: list[str] = Field(
        default=["source_ip", "destination_ip", "source_port", "protocol"],
        description="Explicit list of synthetic fields generated due to raw CSV omissions",
    )
