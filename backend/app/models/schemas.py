from typing import List

from pydantic import BaseModel, Field


class IngestResponse(BaseModel):
    """Response returned after a successful data ingest."""

    ingest_id: str = Field(..., description="Identifier for the ingest session")
    source_type: str = Field(..., description="Type of source: pcap | metadata")


class AnalysisRequest(BaseModel):
    """Request to run the forensic correlation + ML pipeline."""

    ingest_id: str = Field(..., description="Previously returned ingest identifier")


class CandidatePath(BaseModel):
    """Single candidate origin path through the TOR network."""

    path: List[str] = Field(
        ...,
        description=(
            "Ordered list of nodes from suspect-side origin towards exit node. "
            "Purely a model hypothesis, not ground truth."
        ),
    )
    confidence: float = Field(
        ...,
        ge=0.0,
        le=1.0,
        description=(
            "Model confidence score in [0,1]. "
            "For decision support only, NOT probabilistic attribution."
        ),
    )
    rationale: str = Field(
        ...,
        description="Human-readable explanation of why this path was suggested.",
    )


class AnalysisResponse(BaseModel):
    """Top-level response for an analysis run."""

    ingest_id: str
    status: str = Field(..., description="Pipeline status: pending | running | completed")
    candidate_paths: List[CandidatePath]


