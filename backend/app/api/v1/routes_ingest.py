from fastapi import APIRouter, File, UploadFile

from ...models import schemas

router = APIRouter(prefix="/ingest", tags=["ingest"])

# route Identification
@router.post(
    "/pcap",
    summary="Upload PCAP for suspect-side network metadata",
    response_model=schemas.IngestResponse,
)
async def upload_pcap(file: UploadFile = File(...)):
    """
    Accept a PCAP file from investigators for offline parsing.

    This endpoint:
    - Stores the raw file for reproducibility
    - Triggers a background ingestion/parsing pipeline (placeholder for now)
    - Returns an ingest identifier for follow-up analysis
    """
    # TODO: wire to forensics ingestion pipeline
    ingest_id = "pcap-demo-123"
    return schemas.IngestResponse(ingest_id=ingest_id, source_type="pcap")


@router.post(
    "/metadata",
    summary="Upload CSV/JSON metadata (safe demo path)",
    response_model=schemas.IngestResponse,
)
async def upload_metadata(file: UploadFile = File(...)):
    """
    Accept CSV/JSON suspect-side metadata for demo environments.

    This can include:
    - Extracted flow summaries
    - Timing observations
    - Exit-side metadata (e.g., IPs, ports, timestamps)
    """
    ingest_id = "metadata-demo-123"
    return schemas.IngestResponse(ingest_id=ingest_id, source_type="metadata")


