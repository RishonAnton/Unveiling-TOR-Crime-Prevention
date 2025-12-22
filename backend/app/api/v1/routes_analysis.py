from fastapi import APIRouter

from ...models import schemas

router = APIRouter(prefix="/analysis", tags=["analysis"])


@router.post(
    "/run",
    summary="Run full correlation + ML confidence pipeline",
    response_model=schemas.AnalysisResponse,
)
async def run_analysis(request: schemas.AnalysisRequest):
    """
    Trigger the end-to-end forensic pipeline for a given ingest.

    Placeholder implementation:
    - Mocks TOR consensus + correlation + ML layers
    - Returns a synthetic but explainable response for demo purposes
    """
    # TODO: integrate real pipelines when implemented
    mock_path = ["suspect_client", "guard_A", "middle_X", "exit_1"]
    mock_confidence = 0.72

    return schemas.AnalysisResponse(
        ingest_id=request.ingest_id,
        status="completed",
        candidate_paths=[
            schemas.CandidatePath(
                path=mock_path,
                confidence=mock_confidence,
                rationale="Mocked pipeline output for demo. No real deanonymization performed.",
            )
        ],
    )


