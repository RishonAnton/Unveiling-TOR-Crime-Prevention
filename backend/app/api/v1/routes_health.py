from fastapi import APIRouter

router = APIRouter(tags=["health"])


@router.get("/health", summary="Health check")
async def health_check() -> dict:
    """
    Lightweight health endpoint for ops + demo.

    Returns:
        Simple JSON confirming that the API is up.
    """
    return {"status": "ok", "service": "tor-forensics-api"}


