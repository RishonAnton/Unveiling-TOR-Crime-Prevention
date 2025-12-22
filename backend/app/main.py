from fastapi import FastAPI

from .api.v1 import routes_health, routes_ingest, routes_analysis


def create_app() -> FastAPI:
    """
    Create and configure the FastAPI application.

    This app powers the forensic decision-support backend:
    - Ingests suspect-side metadata (PCAP/logs, CSV/JSON)
    - Collects and caches TOR consensus data
    - Orchestrates correlation + ML confidence pipeline
    - Exposes explainable results for the Streamlit dashboard
    """
    app = FastAPI(
        title="TOR Forensic Decision-Support API",
        description=(
            "Hackathon prototype for legally/ethically constrained TOR "
            "deanonymization decision support. "
            "Does NOT decrypt TOR traffic."
        ),
        version="0.1.0",
    )

    # Core routes
    app.include_router(routes_health.router, prefix="/api/v1")
    app.include_router(routes_ingest.router, prefix="/api/v1")
    app.include_router(routes_analysis.router, prefix="/api/v1")

    return app


app = create_app()


