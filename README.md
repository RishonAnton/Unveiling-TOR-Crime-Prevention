# TOR Forensic Decision-Support (HACKATHON PROTOTYPE)

This repository contains a **forensic decision-support system** designed for **law enforcement and analysts** working with **TOR-related investigations**.

> [!IMPORTANT]
> This system **does NOT decrypt TOR traffic**. It provides **decision support only**, not attribution proof.

## Key Features
* **Automated Data Collection:
** Scrapes TOR consensus data automatically.
* **Topology Correlation::** Correlates exit-node metadata with the TOR network graph.
* **Data Integration:** Supports suspect-side metadata (PCAP, CSV, JSON).
* **ML Analysis:** Uses machine learning to generate confidence-ranked suspect origin paths.
* **Visualization:** Interactive dashboards for TOR paths and timelines.

---

## Tech Stack

### Backend
* **FastAPI:** API framework and OpenAPI documentation.
* **Pandas & NumPy:** Data manipulation and feature engineering.
* **NetworkX:** TOR graph modeling.
* **Scapy:** PCAP file parsing.
* **Requests / aiohttp:** Asynchronous consensus scraping.

### Frontend & Visualization
* **Streamlit:** Rapidly deployed hackathon dashboard.
* **PyVis / Plotly:** Dynamic graph and timeline visualizations.

---

####-- Project Structure

```text
backend/
├── app/
│   ├── main.py                # FastAPI application entry point
│   ├── api/v1/                # API Route handlers (ingest, analysis)
│   ├── models/                # Pydantic schemas
│   └── pipelines/             # Core logic (consensus, correlation, ML)
├── frontend/
│   └── streamlit_app.py       # Dashboard UI
├── requirements.txt           # Dependencies
└── README.md                  # Project documentation
