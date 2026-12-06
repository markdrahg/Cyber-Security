# Nmap AI Recon Pipeline

A Python-based automated reconnaissance tool that orchestrates Nmap, enriches findings with real CVE data from the NVD API, and uses a local open-weight LLM to generate human-readable vulnerability reports.

## Features
- **Automated Scanning:** Runs Nmap via WSL against a target.
- **XML Parsing:** Extracts open ports, services, and versions.
- **RAG (Retrieval-Augmented Generation):** Queries the NVD (National Vulnerability Database) API for ground-truth CVEs.
- **AI Analysis:** Uses a local LLM (e.g., Cyber-Ornith) to analyze the findings and suggest next steps.
- **Automated Reporting:** Generates machine-readable JSON and a styled HTML report.

## Prerequisites
1. **Python 3.10+**
2. **WSL (Ubuntu)** with `nmap` installed (`sudo apt install nmap`).
3. **Ollama** running locally with an open-weight model (e.g., `cyber-ornith`).

## Installation
1. Clone the repo and navigate to the tools folder.
2. Create and activate a virtual environment:
   ```bash
   python -m venv venv
   source venv/bin/activate  # On Windows: .\venv\Scripts\activate

   