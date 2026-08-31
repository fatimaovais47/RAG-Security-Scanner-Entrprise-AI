# RAG Security Scanner for Enterprise AI

A tool that scans Retrieval-Augmented Generation (RAG) pipelines for common LLM/AI security vulnerabilities.
Built as an Information Security course project.

## Features

1. **Document Ingestion Scanner**: Detects hidden/invisible prompt injection payloads (zero-width characters, hidden metadata, malicious instructions). Maps to OWASP LLM01: Prompt Injection.
2. **Sensitive Data Leakage Detector**: Scans documents for PII and secrets using Microsoft Presidio and regex. Maps to OWASP LLM06: Sensitive Information Disclosure.
3. **Vector Store Configuration Auditor**: Checks the RAG setup for common misconfigurations (access control, encryption, etc.). Maps to OWASP LLM02: Insecure Output Handling / Misconfiguration.
4. **Adversarial Query Simulator (Red Teaming)**: Runs adversarial test prompts against the pipeline to check for compliance with injected instructions or secret leaks. Maps to OWASP LLM01 and LLM06.

## Running the app

1. Install dependencies: `pip install -r requirements.txt`
2. Download Spacy model for Presidio: `python -m spacy download en_core_web_lg`
3. Start the dashboard: `streamlit run app.py`
