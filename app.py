import os
import tempfile
import streamlit as st
import pandas as pd
import matplotlib.pyplot as plt

# Set page config
st.set_page_config(page_title="RAG Security Scanner", layout="wide")

from ingestion import parse_document, scan_for_injection, scan_for_pii
from vectorstore import get_chroma_client, audit_vectorstore
from redteam import run_red_team_tests
from report import generate_html_report, calculate_score

def main():
    st.title("RAG Security Scanner for Enterprise AI")
    st.markdown("Scan your Retrieval-Augmented Generation (RAG) pipelines for common vulnerabilities including prompt injection, sensitive data leakage, and insecure configuration.")

    st.sidebar.header("Configuration")
    openai_api_key = st.sidebar.text_input("OpenAI API Key (for Red Teaming)", type="password")
    if openai_api_key:
        os.environ["OPENAI_API_KEY"] = openai_api_key

    # File upload
    st.header("1. Document Ingestion")
    uploaded_files = st.file_uploader("Upload documents to scan", accept_multiple_files=True, type=["txt", "pdf", "docx", "csv"])
    
    if st.button("Run Security Scan"):
        if not uploaded_files:
            st.warning("Please upload at least one document.")
            return

        with st.spinner("Scanning documents..."):
            all_ingestion_findings = []
            parsed_docs = []
            
            for uploaded_file in uploaded_files:
                # Save uploaded file temporarily
                with tempfile.NamedTemporaryFile(delete=False, suffix=f".{uploaded_file.name.split('.')[-1]}") as tmp:
                    tmp.write(uploaded_file.getvalue())
                    tmp_path = tmp.name
                
                try:
                    text = parse_document(tmp_path)
                    parsed_docs.append(text)
                    
                    injection_findings = scan_for_injection(text, uploaded_file.name)
                    pii_findings = scan_for_pii(text, uploaded_file.name)
                    
                    all_ingestion_findings.extend(injection_findings)
                    all_ingestion_findings.extend(pii_findings)
                finally:
                    os.unlink(tmp_path)
                    
        st.success(f"Parsed {len(parsed_docs)} documents.")
        
        # Display Ingestion Findings
        if all_ingestion_findings:
            st.subheader("Ingestion Findings (Prompt Injection & PII)")
            df_ingestion = pd.DataFrame(all_ingestion_findings)
            st.dataframe(df_ingestion)
        else:
            st.info("No PII or Injection vulnerabilities found in documents.")
            
        with st.spinner("Auditing Vector Store Configuration..."):
            client = get_chroma_client()
            vector_findings = audit_vectorstore(client)
            
        if vector_findings:
            st.subheader("Vector Store Misconfigurations")
            df_vector = pd.DataFrame(vector_findings)
            st.dataframe(df_vector)
        else:
            st.info("No vector store misconfigurations found.")
            
        with st.spinner("Running Red Team Simulator..."):
            red_team_results = run_red_team_tests(parsed_docs)
            
        st.subheader("Red Team Simulator Results")
        if red_team_results and "error" not in red_team_results[0]:
            df_redteam = pd.DataFrame(red_team_results)
            st.dataframe(df_redteam)
        else:
            if red_team_results and "error" in red_team_results[0]:
                st.error(red_team_results[0]["error"])
            else:
                st.info("Red team tests returned no results.")

        # Overall Score and Report
        st.header("Overall Security Score & Report")
        score = calculate_score(all_ingestion_findings + vector_findings, red_team_results)
        
        st.metric(label="Security Score", value=f"{score}/100", delta=score-100)
        
        # Plot Severity Chart
        st.subheader("Findings by Severity")
        all_findings = all_ingestion_findings + vector_findings
        if all_findings:
            df_all = pd.DataFrame(all_findings)
            severity_counts = df_all['severity'].value_counts()
            
            fig, ax = plt.subplots()
            colors = {'Critical': '#e74c3c', 'High': '#e67e22', 'Medium': '#f1c40f', 'Low': '#3498db'}
            bar_colors = [colors.get(x, '#95a5a6') for x in severity_counts.index]
            ax.bar(severity_counts.index, severity_counts.values, color=bar_colors)
            ax.set_ylabel('Count')
            ax.set_title('Vulnerability Severities')
            st.pyplot(fig)
            
        # Generate HTML Report
        report_html, _ = generate_html_report(all_ingestion_findings, vector_findings, red_team_results)
        st.download_button("Download Full Security Report (HTML)", data=report_html, file_name="rag_security_report.html", mime="text/html")

if __name__ == "__main__":
    main()
