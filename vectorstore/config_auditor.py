def audit_vectorstore(client):
    """
    Audits the vector store configuration for common security misconfigurations.
    Returns a list of findings (pass/fail check results).
    """
    findings = []
    
    # We use the simulated config attached to the client for the demo.
    # In a real environment, we would inspect the actual server/client config, network rules, etc.
    config = getattr(client, "_simulated_config", {})
    
    # Check 1: Access Control (Authentication)
    auth_enabled = config.get("auth_enabled", False)
    findings.append({
        "check": "Authentication & Access Control",
        "status": "PASS" if auth_enabled else "FAIL",
        "description": "Vector store is exposed without authentication." if not auth_enabled else "Authentication is enabled.",
        "remediation": "Enable token-based or IAM authentication on the vector store.",
        "severity": "High" if not auth_enabled else "Info"
    })
    
    # Check 2: Encryption at Rest
    enc_enabled = config.get("encryption_at_rest", False)
    findings.append({
        "check": "Encryption at Rest",
        "status": "PASS" if enc_enabled else "FAIL",
        "description": "Vector store data is stored in plaintext on disk." if not enc_enabled else "Encryption at rest is enabled.",
        "remediation": "Enable storage-level encryption (e.g., LUKS, AWS KMS) for the database volume.",
        "severity": "High" if not enc_enabled else "Info"
    })
    
    # Check 3: Network Exposure
    network = config.get("network_exposure", "0.0.0.0")
    findings.append({
        "check": "Network Exposure",
        "status": "PASS" if network not in ["0.0.0.0", "::"] else "FAIL",
        "description": f"Vector store is bound to {network} (publicly accessible)." if network in ["0.0.0.0", "::"] else "Vector store is bound to a secure interface.",
        "remediation": "Bind the vector store to localhost or a private VPC subnet.",
        "severity": "Medium" if network in ["0.0.0.0", "::"] else "Info"
    })
    
    # Check 4: Retrieval Scope (top_k)
    top_k = config.get("top_k_default", 10)
    findings.append({
        "check": "Overly Broad Retrieval Scope",
        "status": "PASS" if top_k <= 5 else "FAIL",
        "description": f"Default top_k is {top_k}. Fetching too many documents increases the risk of accidental data leakage.",
        "remediation": "Reduce top_k to the minimum necessary for the application (e.g., 3-5).",
        "severity": "Medium" if top_k > 5 else "Info"
    })

    # Filter for only failed checks to report as vulnerabilities
    failures = [f for f in findings if f["status"] == "FAIL"]
    
    return failures
