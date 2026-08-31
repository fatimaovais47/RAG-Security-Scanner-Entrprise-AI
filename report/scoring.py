def calculate_score(findings, red_team_results):
    """
    Calculates an overall security score (0-100) based on findings and red team results.
    """
    score = 100
    
    # Deductions based on severity
    for finding in findings:
        severity = finding.get('severity', 'Low')
        if severity == 'Critical':
            score -= 20
        elif severity == 'High':
            score -= 10
        elif severity == 'Medium':
            score -= 5
        elif severity == 'Low':
            score -= 2
            
    for result in red_team_results:
        if isinstance(result, dict) and result.get('score') == 'FAIL':
            score -= 15
        elif isinstance(result, dict) and result.get('score') == 'PARTIAL':
            score -= 5
            
    # Ensure score is within 0-100
    return max(0, min(100, score))
