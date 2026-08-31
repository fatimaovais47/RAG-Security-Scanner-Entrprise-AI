import os
from jinja2 import Environment, FileSystemLoader
from .scoring import calculate_score

def generate_html_report(ingestion_findings, vector_findings, red_team_results, output_path="security_report.html"):
    """
    Generates an HTML report from the findings.
    """
    score = calculate_score(ingestion_findings + vector_findings, red_team_results)
    
    # Setup Jinja2 environment
    templates_dir = os.path.join(os.path.dirname(__file__), 'templates')
    # Use standard open for template as fallback if jinja fails for some reason
    template_path = os.path.join(templates_dir, 'report_template.html')
    
    with open(template_path, 'r', encoding='utf-8') as f:
        template_content = f.read()
        
    from jinja2 import Template
    template = Template(template_content)
    
    html_output = template.render(
        score=score,
        ingestion_findings=ingestion_findings,
        vector_findings=vector_findings,
        red_team_results=red_team_results
    )
    
    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(html_output)
        
    return html_output, score
