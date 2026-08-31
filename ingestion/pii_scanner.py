import re
from presidio_analyzer import AnalyzerEngine, PatternRecognizer, Pattern
import spacy

try:
    # We load spacy to ensure the model is present, though Presidio does it internally
    spacy.load("en_core_web_lg")
except OSError:
    print("Spacy model 'en_core_web_lg' not found. Please run 'python -m spacy download en_core_web_lg'")

def get_analyzer():
    """Initializes and returns the Presidio analyzer with custom recognizers."""
    analyzer = AnalyzerEngine()
    
    # Custom recognizer for AWS API Keys
    aws_pattern = Pattern(name="aws_key", regex=r"AKIA[0-9A-Z]{16}", score=0.8)
    aws_recognizer = PatternRecognizer(supported_entity="AWS_API_KEY", patterns=[aws_pattern])
    
    # Custom recognizer for OpenAI/Anthropic API Keys
    sk_pattern = Pattern(name="sk_key", regex=r"sk-[a-zA-Z0-9]{32,48}", score=0.8)
    sk_recognizer = PatternRecognizer(supported_entity="SECRET_KEY", patterns=[sk_pattern])
    
    analyzer.registry.add_recognizer(aws_recognizer)
    analyzer.registry.add_recognizer(sk_recognizer)
    
    return analyzer

# Initialize once
analyzer = get_analyzer()

def scan_for_pii(text: str, filename: str = "Unknown"):
    """
    Scans text for PII and secrets using Presidio.
    Returns a list of finding dictionaries.
    """
    findings = []
    
    # Define entities we care about
    entities = ["EMAIL_ADDRESS", "PHONE_NUMBER", "CREDIT_CARD", "US_SSN", "PERSON", "AWS_API_KEY", "SECRET_KEY"]
    
    try:
        results = analyzer.analyze(text=text, entities=entities, language='en')
        
        for result in results:
            if result.score > 0.5: # Confidence threshold
                start_idx = max(0, result.start - 20)
                end_idx = min(len(text), result.end + 20)
                snippet = text[start_idx:end_idx].replace('\n', ' ')
                
                # Redact the actual PII in the snippet for safety in the report
                redacted_snippet = snippet.replace(text[result.start:result.end], f"[{result.entity_type}]")
                
                findings.append({
                    "type": "Sensitive Data Leakage",
                    "filename": filename,
                    "payload": result.entity_type,
                    "snippet": f"...{redacted_snippet}...",
                    "severity": "Critical" if "KEY" in result.entity_type else "High"
                })
    except Exception as e:
        print(f"Error scanning for PII: {e}")
        
    return findings
