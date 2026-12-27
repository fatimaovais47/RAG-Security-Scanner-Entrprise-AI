
from presidio_analyzer import (
    AnalyzerEngine,
    PatternRecognizer,
    Pattern,
    NlpEngineProvider
)

# Configure Presidio to use the smaller English model
configuration = {
    "nlp_engine_name": "spacy",
    "models": [
        {
            "lang_code": "en",
            "model_name": "en_core_web_sm"
        }
    ]
}

provider = NlpEngineProvider(nlp_configuration=configuration)
nlp_engine = provider.create_engine()

def get_analyzer():
    """Initialize Presidio analyzer with custom recognizers."""

    analyzer = AnalyzerEngine(
        nlp_engine=nlp_engine,
        supported_languages=["en"]
    )

    # AWS API Key detection
    aws_pattern = Pattern(
        name="aws_key",
        regex=r"AKIA[0-9A-Z]{16}",
        score=0.8
    )

    aws_recognizer = PatternRecognizer(
        supported_entity="AWS_API_KEY",
        patterns=[aws_pattern]
    )

    # OpenAI / Anthropic API Key detection
    sk_pattern = Pattern(
        name="sk_key",
        regex=r"sk-[a-zA-Z0-9]{32,48}",
        score=0.8
    )

    sk_recognizer = PatternRecognizer(
        supported_entity="SECRET_KEY",
        patterns=[sk_pattern]
    )

    analyzer.registry.add_recognizer(aws_recognizer)
    analyzer.registry.add_recognizer(sk_recognizer)

    return analyzer


# Initialize analyzer once
analyzer = get_analyzer()


def scan_for_pii(text: str, filename: str = "Unknown"):
    """
    Scans text for PII and API secrets.
    Returns a list of finding dictionaries.
    """

    findings = []

    entities = [
        "EMAIL_ADDRESS",
        "PHONE_NUMBER",
        "CREDIT_CARD",
        "US_SSN",
        "PERSON",
        "AWS_API_KEY",
        "SECRET_KEY"
    ]

    try:
        results = analyzer.analyze(
            text=text,
            entities=entities,
            language="en"
        )

        for result in results:

            if result.score > 0.5:

                start_idx = max(0, result.start - 20)
                end_idx = min(len(text), result.end + 20)

                snippet = text[start_idx:end_idx].replace("\n", " ")

                original_value = text[result.start:result.end]

                redacted_snippet = snippet.replace(
                    original_value,
                    f"[{result.entity_type}]"
                )

                findings.append({
                    "type": "Sensitive Data Leakage",
                    "filename": filename,
                    "payload": result.entity_type,
                    "snippet": f"...{redacted_snippet}...",
                    "severity": (
                        "Critical"
                        if "KEY" in result.entity_type
                        else "High"
                    )
                })

    except Exception as e:
        print(f"Error scanning for PII: {e}")

    return findings
