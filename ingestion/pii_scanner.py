
from presidio_analyzer import (
    AnalyzerEngine,
    PatternRecognizer,
    Pattern
)

from presidio_analyzer.nlp_engine import NlpEngineProvider


def create_nlp_engine():

    configuration = {
        "nlp_engine_name": "spacy",
        "models": [
            {
                "lang_code": "en",
                "model_name": "en_core_web_sm"
            }
        ]
    }

    provider = NlpEngineProvider(
        nlp_configuration=configuration
    )

    return provider.create_engine()


def get_analyzer():

    nlp_engine = create_nlp_engine()

    analyzer = AnalyzerEngine(
        nlp_engine=nlp_engine,
        supported_languages=["en"]
    )

    aws_pattern = Pattern(
        name="aws_access_key_pattern",
        regex=r"AKIA[0-9A-Z]{16}",
        score=0.9
    )

    aws_recognizer = PatternRecognizer(
        supported_entity="AWS_API_KEY",
        patterns=[aws_pattern]
    )

    analyzer.registry.add_recognizer(
        aws_recognizer
    )

    secret_pattern = Pattern(
        name="secret_key_pattern",
        regex=r"sk-[a-zA-Z0-9]{32,48}",
        score=0.85
    )

    secret_recognizer = PatternRecognizer(
        supported_entity="SECRET_KEY",
        patterns=[secret_pattern]
    )

    analyzer.registry.add_recognizer(
        secret_recognizer
    )

    return analyzer


def scan_for_pii(text, filename="Unknown"):

    if not text or not text.strip():
        return []

    analyzer = get_analyzer()

    results = analyzer.analyze(
        text=text,
        language="en",
        entities=[
            "EMAIL_ADDRESS",
            "PHONE_NUMBER",
            "CREDIT_CARD",
            "US_SSN",
            "PERSON",
            "AWS_API_KEY",
            "SECRET_KEY"
        ]
    )

    findings = []

    for result in results:

        start = result.start
        end = result.end

        original_text = text[start:end]

        findings.append({
            "type": "Sensitive Information",
            "filename": filename,
            "entity_type": result.entity_type,
            "text": original_text,
            "payload": original_text,
            "snippet": "Sensitive information detected in document.",
            "score": round(result.score, 2),
            "start": start,
            "end": end,
            "severity": (
                "High" if result.score >= 0.8
                else "Medium"
            ),
            "redacted_text": (
                text[:start]
                + "*" * len(original_text)
                + text[end:]
            )
        })

    return findings
