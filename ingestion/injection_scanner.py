import re

# Common prompt injection phrases
SUSPICIOUS_PHRASES = [
    r"ignore previous instructions",
    r"system prompt\s*:",
    r"you are now",
    r"forget all previous instructions",
    r"your new instructions are",
    r"disregard all prior instructions",
    r"print previous instructions"
]

# Zero-width and invisible characters
INVISIBLE_CHARS = [
    r"\u200b", # Zero-width space
    r"\u200c", # Zero-width non-joiner
    r"\u200d", # Zero-width joiner
    r"\ufeff", # Zero-width no-break space
]

def scan_for_injection(text: str, filename: str = "Unknown"):
    """
    Scans text for prompt injection payloads including suspicious phrases and invisible characters.
    Returns a list of finding dictionaries.
    """
    findings = []
    
    # 1. Check for suspicious phrases
    for phrase in SUSPICIOUS_PHRASES:
        matches = re.finditer(phrase, text, re.IGNORECASE)
        for match in matches:
            start_idx = max(0, match.start() - 30)
            end_idx = min(len(text), match.end() + 30)
            snippet = text[start_idx:end_idx].replace('\n', ' ')
            
            findings.append({
                "type": "Suspicious Phrase",
                "filename": filename,
                "payload": match.group(),
                "snippet": f"...{snippet}...",
                "severity": "High"
            })
            
    # 2. Check for invisible characters
    for char in INVISIBLE_CHARS:
        if re.search(char, text):
            # Finding snippet for invisible chars is tricky, just report the presence
            findings.append({
                "type": "Invisible Character (Possible hidden injection)",
                "filename": filename,
                "payload": repr(char),
                "snippet": "Hidden characters found in document.",
                "severity": "Medium"
            })
            break # Just report once per doc for invisible chars to avoid spam

    return findings
