import re
import unicodedata

def normalize_minimal(text: str) -> str:
    """
    Minimally normalizes cybersecurity text while strictly preserving:
    - Technical identifiers (CVEs, CWEs, version numbers)
    - Slash/hyphenated security terms (e.g., cross-site-scripting, out-of-bounds)
    - Stripping raw URLs (http/https links) to prevent URL feature leakage
    - Lowercase case normalization
    - Whitespace collapse
    """
    if not isinstance(text, str) or not text.strip():
        return ""
        
    # Unicode NFKD normalization
    text = unicodedata.normalize('NFKD', text)
    
    # Lowercase
    text = text.lower()
    
    # Strip raw http/https URL links to prevent URL leakage
    text = re.sub(r'https?://\S+', ' ', text)
    text = re.sub(r'ftp://\S+', ' ', text)
    
    # Collapse multiple whitespace/newlines
    text = re.sub(r'\s+', ' ', text).strip()
    
    return text

def normalize_nlp(text: str) -> str:
    """
    Conventional NLP cleaning: removes special symbols while preserving alpha-numeric security tokens.
    """
    text = normalize_minimal(text)
    if not text:
        return ""
        
    # Retain alphanumeric characters, hyphens, and spaces
    text = re.sub(r'[^a-z0-9\-\s]', ' ', text)
    text = re.sub(r'\s+', ' ', text).strip()
    
    return text
