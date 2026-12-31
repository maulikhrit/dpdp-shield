import re

WORD_TO_DIGIT = {
    # English spoken digits
    "zero": "0", "oh": "0", "one": "1", "two": "2", "three": "3", "four": "4",
    "five": "5", "six": "6", "seven": "7", "eight": "8", "nine": "9",
    # Hinglish / Romanized Hindi digits
    "shunya": "0", "sunya": "0", "ek": "1", "do": "2", "teen": "3", "tin": "3",
    "char": "4", "chaar": "4", "paanch": "5", "panch": "5", "chhe": "6",
    "che": "6", "chha": "6", "saat": "7", "sat": "7", "aath": "8", "ath": "8",
    "nau": "9", "no": "9",
}

CONTEXT_ANCHORS = {
    "AADHAAR": [
        "aadhaar", "aadhar", "adhaar", "adhar", "uid", "uidai", "12 digit",
        "aadhar no", "aadhaar number", "mera aadhar", "mera adhaar",
    ],
    "PAN": [
        "pan", "pan card", "pancard", "pan no", "pan number", "tax id",
    ],
    "UPI": [
        "upi", "gpay", "g pay", "google pay", "phonepe", "phone pe",
        "paytm", "bhim", "bhej", "bhejo", "transfer", "upi id", "paise bhej",
    ],
    "PHONE": [
        "phone", "mobile", "mob", "ph", "call", "whatsapp", "wa",
        "contact", "number", "no.", "sampark", "mera number", "call karo",
    ],
}


def normalize_hinglish_text(text: str) -> str:
    """
    Clean messy Hinglish text so regexes can catch obfuscated PII:
    - Converts '[at]' / '(at)' / ' at the rate ' to '@'
    - Expands 'double X' / 'triple X' spoken digit shortcuts
    - Replaces spoken English/Hinglish number words in digit sequences
    """
    cleaned = text

    # Normalize obfuscated '@' in UPI IDs
    cleaned = re.sub(
        r"\s*(?:\[\s*at\s*\]|\(\s*at\s*\)|\bat the rate\b)\s*",
        "@",
        cleaned,
        flags=re.IGNORECASE,
    )

    # Expand 'double nine' -> '99', 'triple zero' -> '000'
    def _expand_multiplier(match: re.Match) -> str:
        mult = 2 if match.group(1).lower() == "double" else 3
        word = match.group(2).lower()
        digit = WORD_TO_DIGIT.get(word, word)
        return digit * mult if digit.isdigit() else match.group(0)

    digit_words_pattern = "|".join(WORD_TO_DIGIT.keys())
    cleaned = re.sub(
        rf"\b(double|triple)\s+({digit_words_pattern}|\d)\b",
        _expand_multiplier,
        cleaned,
        flags=re.IGNORECASE,
    )

    # Convert sequences of 2+ spoken digit words (avoiding standalone 'no'/'do' in prose)
    spoken_seq_pattern = re.compile(
        rf"\b(?:(?:{digit_words_pattern}|\d)[\s,-]+)+(?:{digit_words_pattern}|\d)\b",
        flags=re.IGNORECASE,
    )

    def _replace_spoken_seq(match: re.Match) -> str:
        tokens = re.split(r"[\s,-]+", match.group(0))
        converted = []
        digit_count = 0
        for tok in tokens:
            low = tok.lower()
            if low in WORD_TO_DIGIT:
                converted.append(WORD_TO_DIGIT[low])
                digit_count += 1
            elif tok.isdigit():
                converted.append(tok)
                digit_count += 1
            else:
                return match.group(0)
        return " ".join(converted) if digit_count >= 4 else match.group(0)

    cleaned = spoken_seq_pattern.sub(_replace_spoken_seq, cleaned)
    return cleaned


def has_context_anchor(text: str, start: int, end: int, entity_type: str, window: int = 40) -> bool:
    """Check if a Hinglish context cue appears within `window` chars of a match."""
    left = max(0, start - window)
    right = min(len(text), end + window)
    snippet = text[left:right].lower()
    return any(anchor in snippet for anchor in CONTEXT_ANCHORS.get(entity_type, []))