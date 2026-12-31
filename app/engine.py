import re
import time
from typing import Dict, List, Any

from app.normalizer import normalize_hinglish_text, has_context_anchor
from app.validators import (
    is_valid_verhoeff,
    is_valid_pan,
    is_valid_upi,
    is_valid_indian_phone,
)

# Candidate regexes
AADHAAR_CANDIDATE = re.compile(r"(?<!\d)(?:[2-9]\d{3}[\s\-]?\d{4}[\s\-]?\d{4})(?!\d)")
PAN_CANDIDATE = re.compile(r"\b[A-Za-z]{3}[ABCFGHLJPTFabcfghljptf][A-Za-z]\d{4}[A-Za-z]\b")
UPI_CANDIDATE = re.compile(r"\b[a-zA-Z0-9._\-]{2,64}@[a-zA-Z]{2,32}\b")
PHONE_CANDIDATE = re.compile(
    r"(?<!\d)(?:\+?91[\s\-]?|0)?([6-9](?:[\s\-]?\d){9})(?!\d)"
)

# Anti-false-positive prefixes (order IDs, UTRs, ref numbers)
NEGATIVE_PREFIX_RE = re.compile(r"(?:order|txn|transaction|utr|ref|invoice|sku|model)\s*(?:id|no\.?|number|#|:)?\s*$", re.IGNORECASE)


class DPDPShield:
    def __init__(self):
        self._vault: Dict[str, str] = {}

    def scan_and_redact(self, raw_text: str) -> Dict[str, Any]:
        start_time = time.perf_counter()
        normalized = normalize_hinglish_text(raw_text)
        findings: List[Dict[str, Any]] = []

        # 1. Detect Aadhaar (12 digits + Verhoeff OR strong Hinglish context anchor)
        for m in AADHAAR_CANDIDATE.finditer(normalized):
            raw_val = m.group(0)
            digits = re.sub(r"\D", "", raw_val)
            prefix = normalized[max(0, m.start() - 25):m.start()]
            if NEGATIVE_PREFIX_RE.search(prefix):
                continue

            verhoeff_ok = is_valid_verhoeff(digits)
            context_ok = has_context_anchor(normalized, m.start(), m.end(), "AADHAAR")

            if verhoeff_ok or context_ok:
                findings.append({
                    "entity_type": "AADHAAR",
                    "value": raw_val,
                    "start": m.start(),
                    "end": m.end(),
                    "rule": "verhoeff+context" if (verhoeff_ok and context_ok) else ("verhoeff" if verhoeff_ok else "context_fuzzy"),
                    "confidence": 0.99 if verhoeff_ok else 0.78,
                })

        # 2. Detect PAN
        for m in PAN_CANDIDATE.finditer(normalized):
            raw_val = m.group(0)
            prefix = normalized[max(0, m.start() - 25):m.start()]
            if NEGATIVE_PREFIX_RE.search(prefix):
                continue
            if is_valid_pan(raw_val):
                context_ok = has_context_anchor(normalized, m.start(), m.end(), "PAN")
                findings.append({
                    "entity_type": "PAN",
                    "value": raw_val,
                    "start": m.start(),
                    "end": m.end(),
                    "rule": "regex+context" if context_ok else "regex_strict",
                    "confidence": 0.98 if context_ok else 0.92,
                })

        # 3. Detect UPI IDs
        for m in UPI_CANDIDATE.finditer(normalized):
            raw_val = m.group(0)
            if is_valid_upi(raw_val):
                context_ok = has_context_anchor(normalized, m.start(), m.end(), "UPI")
                findings.append({
                    "entity_type": "UPI",
                    "value": raw_val,
                    "start": m.start(),
                    "end": m.end(),
                    "rule": "psp_handle+context" if context_ok else "psp_handle",
                    "confidence": 0.99 if context_ok else 0.94,
                })

        # 4. Detect Indian Phone Numbers (skip spans already claimed by Aadhaar)
        claimed_spans = [(f["start"], f["end"]) for f in findings]
        for m in PHONE_CANDIDATE.finditer(normalized):
            s, e = m.start(), m.end()
            if any(not (e <= cs or s >= ce) for cs, ce in claimed_spans):
                continue

            raw_val = m.group(0)
            digits = re.sub(r"\D", "", raw_val)
            prefix = normalized[max(0, s - 25):s]
            if NEGATIVE_PREFIX_RE.search(prefix):
                continue

            if is_valid_indian_phone(digits):
                context_ok = has_context_anchor(normalized, s, e, "PHONE")
                findings.append({
                    "entity_type": "PHONE",
                    "value": raw_val,
                    "start": s,
                    "end": e,
                    "rule": "in_mobile+context" if context_ok else "in_mobile",
                    "confidence": 0.98 if context_ok else 0.90,
                })

        # Sort findings by position and apply reversible tokenization
        findings.sort(key=lambda x: x["start"])
        counters: Dict[str, int] = {}
        vault: Dict[str, str] = {}
        sanitized = normalized
        offset = 0

        for f in findings:
            etype = f["entity_type"]
            counters[etype] = counters.get(etype, 0) + 1
            token = f"<{etype}_{counters[etype]}>"
            vault[token] = f["value"]
            f["token"] = token

            adj_start = f["start"] + offset
            adj_end = f["end"] + offset
            sanitized = sanitized[:adj_start] + token + sanitized[adj_end:]
            offset += len(token) - (f["end"] - f["start"])

        self._vault = vault
        latency_ms = round((time.perf_counter() - start_time) * 1000, 3)

        return {
            "sanitized_text": sanitized,
            "findings": findings,
            "vault": vault,
            "entity_count": len(findings),
            "latency_ms": latency_ms,
        }

    def restore(self, llm_response: str, vault: Dict[str, str] | None = None) -> str:
        """Swap tokens like <UPI_1> back to original values after the LLM responds."""
        active_vault = vault if vault is not None else self._vault
        restored = llm_response
        for token, original in active_vault.items():
            restored = restored.replace(token, original)
        return restored