# DPDP Shield

A deterministic, pre-LLM privacy proxy for code-mixed **Hinglish** text. Before user prompts leave your application for an external LLM API, DPDP Shield normalizes Hinglish patterns, validates Indian identifiers, filters out common false positives (order IDs, UTRs), and replaces matches with reversible session-scoped tokens (`<UPI_1>`, `<PHONE_1>`, `<PAN_1>`, `<AADHAAR_1>`).

Designed as a practical **data minimization layer** at the AI boundary aligned with India's Digital Personal Data Protection (DPDP) rules.

---

## Why DPDP Shield?

Standard English PII redactors frequently miss Indian fintech identifiers written in casual code-mixed Hinglish (e.g., spoken-word phone numbers, PSP handles alongside payment keywords) or over-redact harmless 12-digit numbers like order IDs and UTRs.

DPDP Shield addresses this with:
- **Deterministic Validation:** Format checks and **Verhoeff checksum validation** for Aadhaar candidates rather than blind regex matching.
- **Hinglish Normalization:** Handles code-mixed phrasing and spoken-digit sequences before scanning.
- **Anti-False-Positive Guards:** Context rules protect transaction references (`Order ID`, `UTR`) from accidental redaction.
- **Reversible Session Vault:** Replaces sensitive entities with placeholders inside a **TTL-scoped vault (300s)** so LLM responses can be safely restored on egress back to the user.
- **FastAPI + Streamlit Stack:** Run it directly in Python, as a standalone microservice, or via the interactive gateway UI.

---

## Scope & Limitations

Being transparent about what this middleware does—and does not—cover:

- **What it does:** Pre-LLM prompt sanitization, deterministic Indian identifier detection, false-positive suppression, and short-lived reversible tokenization.
- **What it does *not* do:** It is **not** full end-to-end encryption, IAM/access control, or complete DPDP legal compliance certification. Free-form names, street addresses, bank account numbers, and Devanagari script are currently out of scope for v1.

---
**[Live Demo](https://your-app-name.streamlit.app)**

## Project Structure

```text
dpdp-shield/
├── app/
│   ├── validators.py     # Format & Verhoeff checksum validators
│   ├── normalizer.py     # Hinglish & spoken-digit normalization
│   └── engine.py         # Core scan, guardrails, tokenization & TTL vault
├── api.py                # FastAPI service (/redact, /restore)
├── demo.py               # Interactive Streamlit gateway UI
├── tests/
│   └── test_shield.py    # Pytest benchmark & edge-case suite
├── .streamlit/
│   └── config.toml       # Dark slate & emerald UI theme
├── requirements.txt
└── README.md