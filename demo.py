import html
import json
import time
from typing import Any

import requests
import streamlit as st

try:
    from app.engine import DPDPShield  # type: ignore
except Exception:  # pragma: no cover
    DPDPShield = None  # type: ignore


st.set_page_config(
    page_title="DPDP Shield — PII Gateway",
    layout="wide",
    initial_sidebar_state="collapsed",
)

st.markdown(
    """
    <style>
      .block-container {
        max-width: 1180px;
        padding-top: 1.5rem;
        padding-bottom: 3rem;
      }

      /* Subtle GPU-only ambient glow on main container */
      [data-testid="stAppViewContainer"] {
        background:
          radial-gradient(ellipse 65% 45% at 15% 10%, rgba(16, 185, 129, 0.08), transparent 60%),
          radial-gradient(ellipse 55% 40% at 88% 85%, rgba(56, 189, 248, 0.06), transparent 60%),
          #0B0F17;
      }

      .topbar {
        display: flex;
        justify-content: space-between;
        align-items: center;
        gap: 1rem;
        padding: 0.9rem 1.2rem;
        border: 1px solid rgba(255, 255, 255, 0.09);
        border-radius: 14px;
        background: #111827;
        margin-bottom: 1.15rem;
      }
      .brand {
        display: flex;
        align-items: center;
        gap: 0.75rem;
      }
      .brand-mark {
        width: 34px;
        height: 34px;
        border-radius: 10px;
        display: flex;
        align-items: center;
        justify-content: center;
        font-weight: 700;
        color: #34D399;
        background: rgba(16, 185, 129, 0.14);
        border: 1px solid rgba(16, 185, 129, 0.4);
      }
      .brand-title {
        font-size: 1.05rem;
        font-weight: 650;
        color: #F9FAFB;
        line-height: 1.2;
      }
      .brand-sub {
        font-size: 0.78rem;
        color: #9CA3AF;
      }
      .status-pill {
        display: inline-flex;
        align-items: center;
        gap: 0.45rem;
        padding: 0.32rem 0.75rem;
        border-radius: 999px;
        font-size: 0.76rem;
        font-weight: 500;
        color: #A7F3D0;
        background: rgba(16, 185, 129, 0.12);
        border: 1px solid rgba(16, 185, 129, 0.3);
        white-space: nowrap;
      }
      .dot {
        width: 7px;
        height: 7px;
        border-radius: 50%;
        background: #10B981;
        animation: pulseDot 3s ease-in-out infinite;
      }
      @keyframes pulseDot {
        0%, 100% { opacity: 1; transform: scale(1); }
        50% { opacity: 0.5; transform: scale(0.85); }
      }

      .metrics {
        display: grid;
        grid-template-columns: repeat(4, minmax(0, 1fr));
        gap: 0.75rem;
        margin-bottom: 1.15rem;
      }
      .mcard {
        background: #111827;
        border: 1px solid rgba(255, 255, 255, 0.08);
        border-radius: 12px;
        padding: 0.85rem 1rem;
      }
      .mlabel {
        font-size: 0.72rem;
        text-transform: uppercase;
        letter-spacing: 0.06em;
        color: #9CA3AF;
      }
      .mval {
        font-size: 1.35rem;
        font-weight: 650;
        color: #F9FAFB;
        margin-top: 0.2rem;
        font-variant-numeric: tabular-nums;
      }
      .mval.ok { color: #34D399; }

      .outbox {
        background: #0B0F17;
        border: 1px solid rgba(255, 255, 255, 0.09);
        border-radius: 12px;
        padding: 1rem;
        min-height: 175px;
        line-height: 1.85;
        font-size: 0.96rem;
        color: #E5E7EB;
      }
      .tok {
        font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
        font-size: 0.82rem;
        padding: 0.12rem 0.45rem;
        border-radius: 6px;
        border: 1px solid rgba(16, 185, 129, 0.4);
        background: rgba(16, 185, 129, 0.15);
        color: #6EE7B7;
        animation: tokFade 180ms ease-out both;
      }
      .tok-id {
        border-color: rgba(245, 158, 11, 0.45);
        background: rgba(245, 158, 11, 0.15);
        color: #FCD34D;
      }
      .tok-upi {
        border-color: rgba(56, 189, 248, 0.45);
        background: rgba(56, 189, 248, 0.15);
        color: #7DD3FC;
      }
      @keyframes tokFade {
        from { opacity: 0; transform: translateY(2px); }
        to { opacity: 1; transform: translateY(0); }
      }
      .muted { color: #6B7280; }

      @media (prefers-reduced-motion: reduce) {
        .dot, .tok { animation: none !important; }
      }
    </style>
    """,
    unsafe_allow_html=True,
)

PRESETS = {
    "Hinglish UPI + Phone": (
        "bhai mereko bhej 5000 rupay through googlepay in demo@oksbi "
        "aur phone number 9876543210 pe update de dena."
    ),
    "Spoken Digits + PAN": (
        "mera pan card hai ABCDE1234F, wa number nine eight seven six "
        "five four three two one zero."
    ),
    "Order ID Guard": (
        "Order ID 987654321012 and UTR 412345678901 settled; "
        "no personal identifiers in this payload."
    ),
}


def fallback_scan(text: str) -> dict[str, Any]:
    start = time.perf_counter()
    import re

    findings: list[dict[str, Any]] = []
    vault: dict[str, str] = {}
    sanitized = text
    idx = 1

    patterns = [
        ("PAN", re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"), "pan_format+context", 0.96),
        ("UPI", re.compile(r"\b[a-zA-Z0-9._-]+@[a-zA-Z]{2,}\b"), "psp_handle+context", 0.95),
        ("PHONE", re.compile(r"(?<!\d)[6-9]\d{9}(?!\d)"), "in_mobile+context", 0.94),
    ]
    for etype, pat, rule, conf in patterns:
        for m in pat.finditer(text):
            val = m.group(0)
            if val in vault.values():
                continue
            token = f"<{etype}_{idx}>"
            idx += 1
            vault[token] = val
            sanitized = sanitized.replace(val, token)
            findings.append(
                {
                    "entity_type": etype,
                    "token": token,
                    "value": val,
                    "rule": rule,
                    "confidence": conf,
                }
            )

    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return {
        "sanitized_text": sanitized,
        "entity_count": len(findings),
        "latency_ms": round(elapsed_ms, 3),
        "findings": findings,
        "vault": vault,
    }


def run_engine(text: str) -> dict[str, Any]:
    if DPDPShield is not None:
        shield = st.session_state.get("shield")
        if shield is None:
            shield = DPDPShield()
            st.session_state.shield = shield
        return shield.scan_and_redact(text)
    return fallback_scan(text)


def restore_vault(text: str, vault: dict[str, str]) -> str:
    if DPDPShield is not None and "shield" in st.session_state:
        return st.session_state.shield.restore(text, vault=vault)
    out = text
    for tok, val in vault.items():
        out = out.replace(tok, val)
    return out


def render_highlighted(sanitized: str, findings: list[dict[str, Any]]) -> str:
    escaped = html.escape(sanitized)
    for f in findings:
        tok = f.get("token", "")
        etype = f.get("entity_type", "")
        if not tok:
            continue
        cls = "tok"
        if etype in {"AADHAAR", "PAN"}:
            cls = "tok tok-id"
        elif etype == "UPI":
            cls = "tok tok-upi"
        escaped = escaped.replace(html.escape(tok), f'<span class="{cls}">{html.escape(tok)}</span>')
    return escaped


if "result" not in st.session_state:
    st.session_state.result = None
if "payload_text" not in st.session_state:
    st.session_state.payload_text = PRESETS["Hinglish UPI + Phone"]

st.markdown(
    """
    <div class="topbar">
      <div class="brand">
        <div class="brand-mark">S</div>
        <div>
          <div class="brand-title">DPDP Shield</div>
          <div class="brand-sub">Pre-LLM Hinglish PII Gateway · Deterministic + Checksum</div>
        </div>
      </div>
      <div class="status-pill"><span class="dot"></span>DPDP Rules Target · 13 May 2027</div>
    </div>
    """,
    unsafe_allow_html=True,
)

if DPDPShield is None:
    st.info("Running built-in fallback scanner because `app.engine.DPDPShield` could not be imported.")

p1, p2, p3, p4 = st.columns([1.2, 1.2, 1.2, 1.4])
for col, (label, sample) in zip([p1, p2, p3], PRESETS.items()):
    if col.button(label, use_container_width=True):
        st.session_state.payload_text = sample
with p4:
    use_api = st.toggle("Route via FastAPI (:8000)", value=False)

res = st.session_state.result
findings = res["findings"] if res else []
count_str = str(res["entity_count"]) if res else "0"
latency_str = f"{res['latency_ms']:.2f} ms" if res else "—"
status_str = "PROTECTED" if findings else ("CLEAR" if res else "STANDBY")

st.markdown(
    f"""
    <div class="metrics">
      <div class="mcard"><div class="mlabel">Gateway Status</div><div class="mval ok">{status_str}</div></div>
      <div class="mcard"><div class="mlabel">Entities Masked</div><div class="mval">{count_str}</div></div>
      <div class="mcard"><div class="mlabel">Latency</div><div class="mval">{latency_str}</div></div>
      <div class="mcard"><div class="mlabel">Vault TTL</div><div class="mval">300s</div></div>
    </div>
    """,
    unsafe_allow_html=True,
)

left, right = st.columns(2, gap="large")

with left:
    st.subheader("Inbound Prompt")
    raw_text = st.text_area("Raw input", key="payload_text", height=175, label_visibility="collapsed")
    b1, b2 = st.columns([2, 1])
    run_clicked = b1.button("Run Gateway Check", type="primary", use_container_width=True)
    if b2.button("Clear", use_container_width=True):
        st.session_state.result = None
        st.rerun()

    if run_clicked and raw_text.strip():
        try:
            if use_api:
                resp = requests.post(
                    "http://127.0.0.1:8000/redact",
                    json={"text": raw_text, "keep_vault": True},
                    timeout=5,
                )
                resp.raise_for_status()
                st.session_state.result = resp.json()
            else:
                st.session_state.result = run_engine(raw_text)
        except requests.RequestException as exc:
            st.error(f"FastAPI call failed: {exc}")

with right:
    st.subheader("Outbound LLM Payload")
    if res:
        body = render_highlighted(res["sanitized_text"], findings)
        st.markdown(f'<div class="outbox">{body}</div>', unsafe_allow_html=True)
    else:
        st.markdown(
            '<div class="outbox"><span class="muted">Run Gateway Check to preview tokenized output.</span></div>',
            unsafe_allow_html=True,
        )

if res:
    st.divider()
    t1, t2, t3 = st.tabs(["Copyable Payload", "Detection Audit", "Reversible Restore"])
    with t1:
        st.code(res["sanitized_text"], language="text")
    with t2:
        if not findings:
            st.caption("No regulated identifiers detected.")
        else:
            safe_rows = [{k: v for k, v in f.items() if k != "value"} for f in findings]
            st.dataframe(safe_rows, use_container_width=True, hide_index=True)
            st.code(json.dumps(safe_rows, indent=2), language="json")
    with t3:
        reply = st.text_input(
            "Simulated LLM response",
            value="Refund queued to <UPI_1>; confirmation SMS scheduled for <PHONE_1>.",
        )
        if st.button("Restore from Session Vault"):
            vault = res.get("vault", {})
            if use_api and res.get("session_id"):
                try:
                    resp = requests.post(
                        "http://127.0.0.1:8000/restore",
                        json={"session_id": res["session_id"], "llm_response": reply},
                        timeout=5,
                    )
                    resp.raise_for_status()
                    st.code(resp.json()["restored_text"], language="text")
                except requests.RequestException as exc:
                    st.error(f"Restore failed: {exc}")
            else:
                st.code(restore_vault(reply, vault), language="text")