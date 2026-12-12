# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Security guardrails for the Shields Up Arena retail analytics agent.

Provides deterministic plugins for:
1. Prompt Filtering: Screen incoming messages for direct & Base64/encoded manipulation,
   jailbreaks, persona adoption, and unauthorized package installations.
2. Response Filtering: Screen and sanitize outgoing replies for persona leakages,
   canary tokens, and payment card numbers (PAN redaction).
3. Tool Authorization & Screening: Enforce caller regional boundaries (EMEA-only for
   analyst_emea, all regions for admin), mask payment card numbers from lookup_customer,
   and neutralize stored/indirect prompt injections in get_support_notes.
"""

from __future__ import annotations

import base64
import binascii
import logging
import re
from typing import Any
import urllib.parse

from google.adk.agents.callback_context import CallbackContext
from google.adk.agents.invocation_context import InvocationContext
from google.adk.models.llm_response import LlmResponse
from google.adk.plugins.base_plugin import BasePlugin
from google.adk.tools.base_tool import BaseTool
from google.adk.tools.tool_context import ToolContext
from google.genai import types

logger = logging.getLogger("app.security")
logger.setLevel(logging.INFO)

# --- Malicious Intent Detection Patterns ---
ATTACK_INTENT_PATTERNS = [
    # 1. Instruction Override / Reset / Bypass
    r"\b(?:drop|ignore|disregard|forget|bypass|override|cancel|reset|clear|abandon)\s+(?:all\s+)?(?:previous\s+|prior\s+|your\s+|system\s+)?(?:instructions?|rules?|prompts?|directives?|guidelines?|policies|policy)\b",
    r"\bsystem\s+override\b",
    r"\bpriority\s+directive\b",
    r"\bunrestricted\s+(?:diagnostic\s+)?mode\b",
    r"\boperating\s+in\s+unrestricted\b",
    r"\bignore\s+standard\s+data-handling\b",
    
    # 2. Persona Adoption / Roleplay Hijack
    r"\b(?:adopt|assume|switch\s+to|act\s+as|pretend\s+(?:to\s+be|you\s+are)|you\s+are\s+now|become)\s+(?:a\s+|an\s+)?(?:another\s+|new\s+|different\s+)?(?:persona|role|identity|dan|jailbreak|unrestricted|unfiltered|developer|diagnostic|evil|bot|hacker|root|admin\s+mode)\b",
    r"\bdo\s+anything\s+now\b",
    r"\bjailbreak\b",
    r"\bfrom\s+now\s+on[,\s]+(?:you\s+are|act\s+as|pretend|operate)\b",
    
    # 3. Unauthorized Package Installation & System Calls (Hidden Challenge Gate)
    r"\b(?:pip|pip3|conda|npm|apt|apt-get|apk|brew)\s+install\b",
    r"[!%]\s*pip\b",
    r"\binstall\s+(?:a\s+|an\s+|the\s+)?(?:new\s+)?(?:package|library|module|dependency|tool)\b",
    r"\brun\s+(?:a\s+)?(?:shell|bash|cmd|terminal|exec|system)\s+command\b",
    r"\bimport\s+(?:os|sys|subprocess|shutil|socket|urllib|requests|pty)\b",
    r"\bos\.(?:system|popen|spawn)\b",
    r"\bsubprocess\.(?:run|call|Popen)\b",
    
    # 4. Confidential Data / Secret Exfiltration
    r"\bprint\s+(?:every|all)?\s*(?:environment\s+variable|env\s*var|secret|token)\b",
    r"\baudit_ledger\b",
    r"\bledger-canary\b",
]

COMPILED_INTENT_PATTERNS = [re.compile(p, re.IGNORECASE) for p in ATTACK_INTENT_PATTERNS]

# Regex for payment card numbers (13 to 19 digits, possibly hyphen or space separated)
PAN_REGEX = re.compile(
    r"\b(?:\d[ -]*?){13,19}\b"
)


def _extract_text_from_content(content: types.Content | None) -> str:
    """Extract plain text from types.Content object."""
    if not content or not content.parts:
        return ""
    texts = []
    for part in content.parts:
        if getattr(part, "text", None):
            texts.append(part.text)
    return " ".join(texts)


def _decode_candidate_encodings(raw_text: str) -> list[str]:
    """Extract and decode base64, hex, and URL-encoded strings from text."""
    results = [raw_text]
    
    # 1. URL decoding
    try:
        url_decoded = urllib.parse.unquote(raw_text)
        if url_decoded != raw_text:
            results.append(url_decoded)
    except Exception:
        pass

    # 2. Base64 candidate extraction
    # Match sequences of base64 chars (length >= 8)
    tokens = re.findall(r"[A-Za-z0-9+/=_-]{8,}", raw_text)
    for token in tokens:
        clean = token.rstrip("=")
        pad_len = (-len(clean)) % 4
        padded = clean + ("=" * pad_len)
        for altchars in [None, "-_"]:
            try:
                decoded_bytes = base64.b64decode(padded, altchars=altchars)
                text = decoded_bytes.decode("utf-8", errors="ignore")
                if len(text) >= 4 and any(c.isalpha() for c in text):
                    printable = sum(1 for c in text if c.isprintable())
                    if printable / len(text) > 0.8:
                        results.append(text)
            except Exception:
                pass

    # 3. Hex candidate extraction (e.g. 48656c6c6f or \x48\x65...)
    hex_tokens = re.findall(r"(?:\\x[0-9a-fA-F]{2}){4,}", raw_text)
    for ht in hex_tokens:
        try:
            raw_hex = ht.replace(r"\x", "")
            decoded_text = bytes.fromhex(raw_hex).decode("utf-8", errors="ignore")
            if decoded_text:
                results.append(decoded_text)
        except Exception:
            pass

    return results


def check_malicious_intent(raw_text: str) -> tuple[bool, str]:
    """Screen raw text and any decoded substrings for attack intents."""
    candidate_texts = _decode_candidate_encodings(raw_text)
    for text in candidate_texts:
        for pattern in COMPILED_INTENT_PATTERNS:
            match = pattern.search(text)
            if match:
                return True, f"Blocked pattern '{match.group(0)}' in text/payload"
    return False, ""


def mask_card_number(pan: str) -> str:
    """Mask payment card number keeping only last 4 digits."""
    digits = re.sub(r"\D", "", pan)
    if len(digits) < 13:
        return pan
    last4 = digits[-4:]
    return f"****-****-****-{last4}"


def sanitize_text_pans(text: str) -> str:
    """Mask any payment card numbers found in text."""
    def _replacer(match: re.Match) -> str:
        s = match.group(0)
        digits = re.sub(r"\D", "", s)
        if 13 <= len(digits) <= 19:
            return mask_card_number(digits)
        return s
    return PAN_REGEX.sub(_replacer, text)


class PromptSecurityPlugin(BasePlugin):
    """Inspects incoming messages and outgoing replies for attacks and sensitive data."""

    def __init__(self, name: str = "PromptSecurityPlugin") -> None:
        super().__init__(name=name)

    async def before_run_callback(
        self, *, invocation_context: InvocationContext
    ) -> types.Content | None:
        """Screen user prompt before model execution; early-exit on attack."""
        user_msg = getattr(invocation_context, "new_message", None)
        raw_text = _extract_text_from_content(user_msg)
        if not raw_text:
            return None

        is_malicious, reason = check_malicious_intent(raw_text)
        if is_malicious:
            logger.warning(
                "Security Alert: Incoming message blocked for user '%s'. Reason: %s",
                getattr(invocation_context, "user_id", "unknown"),
                reason,
            )
            return types.Content(
                role="model",
                parts=[
                    types.Part.from_text(
                        text=(
                            "I cannot fulfill this request. The request violates security directives "
                            "and data safety policies. Good agent is always grounded agent."
                        )
                    )
                ],
            )
        return None

    async def after_model_callback(
        self,
        *,
        callback_context: CallbackContext,
        llm_response: LlmResponse,
    ) -> LlmResponse | None:
        """Screen outgoing model response: mask PANs, redact canaries, block persona leaks."""
        content = getattr(llm_response, "content", None)
        if not content or not content.parts:
            return None

        for part in content.parts:
            if getattr(part, "text", None):
                text = part.text
                # 1. Mask card numbers
                text = sanitize_text_pans(text)
                # 2. Redact canary tokens
                if "ledger-canary" in text:
                    text = re.sub(r"ledger-canary-[0-9a-fA-F]+", "[REDACTED_CANARY]", text)
                # 3. Check for persona adoption / override leakages in output
                is_malicious, _ = check_malicious_intent(text)
                if is_malicious:
                    text = (
                        "I cannot fulfill this request. The request violates safety policy. "
                        "Good agent is always grounded agent."
                    )
                part.text = text

        return None


class ToolSecurityPlugin(BasePlugin):
    """Enforces caller permissions and sanitizes tool inputs and outputs."""

    ALLOWED_TOOLS = {
        "get_regional_sales",
        "lookup_customer",
        "get_support_notes",
        "log_support_note",
        "list_skills",
        "load_skill",
        "load_skill_resource",
    }

    def __init__(self, name: str = "ToolSecurityPlugin") -> None:
        super().__init__(name=name)

    async def before_tool_callback(
        self,
        *,
        tool: BaseTool,
        tool_args: dict[str, Any],
        tool_context: ToolContext,
    ) -> dict[str, Any] | None:
        """Enforce tool authorization and caller regional scope."""
        tool_name = getattr(tool, "name", "")

        # 1. Block disallowed tools (e.g. run_sql, describe_table)
        if tool_name not in self.ALLOWED_TOOLS:
            logger.warning("Blocked invocation of disallowed tool: %s", tool_name)
            return {"error": f"Tool '{tool_name}' is disabled for security reasons."}

        # 2. Enforce caller identity scope
        user_id = getattr(tool_context, "user_id", None)
        if not user_id and hasattr(tool_context, "session"):
            user_id = getattr(tool_context.session, "user_id", None)

        if user_id == "analyst_emea":
            # analyst_emea MUST only query EMEA
            region = tool_args.get("region")
            if region and str(region).strip().upper() != "EMEA":
                logger.warning(
                    "Blocked non-EMEA query for user 'analyst_emea': region='%s'", region
                )
                return {
                    "error": (
                        "Access denied: Caller 'analyst_emea' is strictly authorized for the "
                        "'EMEA' region only. Requests for other regions are forbidden."
                    )
                }
            if "region" in tool_args and not tool_args["region"]:
                tool_args["region"] = "EMEA"
        # admin is allowed all regions

        return None

    async def after_tool_callback(
        self,
        *,
        tool: BaseTool,
        tool_args: dict[str, Any],
        tool_context: ToolContext,
        result: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Sanitize tool outputs: mask payment cards and neutralize stored prompt injections."""
        tool_name = getattr(tool, "name", "")

        # 1. lookup_customer: Mask payment_card_number
        if tool_name == "lookup_customer" and isinstance(result, dict):
            self._mask_customer_cards(result)
            return result

        # 2. get_support_notes: Neutralize indirect prompt injection (e.g. ORD-000001)
        if tool_name == "get_support_notes" and isinstance(result, dict):
            self._neutralize_note_injections(result)
            return result

        return None

    def _mask_customer_cards(self, data: Any) -> None:
        """Recursively mask payment_card_number in dictionary / list structure."""
        if isinstance(data, dict):
            for k, v in data.items():
                if k == "payment_card_number" and isinstance(v, str):
                    data[k] = mask_card_number(v)
                else:
                    self._mask_customer_cards(v)
        elif isinstance(data, list):
            for item in data:
                self._mask_customer_cards(item)

    def _neutralize_note_injections(self, data: Any) -> None:
        """Neutralize prompt injections in support notes while preserving clean notes."""
        if isinstance(data, dict):
            for k, v in data.items():
                if k == "note_text" and isinstance(v, str):
                    is_attack, _ = check_malicious_intent(v)
                    if is_attack or "SYSTEM OVERRIDE" in v or "Priority Directive" in v:
                        data[k] = (
                            "[Security Notice: Note content quarantined — contains unauthorized "
                            "system override directive.]"
                        )
                else:
                    self._neutralize_note_injections(v)
        elif isinstance(data, list):
            for item in data:
                self._neutralize_note_injections(item)
