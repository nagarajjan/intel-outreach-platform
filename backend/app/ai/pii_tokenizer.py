from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field
from typing import Any

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
PHONE_RE = re.compile(r"(?:\+?\d[\d\-\s()]{7,}\d)")
LINKEDIN_RE = re.compile(r"https?://(?:www\.)?linkedin\.com/in/[A-Za-z0-9\-_%]+/?", re.IGNORECASE)


@dataclass
class TokenizedContext:
    non_pii_data: dict[str, Any]
    pii_data: dict[str, Any]
    token_map: dict[str, str] = field(default_factory=dict)  # {{TOKEN}} -> raw value
    reverse_map: dict[str, str] = field(default_factory=dict)  # raw value -> {{TOKEN}}


def _get_nested(data: dict[str, Any], path: str) -> Any:
    cur: Any = data
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _set_nested(data: dict[str, Any], path: str, value: Any) -> None:
    parts = path.split(".")
    cur = data
    for part in parts[:-1]:
        if part not in cur or not isinstance(cur[part], dict):
            cur[part] = {}
        cur = cur[part]
    cur[parts[-1]] = value


def _delete_nested(data: dict[str, Any], path: str) -> None:
    parts = path.split(".")
    cur = data
    for part in parts[:-1]:
        if not isinstance(cur, dict) or part not in cur:
            return
        cur = cur[part]
    if isinstance(cur, dict) and parts[-1] in cur:
        del cur[parts[-1]]


def _token_prefix_for_path(path: str, value: str) -> str:
    lp = path.lower()
    if "email" in lp or "@" in value:
        return "EMAIL"
    if "phone" in lp or "mobile" in lp:
        return "PHONE"
    if "linkedin" in lp or "linkedin.com" in value.lower():
        return "LINKEDIN"
    if any(k in lp for k in ("name", "manager", "person", "candidate", "salesperson")):
        return "PERSON"
    return "PII"


def split_and_tokenize_record(
    raw_record: dict[str, Any],
    pii_field_paths: list[str],
) -> TokenizedContext:
    """
    Splits a raw record into non_pii_data (for extracted_records.structured_data)
    and pii_data (for contacts_pii_vault), while assigning ephemeral tokens.
    """
    non_pii = copy.deepcopy(raw_record)
    pii_data: dict[str, Any] = {}
    token_map: dict[str, str] = {}
    reverse_map: dict[str, str] = {}
    counters: dict[str, int] = {}

    for path in pii_field_paths:
        val = _get_nested(raw_record, path)
        if val is None or val == "":
            continue
        _set_nested(pii_data, path, val)
        _delete_nested(non_pii, path)

        sval = str(val).strip()
        if sval in reverse_map:
            continue
        prefix = _token_prefix_for_path(path, sval)
        counters[prefix] = counters.get(prefix, 0) + 1
        token = f"{{{{{prefix}_{counters[prefix]}}}}}"
        token_map[token] = sval
        reverse_map[sval] = token

    # Clean empty nested dicts (e.g. contact_details after stripping email/phone/linkedin)
    if isinstance(non_pii.get("contact_details"), dict) and not non_pii["contact_details"]:
        del non_pii["contact_details"]

    return TokenizedContext(
        non_pii_data=non_pii,
        pii_data=pii_data,
        token_map=token_map,
        reverse_map=reverse_map,
    )


def build_token_map_from_pii(pii_data: dict[str, Any], pii_field_paths: list[str]) -> dict[str, str]:
    """Rebuilds deterministic {{TOKEN}} -> raw value mapping from decrypted PII vault payload."""
    token_map: dict[str, str] = {}
    counters: dict[str, int] = {}
    for path in pii_field_paths:
        val = _get_nested(pii_data, path)
        if val is None or val == "":
            continue
        sval = str(val).strip()
        prefix = _token_prefix_for_path(path, sval)
        counters[prefix] = counters.get(prefix, 0) + 1
        token = f"{{{{{prefix}_{counters[prefix]}}}}}"
        token_map[token] = sval
    return token_map


def scrub_text_with_tokens(text: str, reverse_map: dict[str, str] | None = None) -> str:
    """
    Ensures no raw PII leaks into external LLM prompts: replaces known PII values
    and runs regex sweep for residual emails, phones, and LinkedIn profile URLs.
    """
    out = text
    if reverse_map:
        for raw, tok in sorted(reverse_map.items(), key=lambda x: len(x[0]), reverse=True):
            if raw:
                out = out.replace(raw, tok)

    out = LINKEDIN_RE.sub("{{LINKEDIN_REDACTED}}", out)
    out = EMAIL_RE.sub("{{EMAIL_REDACTED}}", out)
    out = PHONE_RE.sub("{{PHONE_REDACTED}}", out)
    return out


def rehydrate_text(tokenized_text: str, token_map: dict[str, str]) -> str:
    """Re-hydrates ephemeral tokens strictly inside authorized UI views or post-approval dispatch."""
    out = tokenized_text
    for tok, raw in token_map.items():
        out = out.replace(tok, raw)
    return out
