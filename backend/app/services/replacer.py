from __future__ import annotations

import re
from typing import Any


DIRECTIONS = {"request", "response", "both"}
LOCATIONS = {"url", "headers", "body"}
_BINARY_CONTENT_TYPES = (
    "application/octet-stream",
    "application/pdf",
    "application/zip",
    "application/gzip",
    "application/x-protobuf",
    "application/x-protobuffer",
    "audio/",
    "font/",
    "image/",
    "video/",
)


def normalize_rule(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, dict):
        return None
    rule_id = str(value.get("id", "")).strip()
    search = value.get("search")
    replacement = value.get("replacement")
    direction = str(value.get("direction", "")).lower()
    locations = value.get("locations", [])
    if not rule_id or not isinstance(search, str) or not search:
        return None
    if not isinstance(replacement, str) or direction not in DIRECTIONS:
        return None
    if not isinstance(locations, list):
        return None
    normalized_locations = [
        location
        for location in (str(item).lower() for item in locations)
        if location in LOCATIONS
    ]
    normalized_locations = list(dict.fromkeys(normalized_locations))
    if not normalized_locations:
        return None
    return {
        "id": rule_id,
        "search": search,
        "replacement": replacement,
        "direction": direction,
        "case_sensitive": bool(value.get("case_sensitive", False)),
        "locations": normalized_locations,
        "enabled": bool(value.get("enabled", True)),
    }


def normalize_rules(values: Any) -> list[dict[str, Any]]:
    if not isinstance(values, list):
        return []
    rules = []
    seen = set()
    for value in values:
        rule = normalize_rule(value)
        if rule is None or rule["id"] in seen:
            continue
        seen.add(rule["id"])
        rules.append(rule)
    return rules


def apply_request_replacements(
    rules: list[dict[str, Any]],
    url: str,
    headers: dict[str, str],
    body: bytes,
) -> tuple[str, dict[str, str], bytes, bool]:
    changed = False
    current_url = url
    current_headers = dict(headers)
    current_body = body
    for rule in normalize_rules(rules):
        if not rule["enabled"] or rule["direction"] not in {"request", "both"}:
            continue
        if "url" in rule["locations"]:
            updated_url = _replace(current_url, rule)
            changed = changed or updated_url != current_url
            current_url = updated_url
        if "headers" in rule["locations"]:
            updated_headers = _replace_headers(current_headers, rule)
            changed = changed or updated_headers != current_headers
            current_headers = updated_headers
        if "body" in rule["locations"] and not _has_content_encoding(current_headers):
            updated_body = _replace_body(current_body, current_headers, rule)
            if updated_body != current_body:
                changed = True
                current_body = updated_body
                current_headers = _with_content_length(current_headers, len(current_body))
    return current_url, current_headers, current_body, changed


def apply_response_replacements(
    rules: list[dict[str, Any]],
    headers: dict[str, str],
    body: bytes,
) -> tuple[dict[str, str], bytes, bool]:
    changed = False
    current_headers = dict(headers)
    current_body = body
    for rule in normalize_rules(rules):
        if not rule["enabled"] or rule["direction"] not in {"response", "both"}:
            continue
        if "headers" in rule["locations"]:
            updated_headers = _replace_headers(current_headers, rule)
            changed = changed or updated_headers != current_headers
            current_headers = updated_headers
        if "body" in rule["locations"]:
            # httpx exposes a decoded response body even when Content-Encoding is present.
            updated_body = _replace_body(current_body, current_headers, rule)
            if updated_body != current_body:
                changed = True
                current_body = updated_body
                current_headers = _with_content_length(current_headers, len(current_body))
    return current_headers, current_body, changed


def _replace(value: str, rule: dict[str, Any]) -> str:
    if rule["case_sensitive"]:
        return value.replace(rule["search"], rule["replacement"])
    pattern = re.compile(re.escape(rule["search"]), re.IGNORECASE)
    return pattern.sub(lambda _match: rule["replacement"], value)


def _replace_headers(headers: dict[str, str], rule: dict[str, Any]) -> dict[str, str]:
    return {
        _replace(str(name), rule): _replace(str(value), rule)
        for name, value in headers.items()
    }


def _replace_body(body: bytes, headers: dict[str, str], rule: dict[str, Any]) -> bytes:
    if not body or _is_binary_content(headers):
        return body
    charset = _body_charset(headers)
    try:
        text = body.decode(charset)
    except (LookupError, UnicodeDecodeError):
        return body
    updated = _replace(text, rule)
    if updated == text:
        return body
    try:
        return updated.encode(charset)
    except (LookupError, UnicodeEncodeError):
        return body


def _header_value(headers: dict[str, str], name: str) -> str:
    for key, value in headers.items():
        if key.lower() == name.lower():
            return str(value)
    return ""


def _body_charset(headers: dict[str, str]) -> str:
    content_type = _header_value(headers, "Content-Type")
    match = re.search(r"(?:^|;)\s*charset\s*=\s*[\"']?([^;\"']+)", content_type, re.IGNORECASE)
    return match.group(1).strip() if match else "utf-8"


def _is_binary_content(headers: dict[str, str]) -> bool:
    content_type = _header_value(headers, "Content-Type").lower().split(";", 1)[0].strip()
    return any(content_type == item or (item.endswith("/") and content_type.startswith(item)) for item in _BINARY_CONTENT_TYPES)


def _has_content_encoding(headers: dict[str, str]) -> bool:
    encoding = _header_value(headers, "Content-Encoding").strip().lower()
    return bool(encoding and encoding != "identity")


def _with_content_length(headers: dict[str, str], size: int) -> dict[str, str]:
    updated = dict(headers)
    for key in list(updated):
        if key.lower() == "content-length":
            updated[key] = str(size)
            break
    return updated
