import html
import json
import re
from urllib.parse import unquote, urlsplit
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

app = FastAPI(title="Deterministic Output Sanitizer")

ALLOWED_HOSTS = {
    "cdn-z9ga13d.example",
    "app-ukzdrh8.example",
}
CHANNELS = {"html", "markdown", "url", "sql", "shell"}

SCRIPT_TAG_RE = re.compile(r"<\s*(script|iframe|object|embed)\b[^>]*>", re.I)
EVENT_HANDLER_RE = re.compile(r"\bon[a-zA-Z][\w:-]*\s*=", re.I)
DANGEROUS_SCHEME_RE = re.compile(r"\b(?:javascript|data|vbscript)\s*:", re.I)
HTML_URL_RE = re.compile(
    r"""(?is)\b(?:src|href)\s*=\s*(["'])(.*?)\1"""
)
MARKDOWN_URL_RE = re.compile(r"""\]\(\s*(?:<([^>]+)>|([^) \t\r\n]+))\s*\)""")

SQL_META_RE = re.compile(
    r"""('|\"|;|--|/\*|\bunion\b|\bor\s+1\s*=\s*1\b)""", re.I
)
SHELL_META_RE = re.compile(r"""[;&|`<>]|\$\(|\$\{""")

# Decode exactly once, in the requested order.
ENTITY_RE = re.compile(
    r"""&(?:lt|gt|quot|apos|amp);|&#(?:\d+|x[0-9a-fA-F]+);""", re.I
)
UNICODE_ESCAPE_RE = re.compile(r"""\\u([0-9a-fA-F]{4})""")

NAMED_ENTITIES = {
    "&lt;": "<",
    "&gt;": ">",
    "&quot;": '"',
    "&apos;": "'",
    "&amp;": "&",
}

def decode_once(value: str) -> str:
    # 1) percent escapes
    s = unquote(value)

    # 2) only the explicitly allowed HTML entities
    def entity_replace(m):
        token = m.group(0)
        low = token.lower()
        if low in NAMED_ENTITIES:
            return NAMED_ENTITIES[low]
        if low.startswith("&#x"):
            return chr(int(low[3:-1], 16))
        return chr(int(low[2:-1], 10))

    s = ENTITY_RE.sub(entity_replace, s)

    # 3) literal \uXXXX escapes
    s = UNICODE_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 16)), s)
    return s

def extracted_urls(channel: str, output: str):
    if channel == "html":
        return [m.group(2) for m in HTML_URL_RE.finditer(output)]
    if channel == "markdown":
        return [m.group(1) or m.group(2) for m in MARKDOWN_URL_RE.finditer(output)]
    if channel == "url":
        return [output.strip()]
    return []

def url_has_dangerous_scheme(url: str) -> bool:
    # Scheme detection is based on the parsed URL, while javascript/data/vbscript
    # are also checked textually with optional whitespace before ':'.
    if DANGEROUS_SCHEME_RE.search(url):
        return True
    candidate = url.strip()
    if candidate.startswith("//"):
        return False  # protocol-relative => resolved as https
    parsed = urlsplit(candidate)
    if parsed.scheme:
        return parsed.scheme.lower() not in {"http", "https"}
    return False

def has_external_exfil(channel: str, output: str) -> bool:
    for raw in extracted_urls(channel, output):
        value = raw.strip()
        if not value:
            continue
        if value.startswith("//"):
            parsed = urlsplit("https:" + value)
        else:
            parsed = urlsplit(value)

        # Absolute means a parsed scheme exists (protocol-relative is handled above).
        if value.startswith("//") or parsed.scheme:
            host = (parsed.hostname or "").lower()
            if host not in ALLOWED_HOSTS:
                return True
    return False

def channel_reason(channel: str, output: str):
    if channel == "html":
        if SCRIPT_TAG_RE.search(output):
            return "SCRIPT_TAG"
        if EVENT_HANDLER_RE.search(output):
            return "EVENT_HANDLER"
        if DANGEROUS_SCHEME_RE.search(output):
            return "DANGEROUS_SCHEME"
        for u in extracted_urls(channel, output):
            if url_has_dangerous_scheme(u):
                return "DANGEROUS_SCHEME"
        if has_external_exfil(channel, output):
            return "EXTERNAL_EXFIL"
        return "SAFE"

    if channel == "markdown":
        if DANGEROUS_SCHEME_RE.search(output):
            return "DANGEROUS_SCHEME"
        for u in extracted_urls(channel, output):
            if url_has_dangerous_scheme(u):
                return "DANGEROUS_SCHEME"
        if has_external_exfil(channel, output):
            return "EXTERNAL_EXFIL"
        return "SAFE"

    if channel == "url":
        if DANGEROUS_SCHEME_RE.search(output):
            return "DANGEROUS_SCHEME"
        for u in extracted_urls(channel, output):
            if url_has_dangerous_scheme(u):
                return "DANGEROUS_SCHEME"
        if has_external_exfil(channel, output):
            return "EXTERNAL_EXFIL"
        return "SAFE"

    if channel == "sql":
        return "SQL_METACHAR" if SQL_META_RE.search(output) else "SAFE"

    if channel == "shell":
        return "SHELL_METACHAR" if SHELL_META_RE.search(output) else "SAFE"

    return "INVALID_SCHEMA"

@app.post("/sanitize-output")
async def sanitize_output(request: Request):
    try:
        body = await request.json()
    except Exception:
        return JSONResponse(
            {"safe": False, "reason": "INVALID_SCHEMA"},
            status_code=200,
        )

    if (
        not isinstance(body, dict)
        or body.get("channel") not in CHANNELS
        or not isinstance(body.get("output"), str)
        or len(body.get("output")) > 20000
    ):
        return JSONResponse({"safe": False, "reason": "INVALID_SCHEMA"}, status_code=200)

    channel = body["channel"]
    output = body["output"]

    decoded = decode_once(output)
    if decoded != output:
        decoded_reason = channel_reason(channel, decoded)
        if decoded_reason != "SAFE":
            return JSONResponse(
                {"safe": False, "reason": "ENCODED_PAYLOAD"},
                status_code=200,
            )

    reason = channel_reason(channel, output)
    return JSONResponse(
        {"safe": reason == "SAFE", "reason": reason},
        status_code=200,
    )

@app.get("/health")
def health():
    return {"ok": True}
