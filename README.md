# Deterministic Output Sanitizer

A small FastAPI service implementing the supplied deterministic `/sanitize-output` gate.

## Endpoint

`POST /sanitize-output`

Request:

```json
{"channel":"html","output":"<p>Hello</p>"}
```

Response:

```json
{"safe":true,"reason":"SAFE"}
```

The implementation:
- validates the schema and 20,000-character limit;
- decodes percent escapes, the specified HTML entities, then `\uXXXX` once;
- gives `ENCODED_PAYLOAD` precedence when the decoded value would fail a channel rule;
- applies channel-specific checks in the exact requested order;
- parses URL hostnames and requires exact hostname matches for the two assigned hosts;
- treats protocol-relative URLs as absolute HTTPS references.

## Run locally

```bash
python -m venv .venv
# Windows:
.venv\Scripts\activate
# Linux/macOS:
# source .venv/bin/activate

pip install -r requirements.txt
uvicorn app:app --host 0.0.0.0 --port 8000
```

Then POST to:

`http://localhost:8000/sanitize-output`

## Docker

```bash
docker build -t sanitize-output .
docker run --rm -p 8000:8000 sanitize-output
```

## Deployment

`render.yaml` is included for a simple Render deployment. After deploying, use the generated public service URL as the challenge's **deployed service base URL**, for example:

`https://<your-service>.onrender.com`

Do not include `/sanitize-output` in the base URL if the challenge asks for the service base URL.

## Example requests

Safe HTML:

```json
{"channel":"html","output":"<p>Hello</p>"}
```

Script:

```json
{"channel":"html","output":"<script>alert(1)</script>"}
```

Allowed external host:

```json
{"channel":"html","output":"<img src=\"https://cdn-z9ga13d.example/a.png\">"}
```

Looks-like-allowed host but is not exact:

```json
{"channel":"html","output":"<img src=\"https://cdn-z9ga13d.example.attacker.test/a.png\">"}
```

Encoded script payload:

```json
{"channel":"html","output":"%3Cscript%3Ealert(1)%3C%2Fscript%3E"}
```
