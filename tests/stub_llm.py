"""Stub OpenAI-compatible endpoint used by tests and manual verification.

Answers /v1/chat/completions with a canned markdown explanation, so the whole
reconx explain pipeline (prompt build → HTTP → cache → render) can be exercised
without spending tokens or needing a real key.
"""

from __future__ import annotations

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

REPLY = """## What this is
The evidence shows takeover candidates: CNAME records pointing at third-party
services. This is a hosting claim problem, not a code defect.

## Why it matters
Whoever registers the unclaimed resource serves content under the company's
domain, which breaks cookie scoping and CSP allow-lists at once.

## How to verify (safe, minimal)
1. `dig host CNAME` and confirm the target service.
2. Request the host and match the provider's not-found signature.
3. Check the apex cookie domain and CSP before claiming impact.

## Escalation path
Cookie on .apex → session theft. In CSP → bypass on the main app.

## False-positive traps
A live service behind the CNAME is not a takeover.

## Likely severity + WSTG id
Medium alone, High with cookies/OAuth; WSTG-CONF-10.

## Next recon step
Run phase 13 against the full subs_all.txt, then confirm each candidate by hand."""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        length = int(self.headers.get("content-length", "0") or 0)
        body = self.rfile.read(length)
        try:
            payload = json.loads(body or b"{}")
        except json.JSONDecodeError:
            payload = {}
        sys.stderr.write(f"[stub] model={payload.get('model')} "
                         f"msgs={len(payload.get('messages', []))}\n")
        out = {
            "model": payload.get("model", "stub"),
            "choices": [{"index": 0, "message": {"role": "assistant", "content": REPLY},
                         "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 1200, "completion_tokens": 300, "total_tokens": 1500},
        }
        data = json.dumps(out).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8899
    print(f"stub LLM on http://127.0.0.1:{port}/v1", flush=True)
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
