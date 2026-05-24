# XSS Reflection Scanner

A tool that probes HTTP endpoints for reflected cross-site scripting (XSS) vulnerabilities by injecting common payloads and checking whether they appear unescaped in the response body.

---

## What This Demonstrates

**Reflected XSS** occurs when a web application takes user-supplied input (a query parameter, form field, or URL segment), embeds it directly into the HTML response without encoding it, and sends that response back to the same user. The browser receives a page that contains executable JavaScript supplied by an attacker — if the victim can be tricked into visiting a crafted URL, their browser runs the attacker's code in the context of the vulnerable origin.

This project contrasts three approaches side by side:

| Endpoint | Technique | Vulnerable? |
|---|---|---|
| `/search` | Raw reflection — no encoding | Yes |
| `/search-safe` | HTML entity encoding | No |
| `/search-csp` | HTML encoding + strict CSP | No |

The scanner demonstrates that detecting reflected XSS is mechanical: submit a payload, look for it verbatim in the response. Fixing it is equally straightforward: encode output before inserting it into HTML.

---

## How It Works

```
┌──────────────────┐       XSS payloads        ┌───────────────────────┐
│   tool/index.js  │  ──────────────────────>  │  server/index.js      │
│  (scanner)       │  <──────────────────────  │  /search  (vuln)      │
│                  │       HTML response        │  /search-safe (safe)  │
│  Checks: is the  │                           │  /search-csp  (safe)  │
│  payload in the  │                           └───────────────────────┘
│  response body?  │
└──────────────────┘
        |
        v
   JSON findings
   + stderr summary
```

1. **Demo server** (`server/index.js`) — an Express app with three search endpoints that each handle user input differently.
2. **Scanner tool** (`tool/index.js`) — sends 5 XSS payloads to each endpoint using only Node.js built-in `http`/`https` modules, then checks whether the raw payload appears in the response body.
3. **Test suite** (`tests/test.js`) — starts the server on a random port, runs the scanner against it, and verifies: server health, true-positive detection, no false positives on safe endpoints, output format correctness, and edge-case resilience.

---

## Quick Start

```bash
# Install server dependencies
cd repos/xss-reflection-scanner/server
npm install

# Start the demo server (optional — tests start it automatically)
node index.js

# In a second terminal: run the scanner
cd ../tool
node index.js --target http://localhost:3000

# Run the full test suite
cd ../tests
npm test
```

---

## Example Output

```json
{
  "target": "http://localhost:3000",
  "timestamp": "2026-05-24T14:00:00.000Z",
  "findings": [
    {
      "endpoint": "/search",
      "vulnerability_type": "Reflected XSS",
      "severity": "HIGH",
      "evidence": "Payload found verbatim in response body without HTML encoding",
      "payloads_reflected": [
        "<script>alert(1)</script>",
        "<img src=x onerror=alert(1)>",
        "<svg onload=alert(1)>",
        "\"><script>alert(xss)</script>",
        "<script>document.cookie</script>"
      ],
      "payload_count": 5
    }
  ],
  "summary": {
    "total_endpoints": 3,
    "vulnerable_endpoints": 1,
    "safe_endpoints": 2,
    "total_payloads_tested": 15
  }
}
```

Stderr human-readable output:

```
=== XSS Reflection Scanner ===
Target : http://localhost:3000
Scanned: 3 endpoints, 15 payload tests
Vulnerable: 1  |  Safe: 2

Vulnerable endpoints:
  [HIGH] /search — Reflected XSS
         Payload found verbatim in response body without HTML encoding
```

---

## Key Takeaways

- **The root cause is output encoding, not input validation.** You cannot reliably block all XSS payloads at the input stage — there are too many encoding tricks. The correct fix is to HTML-encode every piece of user-controlled data before inserting it into HTML context.
- **Context matters.** HTML encoding is correct for HTML text nodes and attribute values. JavaScript context requires JavaScript escaping; URL context requires percent-encoding. Using the wrong encoder for the wrong context still leaves you vulnerable.
- **CSP is a second line of defence, not a substitute.** A strict `Content-Security-Policy: script-src 'none'` header prevents inline script execution even if encoding is forgotten. But CSP can be misconfigured or bypassed; encoding must remain the primary control.
- **Reflection is easy to detect mechanically.** This scanner uses the simplest possible strategy: submit payload, look for it in the response. Real-world scanners use the same core idea with more sophisticated payload encoding and DOM-based detection.

---

## Further Reading

- [OWASP: Cross Site Scripting (XSS)](https://owasp.org/www-community/attacks/xss/)
- [OWASP XSS Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)
- [MDN: Content Security Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP)
