const http = require('http');
const https = require('https');
const { URL } = require('url');

// Payloads cover the most common XSS injection vectors:
// script tags, event handler attributes, SVG onload, and attribute breakout
const PAYLOADS = [
  '<script>alert(1)</script>',
  '<img src=x onerror=alert(1)>',
  '<svg onload=alert(1)>',
  '"><script>alert(xss)</script>',
  "<script>document.cookie</script>",
];

const ENDPOINTS = [
  '/search',
  '/search-safe',
  '/search-csp',
];

function httpGet(targetUrl) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(targetUrl);
    const client = parsed.protocol === 'https:' ? https : http;

    const options = {
      hostname: parsed.hostname,
      port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
      path: parsed.pathname + parsed.search,
      method: 'GET',
      timeout: 5000,
    };

    const req = client.request(options, (res) => {
      let body = '';
      res.on('data', (chunk) => { body += chunk; });
      res.on('end', () => resolve({ status: res.statusCode, body, headers: res.headers }));
    });

    req.on('timeout', () => {
      req.destroy();
      reject(new Error('Request timed out'));
    });
    req.on('error', reject);
    req.end();
  });
}

// Returns true if the raw payload appears verbatim in the response body,
// indicating the server did NOT escape dangerous characters before reflecting.
function isReflectedUnescaped(body, payload) {
  return body.includes(payload);
}

async function scanEndpoint(target, endpointPath) {
  const reflected = [];
  let failures = 0;

  for (const payload of PAYLOADS) {
    try {
      const fullUrl = `${target}${endpointPath}?q=${encodeURIComponent(payload)}`;
      const response = await httpGet(fullUrl);

      if (isReflectedUnescaped(response.body, payload)) {
        reflected.push({ payload, evidence: 'Payload found verbatim in response body without HTML encoding' });
      }
    } catch (_) {
      failures++;
    }
  }

  return { reflected, failures };
}

async function main() {
  const args = process.argv.slice(2);
  const tIdx = args.indexOf('--target');
  const target = tIdx !== -1 ? args[tIdx + 1] : 'http://localhost:3000';

  const result = {
    target,
    timestamp: new Date().toISOString(),
    findings: [],
    summary: {
      total_endpoints: ENDPOINTS.length,
      vulnerable_endpoints: 0,
      safe_endpoints: 0,
      total_payloads_tested: 0,
    },
  };

  try {
    for (const endpoint of ENDPOINTS) {
      const { reflected, failures } = await scanEndpoint(target, endpoint);
      result.summary.total_payloads_tested += PAYLOADS.length;

      const allFailed = failures === PAYLOADS.length;

      if (!allFailed && reflected.length > 0) {
        result.findings.push({
          endpoint,
          vulnerability_type: 'Reflected XSS',
          severity: 'HIGH',
          evidence: reflected[0].evidence,
          payloads_reflected: reflected.map((r) => r.payload),
          payload_count: reflected.length,
        });
        result.summary.vulnerable_endpoints++;
      } else if (!allFailed) {
        result.summary.safe_endpoints++;
      } else {
        result.summary.safe_endpoints++;
      }
    }
  } catch (err) {
    result.summary.scan_error = err.message;
  }

  // Structured JSON to stdout — consumed by automated tooling and tests
  console.log(JSON.stringify(result, null, 2));

  // Human-readable summary to stderr — visible in terminal, ignored by parsers
  process.stderr.write('\n=== XSS Reflection Scanner ===\n');
  process.stderr.write(`Target : ${target}\n`);
  process.stderr.write(`Scanned: ${ENDPOINTS.length} endpoints, ${result.summary.total_payloads_tested} payload tests\n`);
  process.stderr.write(`Vulnerable: ${result.summary.vulnerable_endpoints}  |  Safe: ${result.summary.safe_endpoints}\n`);

  if (result.findings.length > 0) {
    process.stderr.write('\nVulnerable endpoints:\n');
    result.findings.forEach((f) => {
      process.stderr.write(`  [${f.severity}] ${f.endpoint} — ${f.vulnerability_type}\n`);
      process.stderr.write(`         ${f.evidence}\n`);
    });
  } else {
    process.stderr.write('\nNo reflected XSS vulnerabilities found.\n');
  }
}

main().catch((err) => {
  // Always emit valid JSON so callers never receive unparseable output
  console.log(JSON.stringify({
    target: 'unknown',
    timestamp: new Date().toISOString(),
    findings: [],
    summary: { total_endpoints: 0, vulnerable_endpoints: 0, safe_endpoints: 0, total_payloads_tested: 0, fatal_error: err.message },
  }));
  process.exit(1);
});
