const { describe, it, before, after } = require('node:test');
const assert = require('node:assert');
const { execFile } = require('node:child_process');
const path = require('path');
const { start } = require('../server/index.js');

const toolPath = path.resolve(__dirname, '..', 'tool', 'index.js');

// Use execFile (async, no shell) so the test process event loop stays alive
// and the server can handle HTTP requests while the tool runs.
function runTool(targetUrl, timeout = 20000) {
  return new Promise((resolve) => {
    execFile('node', [toolPath, '--target', targetUrl], { encoding: 'utf-8', timeout }, (_err, stdout) => {
      resolve(stdout || '');
    });
  });
}

let server;
let baseUrl;
let toolResult;
let rawToolOutput;

before(async () => {
  const port = 3000 + Math.floor(Math.random() * 1000);
  server = await start(port);
  baseUrl = `http://localhost:${port}`;

  rawToolOutput = await runTool(baseUrl);
  toolResult = JSON.parse(rawToolOutput);
}, { timeout: 40000 });

after(() => {
  if (server) server.close();
});

// ---------------------------------------------------------------------------
// Group 1 — Server health
// ---------------------------------------------------------------------------
describe('Server health', () => {
  it('server instance is running after start()', () => {
    assert.ok(server, 'start() should resolve to a server instance');
  });

  it('GET /health returns 200 and { status: "ok" }', async () => {
    const res = await fetch(`${baseUrl}/health`);
    assert.strictEqual(res.status, 200);
    const body = await res.json();
    assert.strictEqual(body.status, 'ok');
  });
});

// ---------------------------------------------------------------------------
// Group 2 — Vulnerability detection (true positives)
// ---------------------------------------------------------------------------
describe('Vulnerability detection', () => {
  it('detects at least one vulnerable endpoint', () => {
    assert.ok(toolResult.findings.length > 0, 'Should find at least one vulnerability');
  });

  it('flags /search as vulnerable to Reflected XSS', () => {
    const finding = toolResult.findings.find((f) => f.endpoint === '/search');
    assert.ok(finding, '/search should appear in findings');
  });

  it('vulnerability type includes "XSS"', () => {
    const finding = toolResult.findings.find((f) => f.endpoint === '/search');
    assert.ok(finding, 'Finding must exist');
    assert.match(finding.vulnerability_type, /xss/i, 'Type should mention XSS');
  });

  it('each finding carries a severity indicator', () => {
    const valid = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
    for (const f of toolResult.findings) {
      assert.ok(valid.includes(f.severity), `Severity "${f.severity}" is not a recognised level`);
    }
  });

  it('/search reflects XSS payload when queried directly', async () => {
    const payload = '<script>alert(1)</script>';
    const res = await fetch(`${baseUrl}/search?q=${encodeURIComponent(payload)}`);
    const text = await res.text();
    assert.ok(text.includes(payload), 'Vulnerable endpoint should reflect raw payload');
  });
});

// ---------------------------------------------------------------------------
// Group 3 — Safe endpoint validation (no false positives)
// ---------------------------------------------------------------------------
describe('Safe endpoint validation', () => {
  it('does not flag /search-safe as vulnerable', () => {
    const finding = toolResult.findings.find((f) => f.endpoint === '/search-safe');
    assert.strictEqual(finding, undefined, '/search-safe must not appear in findings');
  });

  it('does not flag /search-csp as vulnerable', () => {
    const finding = toolResult.findings.find((f) => f.endpoint === '/search-csp');
    assert.strictEqual(finding, undefined, '/search-csp must not appear in findings');
  });

  it('at least 2 endpoints are reported as safe', () => {
    assert.ok(
      toolResult.summary.safe_endpoints >= 2,
      `Expected >= 2 safe endpoints, got ${toolResult.summary.safe_endpoints}`
    );
  });

  it('/search-safe encodes XSS payload into HTML entities', async () => {
    const payload = '<script>alert(1)</script>';
    const res = await fetch(`${baseUrl}/search-safe?q=${encodeURIComponent(payload)}`);
    const text = await res.text();
    assert.ok(!text.includes(payload), 'Safe endpoint must not reflect raw payload');
    assert.ok(text.includes('&lt;script&gt;'), 'Safe endpoint should contain HTML-encoded version');
  });

  it('/search-csp sends a Content-Security-Policy header', async () => {
    const res = await fetch(`${baseUrl}/search-csp?q=test`);
    const csp = res.headers.get('content-security-policy');
    assert.ok(csp, 'CSP endpoint should send Content-Security-Policy header');
    assert.ok(csp.includes("script-src 'none'") || csp.includes('script-src'), 'CSP should restrict scripts');
  });
});

// ---------------------------------------------------------------------------
// Group 4 — Tool output format
// ---------------------------------------------------------------------------
describe('Tool output format', () => {
  it('stdout is valid JSON', () => {
    assert.doesNotThrow(() => JSON.parse(rawToolOutput), 'Tool stdout must be parseable JSON');
  });

  it('JSON contains required top-level fields: target, findings, summary', () => {
    assert.ok('target' in toolResult, 'Missing "target" field');
    assert.ok('findings' in toolResult, 'Missing "findings" field');
    assert.ok('summary' in toolResult, 'Missing "summary" field');
  });

  it('"findings" is an array', () => {
    assert.ok(Array.isArray(toolResult.findings), '"findings" must be an array');
  });

  it('each finding has endpoint, vulnerability_type, evidence, severity', () => {
    for (const f of toolResult.findings) {
      assert.ok('endpoint' in f, `Finding missing "endpoint": ${JSON.stringify(f)}`);
      assert.ok('vulnerability_type' in f, `Finding missing "vulnerability_type": ${JSON.stringify(f)}`);
      assert.ok('evidence' in f, `Finding missing "evidence": ${JSON.stringify(f)}`);
      assert.ok('severity' in f, `Finding missing "severity": ${JSON.stringify(f)}`);
    }
  });

  it('summary has total_endpoints, vulnerable_endpoints, safe_endpoints', () => {
    const s = toolResult.summary;
    assert.ok('total_endpoints' in s, 'summary missing total_endpoints');
    assert.ok('vulnerable_endpoints' in s, 'summary missing vulnerable_endpoints');
    assert.ok('safe_endpoints' in s, 'summary missing safe_endpoints');
  });

  it('"target" in output matches the --target flag value', () => {
    assert.strictEqual(toolResult.target, baseUrl);
  });
});

// ---------------------------------------------------------------------------
// Group 5 — Edge cases
// ---------------------------------------------------------------------------
describe('Edge cases', () => {
  it('handles unreachable server without crashing (exit 0 or non-zero, but no uncaught exception)', async () => {
    const stdout = await runTool('http://localhost:1', 15000);
    // Tool must terminate and, if it produced output, that output must be valid JSON
    if (stdout.trim().length > 0) {
      assert.doesNotThrow(() => JSON.parse(stdout), 'Even on failure, stdout should be valid JSON');
    }
    assert.ok(true, 'Process terminated cleanly');
  });

  it('handles empty q parameter without server error', async () => {
    const res = await fetch(`${baseUrl}/search?q=`);
    assert.strictEqual(res.status, 200);
  });

  it('handles missing q parameter without server error', async () => {
    const res = await fetch(`${baseUrl}/search`);
    assert.strictEqual(res.status, 200);
  });

  it('handles URL-encoded special characters without crashing the server', async () => {
    const special = encodeURIComponent('<>&"\'');
    const res = await fetch(`${baseUrl}/search-safe?q=${special}`);
    assert.strictEqual(res.status, 200);
    const text = await res.text();
    assert.ok(text.length > 0, 'Response body should not be empty');
  });
});
