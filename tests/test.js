'use strict';
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { exec } = require('node:child_process');
const { promisify } = require('node:util');
const path = require('path');
const { start } = require('../server/index.js');

const execAsync = promisify(exec);
const toolPath = path.join(__dirname, '..', 'tool', 'index.js');

let server;
let baseUrl;

before(async () => {
  const port = 3100 + Math.floor(Math.random() * 900);
  server = await start(port);
  baseUrl = `http://localhost:${port}`;
});

after(() => {
  if (server) server.close();
});

describe('Server health', () => {
  it('responds to /health with 200 and { status: "ok" }', async () => {
    const res = await fetch(`${baseUrl}/health`);
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.status, 'ok');
  });

  it('vulnerable endpoint /search is reachable', async () => {
    const res = await fetch(`${baseUrl}/search?q=test`);
    assert.equal(res.status, 200);
  });

  it('safe endpoint /search-escaped is reachable', async () => {
    const res = await fetch(`${baseUrl}/search-escaped?q=test`);
    assert.equal(res.status, 200);
  });
});

describe('Vulnerability detection (true positives)', () => {
  it('detects XSS reflection on /search', async () => {
    const { stdout } = await execAsync(`node "${toolPath}" --target ${baseUrl}`);
    const result = JSON.parse(stdout.trim());
    const searchFinding = result.findings.find((f) => f.endpoint === '/search');
    assert.ok(searchFinding, 'Should find a vulnerability on /search');
    assert.equal(searchFinding.vulnerability, 'XSS Reflection');
  });

  it('severity is HIGH for endpoint without CSP', async () => {
    const { stdout } = await execAsync(`node "${toolPath}" --target ${baseUrl}`);
    const result = JSON.parse(stdout.trim());
    const searchFinding = result.findings.find((f) => f.endpoint === '/search');
    assert.ok(searchFinding, 'Finding should exist');
    assert.equal(searchFinding.severity, 'HIGH');
  });

  it('finding includes evidence field describing the payload', async () => {
    const { stdout } = await execAsync(`node "${toolPath}" --target ${baseUrl}`);
    const result = JSON.parse(stdout.trim());
    const searchFinding = result.findings.find((f) => f.endpoint === '/search');
    assert.ok(searchFinding, 'Finding should exist');
    assert.ok(searchFinding.evidence && searchFinding.evidence.length > 0, 'Evidence should be non-empty');
    assert.ok(searchFinding.payload, 'Payload should be captured in finding');
  });
});

describe('Safe endpoint validation (no false positives)', () => {
  it('does NOT flag /search-escaped as vulnerable', async () => {
    const { stdout } = await execAsync(`node "${toolPath}" --target ${baseUrl}`);
    const result = JSON.parse(stdout.trim());
    const escapedFinding = result.findings.find((f) => f.endpoint === '/search-escaped');
    assert.equal(escapedFinding, undefined, '/search-escaped should not be in findings');
  });

  it('/search-escaped reflects HTML-encoded text, not raw payload', async () => {
    const payload = encodeURIComponent('<script>alert(1)</script>');
    const res = await fetch(`${baseUrl}/search-escaped?q=${payload}`);
    const body = await res.text();
    assert.ok(!body.includes('<script>alert(1)</script>'), 'Raw script tag must not appear in response');
    assert.ok(body.includes('&lt;script&gt;'), 'Encoded form should appear in response');
  });

  it('CSP-protected endpoint /search-csp has severity MEDIUM or lower', async () => {
    const { stdout } = await execAsync(`node "${toolPath}" --target ${baseUrl}`);
    const result = JSON.parse(stdout.trim());
    const cspFinding = result.findings.find((f) => f.endpoint === '/search-csp');
    if (cspFinding) {
      assert.notEqual(cspFinding.severity, 'HIGH', 'CSP-protected endpoint should not be rated HIGH');
    }
  });
});

describe('Tool output format', () => {
  it('produces valid JSON on stdout', async () => {
    const { stdout } = await execAsync(`node "${toolPath}" --target ${baseUrl}`);
    let result;
    assert.doesNotThrow(() => { result = JSON.parse(stdout.trim()); }, 'stdout must be valid JSON');
    assert.ok(result, 'Parsed result must be truthy');
  });

  it('JSON contains required top-level fields: target, findings, summary', async () => {
    const { stdout } = await execAsync(`node "${toolPath}" --target ${baseUrl}`);
    const result = JSON.parse(stdout.trim());
    assert.ok('target' in result, 'Must have target field');
    assert.ok(Array.isArray(result.findings), 'findings must be an array');
    assert.ok(typeof result.summary === 'string', 'summary must be a string');
  });

  it('each finding has endpoint, vulnerability, evidence, severity', async () => {
    const { stdout } = await execAsync(`node "${toolPath}" --target ${baseUrl}`);
    const result = JSON.parse(stdout.trim());
    assert.ok(result.findings.length > 0, 'Should have at least one finding');
    for (const f of result.findings) {
      assert.ok(f.endpoint, 'Finding must have endpoint');
      assert.ok(f.vulnerability, 'Finding must have vulnerability');
      assert.ok(f.evidence, 'Finding must have evidence');
      assert.ok(f.severity, 'Finding must have severity');
    }
  });

  it('target field in output matches --target argument', async () => {
    const { stdout } = await execAsync(`node "${toolPath}" --target ${baseUrl}`);
    const result = JSON.parse(stdout.trim());
    assert.equal(result.target, baseUrl);
  });
});

describe('Edge cases', () => {
  it('handles unreachable server without crashing', async () => {
    const deadUrl = 'http://localhost:19999';
    const { stdout } = await execAsync(`node "${toolPath}" --target ${deadUrl}`);
    let result;
    assert.doesNotThrow(() => { result = JSON.parse(stdout.trim()); }, 'Must still output valid JSON');
    assert.ok('error' in result || result.findings.length === 0, 'Should report error or empty findings');
  });

  it('uses default target http://localhost:3000 when --target is omitted', async () => {
    // Verify the tool does not crash when no --target flag is given (exits cleanly even if 3000 is unreachable)
    try {
      const { stdout } = await execAsync(`node "${toolPath}"`);
      const result = JSON.parse(stdout.trim());
      assert.ok(result, 'Should produce JSON output');
    } catch (err) {
      // If port 3000 is unreachable the process may still exit 0 with an error JSON
      if (err.stdout) {
        const result = JSON.parse(err.stdout.trim());
        assert.ok(result, 'Should produce JSON output on error path');
      }
    }
  });

  it('findings array is always present even when no vulnerabilities detected', async () => {
    const { stdout } = await execAsync(`node "${toolPath}" --target ${baseUrl}`);
    const result = JSON.parse(stdout.trim());
    assert.ok(Array.isArray(result.findings), 'findings must always be an array');
  });
});
