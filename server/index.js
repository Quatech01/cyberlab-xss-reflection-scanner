const express = require('express');

const app = express();

// HTML entity encoder — converts dangerous characters to safe representations
function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#x27;');
}

app.get('/health', (req, res) => {
  res.json({ status: 'ok' });
});

// VULNERABLE: reflects the raw query string directly into HTML.
// An attacker submitting q=<script>alert(1)</script> causes the browser to
// execute arbitrary JavaScript. This is a textbook Reflected XSS flaw.
app.get('/search', (req, res) => {
  const q = req.query.q || '';
  res.setHeader('Content-Type', 'text/html');
  res.send(`<!DOCTYPE html>
<html>
  <head><title>Search</title></head>
  <body>
    <h1>Search Results</h1>
    <p>You searched for: ${q}</p>
  </body>
</html>`);
});

// SAFE: HTML-encodes every character that has special meaning in HTML before
// inserting user input into the page. Even if the payload is submitted, the
// browser renders it as literal text rather than executing it.
app.get('/search-safe', (req, res) => {
  const q = escapeHtml(req.query.q || '');
  res.setHeader('Content-Type', 'text/html');
  res.send(`<!DOCTYPE html>
<html>
  <head><title>Search (Safe)</title></head>
  <body>
    <h1>Search Results</h1>
    <p>You searched for: ${q}</p>
  </body>
</html>`);
});

// SAFE WITH CSP: Combines HTML encoding (defense-in-depth) with a strict
// Content-Security-Policy that blocks all inline script execution. Even if
// encoding were somehow bypassed, the browser's CSP enforcement prevents
// the payload from running.
app.get('/search-csp', (req, res) => {
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'none'; object-src 'none'"
  );
  const q = escapeHtml(req.query.q || '');
  res.setHeader('Content-Type', 'text/html');
  res.send(`<!DOCTYPE html>
<html>
  <head><title>Search (CSP)</title></head>
  <body>
    <h1>Search Results (CSP Protected)</h1>
    <p>You searched for: ${q}</p>
  </body>
</html>`);
});

function start(port = 3000) {
  return new Promise((resolve) => {
    const server = app.listen(port, () => resolve(server));
  });
}

module.exports = { start };

if (require.main === module) {
  start(3000).then(() => console.log('Server running on http://localhost:3000'));
}
