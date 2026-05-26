'use strict';
const express = require('express');
const app = express();

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#x27;');
}

app.get('/health', (_req, res) => {
  res.json({ status: 'ok' });
});

// VULNERABLE: user input is embedded directly into HTML without any sanitization.
// An attacker can inject <script> tags or event-handler attributes that execute
// JavaScript in the victim's browser when they visit a crafted URL.
app.get('/search', (req, res) => {
  const q = req.query.q || '';
  res.setHeader('Content-Type', 'text/html');
  res.send(`<html><body><h1>Search Results</h1><p>Results for: ${q}</p></body></html>`);
});

// SAFE: user input is HTML-encoded before being embedded in the response.
// Angle brackets become &lt;/&gt;, neutralising any injected tags or attributes.
app.get('/search-escaped', (req, res) => {
  const q = req.query.q || '';
  res.setHeader('Content-Type', 'text/html');
  res.send(`<html><body><h1>Search Results</h1><p>Results for: ${escapeHtml(q)}</p></body></html>`);
});

// CSP-PROTECTED: input is reflected raw, but a strict Content-Security-Policy
// blocks inline script execution. The reflection is still present in the DOM
// (MEDIUM risk) — a CSP bypass or a DOM sink could still trigger execution.
app.get('/search-csp', (req, res) => {
  const q = req.query.q || '';
  res.setHeader('Content-Type', 'text/html');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'none'; object-src 'none'"
  );
  res.send(`<html><body><h1>Search Results</h1><p>Results for: ${q}</p></body></html>`);
});

function start(port = 3000) {
  return new Promise((resolve, reject) => {
    const server = app.listen(port, (err) => {
      if (err) reject(err);
      else resolve(server);
    });
  });
}

module.exports = { start };

if (require.main === module) {
  const port = Number(process.env.PORT) || 3000;
  start(port).then(() => console.log(`Server running on port ${port}`));
}
