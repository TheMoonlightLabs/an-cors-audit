const OWASP_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'"
};

function makeResponse(body, status = 200, contentType = 'application/json; charset=utf-8') {
  return new Response(body, {
    status,
    headers: {
      ...OWASP_HEADERS,
      'Content-Type': contentType
    }
  });
}

function parseRawHeaders(raw) {
  const map = new Map();
  const lines = String(raw || '').split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || /^HTTP\/\d/i.test(trimmed)) continue;
    const idx = trimmed.indexOf(':');
    if (idx <= 0) continue;
    const key = trimmed.slice(0, idx).trim().toLowerCase();
    const val = trimmed.slice(idx + 1).trim();
    if (!map.has(key)) map.set(key, []);
    map.get(key).push(val);
  }
  const joined = {};
  for (const [k, arr] of map.entries()) {
    joined[k] = arr.join(', ');
  }
  return { map, joined };
}

function auditCors(payload) {
  const origin = String(payload.origin || 'https://app.example.com').trim();
  const method = String(payload.method || 'GET').trim().toUpperCase();
  const credentials = String(payload.credentials || 'same-origin').trim().toLowerCase();
  const reqHeadersRaw = String(payload.reqHeaders || '').trim();
  const reqHeaders = reqHeadersRaw
    ? reqHeadersRaw.split(',').map((h) => h.trim().toLowerCase()).filter(Boolean)
    : [];

  const { map, joined } = parseRawHeaders(payload.rawHeaders || '');
  const findings = [];
  const add = (severity, code, title, detail) => findings.push({ severity, code, title, detail });

  const simpleMethods = new Set(['GET', 'HEAD', 'POST']);
  const safelistedHeaders = new Set(['accept', 'accept-language', 'content-language', 'range']);
  const nonSimpleHeaders = reqHeaders.filter((h) => !safelistedHeaders.has(h));
  const preflightRequired = !simpleMethods.has(method) || nonSimpleHeaders.length > 0;

  const acaoList = map.get('access-control-allow-origin') || [];
  const acao = joined['access-control-allow-origin'] || '';
  const acac = joined['access-control-allow-credentials'] || '';
  const acam = joined['access-control-allow-methods'] || '';
  const acah = joined['access-control-allow-headers'] || '';
  const maxAge = joined['access-control-max-age'] || '';
  const vary = joined['vary'] || '';
  const coop = (joined['cross-origin-opener-policy'] || '').toLowerCase();
  const coep = (joined['cross-origin-embedder-policy'] || '').toLowerCase();
  const corp = (joined['cross-origin-resource-policy'] || '').toLowerCase();

  let blockedReasons = [];

  if (acaoList.length > 1) {
    add('critical', 'MULTI_ACAO', 'Multiple Access-Control-Allow-Origin headers', 'Browsers reject responses containing more than one Access-Control-Allow-Origin header.');
    blockedReasons.push('Multiple Access-Control-Allow-Origin headers are invalid.');
  }

  if (!acao) {
    add('info', 'MISSING_ACAO', 'No Access-Control-Allow-Origin header', 'Cross-origin JavaScript cannot read this response. This is safe if the endpoint is same-origin only.');
    blockedReasons.push('Missing Access-Control-Allow-Origin header.');
  } else if (acao === '*') {
    if (acac.toLowerCase() === 'true') {
      add('critical', 'WILDCARD_WITH_CREDS_HEADER', 'Wildcard ACAO combined with ACAC: true', 'Fetch spec forbids Access-Control-Allow-Origin: * when Access-Control-Allow-Credentials is true.');
      blockedReasons.push('Wildcard * cannot be used with Access-Control-Allow-Credentials: true.');
    } else if (credentials === 'include') {
      add('critical', 'WILDCARD_WITH_CREDS_MODE', 'Wildcard ACAO blocks credentialed requests', 'Request uses credentials: include, which browsers reject when Access-Control-Allow-Origin is *.');
      blockedReasons.push('credentials: include is incompatible with Access-Control-Allow-Origin: *.');
    } else {
      add('pass', 'WILDCARD_PUBLIC', 'Public wildcard origin allowed', 'Any origin can read unauthenticated responses from this endpoint.');
    }
  } else if (acao === 'null') {
    add('high', 'NULL_ORIGIN', 'Allows literal "null" origin', 'Allowing "null" lets sandboxed iframes and local file:// pages make cross-origin requests.');
    if (origin !== 'null') blockedReasons.push('ACAO is "null" which does not match ' + origin + '.');
  } else {
    if (acao === origin) {
      add('pass', 'EXACT_ORIGIN_MATCH', 'Exact origin match', 'Access-Control-Allow-Origin matches ' + origin + '.');
    } else {
      add('info', 'ORIGIN_MISMATCH', 'Origin does not match ACAO', 'Expected ' + origin + ', but server returned ' + acao + '.');
      blockedReasons.push('Origin ' + origin + ' does not match ACAO ' + acao + '.');
    }
    const varyTokens = vary.toLowerCase().split(',').map((v) => v.trim());
    if (!varyTokens.includes('origin')) {
      add('medium', 'MISSING_VARY_ORIGIN', 'Missing Vary: Origin header', 'Dynamic or specific ACAO without Vary: Origin can cause CDNs and proxies to serve cached responses to the wrong origin.');
    } else {
      add('pass', 'VARY_ORIGIN_OK', 'Vary: Origin present', 'Caches will properly key responses by the Origin request header.');
    }
  }

  if (acac) {
    if (acac !== 'true') {
      add('medium', 'INVALID_ACAC_CASE', 'Non-standard ACAC value', 'Access-Control-Allow-Credentials must be the exact lowercase string "true" (found "' + acac + '").');
      if (credentials === 'include') blockedReasons.push('ACAC must be exact lowercase "true".');
    } else if (credentials === 'include') {
      add('pass', 'ACAC_OK', 'Credentials allowed', 'Access-Control-Allow-Credentials: true permits credentialed reads.');
    }
  } else if (credentials === 'include') {
    add('high', 'MISSING_ACAC', 'Missing Access-Control-Allow-Credentials', 'Request uses credentials: include, but server did not return Access-Control-Allow-Credentials: true.');
    blockedReasons.push('Missing Access-Control-Allow-Credentials: true for credentialed request.');
  }

  if (preflightRequired) {
    const allowedMethods = acam.split(',').map((m) => m.trim().toUpperCase()).filter(Boolean);
    if (!acam) {
      add('high', 'MISSING_ACAM', 'Missing Access-Control-Allow-Methods', 'Preflight is required for ' + method + ' or custom headers, but ACAM is missing.');
      blockedReasons.push('Missing Access-Control-Allow-Methods for preflight.');
    } else if (allowedMethods.includes('*')) {
      if (credentials === 'include') {
        add('high', 'WILDCARD_ACAM_CREDS', 'Wildcard ACAM ignored with credentials', 'In credentialed requests, Access-Control-Allow-Methods: * is treated as a literal "*" rather than a wildcard.');
        blockedReasons.push('Wildcard ACAM does not match ' + method + ' when credentials are included.');
      } else {
        add('pass', 'ACAM_WILDCARD', 'Wildcard methods allowed', 'Access-Control-Allow-Methods: * permits ' + method + ' for non-credentialed requests.');
      }
    } else if (!allowedMethods.includes(method)) {
      add('high', 'METHOD_NOT_ALLOWED', 'Method ' + method + ' not in ACAM', 'Server allows [' + allowedMethods.join(', ') + '], which does not include ' + method + '.');
      blockedReasons.push('Method ' + method + ' is not allowed by ACAM.');
    } else {
      add('pass', 'ACAM_OK', 'Method ' + method + ' permitted', 'Preflight allows the requested HTTP method.');
    }

    if (allowedMethods.includes('TRACE')) {
      add('medium', 'TRACE_ALLOWED', 'TRACE method exposed in ACAM', 'Allowing TRACE can aid cross-site tracing attacks and is rarely needed.');
    }

    if (nonSimpleHeaders.length > 0) {
      const allowedHeaders = acah.split(',').map((h) => h.trim().toLowerCase()).filter(Boolean);
      if (!acah) {
        add('high', 'MISSING_ACAH', 'Missing Access-Control-Allow-Headers', 'Custom headers (' + nonSimpleHeaders.join(', ') + ') require Access-Control-Allow-Headers.');
        blockedReasons.push('Missing Access-Control-Allow-Headers.');
      } else if (allowedHeaders.includes('*')) {
        if (credentials === 'include') {
          add('high', 'WILDCARD_ACAH_CREDS', 'Wildcard ACAH invalid with credentials', 'Browsers do not expand * in Access-Control-Allow-Headers when credentials: include is set.');
          blockedReasons.push('Wildcard ACAH does not work with credentials: include.');
        } else if (nonSimpleHeaders.includes('authorization')) {
          add('high', 'AUTH_NOT_COVERED_BY_WILDCARD', 'Authorization header not covered by ACAH: *', 'Per the Fetch spec, * in Access-Control-Allow-Headers never covers the Authorization header; list it explicitly.');
          blockedReasons.push('Authorization header must be explicitly listed in ACAH.');
        } else {
          add('pass', 'ACAH_WILDCARD', 'Wildcard headers allowed', 'Requested custom headers are permitted by ACAH: *.');
        }
      } else {
        const missing = nonSimpleHeaders.filter((h) => !allowedHeaders.includes(h));
        if (missing.length > 0) {
          add('high', 'HEADERS_NOT_ALLOWED', 'Unlisted request headers: ' + missing.join(', '), 'Add ' + missing.join(', ') + ' to Access-Control-Allow-Headers.');
          blockedReasons.push('Headers not allowed: ' + missing.join(', ') + '.');
        } else {
          add('pass', 'ACAH_OK', 'All custom headers permitted', 'Access-Control-Allow-Headers covers all requested headers.');
        }
      }
    }

    if (!maxAge) {
      add('info', 'MISSING_MAX_AGE', 'No Access-Control-Max-Age set', 'Browsers will send an OPTIONS preflight before every request. Consider setting Access-Control-Max-Age: 600.');
    } else {
      const secs = Number(maxAge);
      if (Number.isNaN(secs) || secs < 0) {
        add('medium', 'INVALID_MAX_AGE', 'Invalid Access-Control-Max-Age', 'Expected a non-negative integer in seconds.');
      } else if (secs > 86400) {
        add('info', 'HIGH_MAX_AGE', 'Access-Control-Max-Age exceeds browser caps', 'Value ' + secs + 's will be capped by browsers (Chromium: 7200s, Firefox: 86400s).');
      } else {
        add('pass', 'MAX_AGE_OK', 'Preflight caching enabled (' + secs + 's)', 'Reduces repeated OPTIONS round-trips.');
      }
    }
  }

  const crossOriginIsolated = coop === 'same-origin' && (coep === 'require-corp' || coep === 'credentialless');
  if (crossOriginIsolated) {
    add('pass', 'COI_ENABLED', 'Cross-Origin Isolation active', 'COOP + COEP enable SharedArrayBuffer and high-resolution timers.');
  } else if (coop || coep || corp) {
    add('info', 'COI_PARTIAL', 'Partial Cross-Origin Isolation headers', 'Detected COOP=' + (coop || 'none') + ', COEP=' + (coep || 'none') + ', CORP=' + (corp || 'none') + '.');
  }

  let score = 100;
  for (const f of findings) {
    if (f.severity === 'critical') score -= 30;
    else if (f.severity === 'high') score -= 20;
    else if (f.severity === 'medium') score -= 10;
  }
  score = Math.max(0, Math.min(100, score));
  const grade = score >= 95 ? 'A+' : score >= 85 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 45 ? 'D' : 'F';

  const recLines = [
    'Access-Control-Allow-Origin: ' + (credentials === 'include' ? origin : (acao && acao !== '*' && acao !== 'null' ? acao : origin)),
    'Vary: Origin'
  ];
  if (credentials === 'include') {
    recLines.push('Access-Control-Allow-Credentials: true');
  }
  if (preflightRequired) {
    const methods = Array.from(new Set(['GET', 'POST', 'OPTIONS', method])).join(', ');
    recLines.push('Access-Control-Allow-Methods: ' + methods);
    if (nonSimpleHeaders.length > 0) {
      recLines.push('Access-Control-Allow-Headers: ' + nonSimpleHeaders.join(', '));
    }
    recLines.push('Access-Control-Max-Age: 600');
  }
  recLines.push('Cross-Origin-Resource-Policy: same-site');

  return {
    score,
    grade,
    preflightRequired,
    crossOriginIsolated,
    verdict: blockedReasons.length === 0 ? 'ALLOWED' : 'BLOCKED',
    blockedReasons,
    findings,
    recommendedHeaders: recLines.join('\n'),
    parsedHeaderCount: map.size
  };
}

const HTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CORS &amp; Preflight Policy Auditor</title>
<style>
:root {
  --bg: #0b0f17;
  --surface: #121826;
  --surface-2: #1a2234;
  --border: #263147;
  --text: #e6edf7;
  --muted: #93a3bd;
  --accent: #38bdf8;
  --accent-fg: #04131c;
  --pass: #22c55e;
  --info: #38bdf8;
  --medium: #f59e0b;
  --high: #f97316;
  --critical: #ef4444;
  --radius: 12px;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  --sans: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
}
[data-theme="light"] {
  --bg: #f4f7fb;
  --surface: #ffffff;
  --surface-2: #eef2f8;
  --border: #d5dfec;
  --text: #0f172a;
  --muted: #52627a;
  --accent: #0284c7;
  --accent-fg: #ffffff;
}
*, *::before, *::after { box-sizing: border-box; }
html, body {
  margin: 0;
  padding: 0;
  max-width: 100%;
  overflow-x: hidden;
  background: var(--bg);
  color: var(--text);
  font-family: var(--sans);
  line-height: 1.5;
}
.wrap {
  max-width: 1120px;
  margin: 0 auto;
  padding: 18px 16px 48px;
}
header {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 18px;
}
.brand h1 {
  margin: 0;
  font-size: 1.35rem;
  letter-spacing: -0.02em;
}
.brand p {
  margin: 4px 0 0;
  color: var(--muted);
  font-size: 0.9rem;
}
.theme-btn {
  background: var(--surface);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 7px 12px;
  font-size: 0.85rem;
  cursor: pointer;
}
.presets {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-bottom: 16px;
}
.preset-btn {
  background: var(--surface);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 999px;
  padding: 6px 12px;
  font-size: 0.8rem;
  cursor: pointer;
}
.preset-btn:hover { border-color: var(--accent); }
.grid {
  display: grid;
  grid-template-columns: 1fr;
  gap: 16px;
}
@media (min-width: 860px) {
  .grid { grid-template-columns: 1fr 1fr; align-items: start; }
}
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 16px;
  min-width: 0;
}
.card h2 {
  margin: 0 0 12px;
  font-size: 1rem;
}
.row {
  display: grid;
  grid-template-columns: 1fr;
  gap: 10px;
  margin-bottom: 10px;
}
@media (min-width: 520px) {
  .row.two { grid-template-columns: 1fr 1fr; }
}
label {
  display: block;
  font-size: 0.78rem;
  color: var(--muted);
  margin-bottom: 4px;
}
input, select, textarea {
  width: 100%;
  max-width: 100%;
  background: var(--surface-2);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 9px 10px;
  font-size: 0.88rem;
  font-family: var(--mono);
}
textarea {
  min-height: 150px;
  resize: vertical;
  line-height: 1.45;
}
.primary-btn {
  width: 100%;
  margin-top: 8px;
  background: var(--accent);
  color: var(--accent-fg);
  border: none;
  border-radius: 8px;
  padding: 11px 14px;
  font-weight: 700;
  font-size: 0.92rem;
  cursor: pointer;
}
.summary {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
  margin-bottom: 14px;
}
.score-box {
  display: inline-flex;
  align-items: baseline;
  gap: 6px;
  background: var(--surface-2);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 8px 12px;
}
.score-grade { font-size: 1.4rem; font-weight: 800; }
.score-num { font-size: 0.85rem; color: var(--muted); }
.pill {
  display: inline-block;
  padding: 4px 10px;
  border-radius: 999px;
  font-size: 0.75rem;
  font-weight: 700;
  text-transform: uppercase;
}
.pill.allowed { background: rgba(34,197,94,.16); color: var(--pass); }
.pill.blocked { background: rgba(239,68,68,.16); color: var(--critical); }
.pill.preflight { background: rgba(56,189,248,.16); color: var(--info); }
.findings { display: flex; flex-direction: column; gap: 8px; margin-bottom: 14px; }
.finding {
  background: var(--surface-2);
  border: 1px solid var(--border);
  border-left: 4px solid var(--info);
  border-radius: 8px;
  padding: 10px 12px;
}
.finding.critical { border-left-color: var(--critical); }
.finding.high { border-left-color: var(--high); }
.finding.medium { border-left-color: var(--medium); }
.finding.pass { border-left-color: var(--pass); }
.finding-head {
  display: flex;
  justify-content: space-between;
  gap: 8px;
  font-size: 0.86rem;
  font-weight: 700;
}
.finding-sev { font-size: 0.7rem; text-transform: uppercase; color: var(--muted); }
.finding p { margin: 4px 0 0; font-size: 0.82rem; color: var(--muted); overflow-wrap: anywhere; }
.code-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 6px;
}
.copy-btn {
  background: var(--surface-2);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 4px 10px;
  font-size: 0.76rem;
  cursor: pointer;
}
pre {
  margin: 0;
  background: var(--surface-2);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 10px;
  font-family: var(--mono);
  font-size: 0.8rem;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <h1>CORS &amp; Preflight Policy Auditor</h1>
      <p>Simulate browser Fetch CORS checks, catch wildcard credential bugs, and harden response headers.</p>
    </div>
    <button class="theme-btn" id="themeToggle" type="button">Toggle Theme</button>
  </header>

  <div class="presets">
    <button class="preset-btn" type="button" data-preset="wildcardCreds">Wildcard + Credentials Bug</button>
    <button class="preset-btn" type="button" data-preset="authWildcard">Auth Header + ACAH: *</button>
    <button class="preset-btn" type="button" data-preset="missingVary">Missing Vary: Origin</button>
    <button class="preset-btn" type="button" data-preset="strictApi">Strict Isolated API</button>
  </div>

  <div class="grid">
    <section class="card">
      <h2>Simulated Request &amp; Response Headers</h2>
      <form id="auditForm">
        <div class="row two">
          <div>
            <label for="origin">Request Origin</label>
            <input id="origin" value="https://app.example.com" required>
          </div>
          <div>
            <label for="method">HTTP Method</label>
            <select id="method">
              <option>GET</option>
              <option selected>POST</option>
              <option>PUT</option>
              <option>PATCH</option>
              <option>DELETE</option>
            </select>
          </div>
        </div>
        <div class="row two">
          <div>
            <label for="credentials">Credentials Mode</label>
            <select id="credentials">
              <option value="include" selected>include</option>
              <option value="same-origin">same-origin</option>
              <option value="omit">omit</option>
            </select>
          </div>
          <div>
            <label for="reqHeaders">Custom Request Headers</label>
            <input id="reqHeaders" value="Authorization, Content-Type">
          </div>
        </div>
        <div class="row">
          <div>
            <label for="rawHeaders">Raw HTTP Response Headers</label>
            <textarea id="rawHeaders">HTTP/1.1 200 OK
Access-Control-Allow-Origin: *
Access-Control-Allow-Credentials: true
Access-Control-Allow-Methods: GET, POST, OPTIONS
Access-Control-Allow-Headers: Content-Type</textarea>
          </div>
        </div>
        <button class="primary-btn" type="submit">Audit CORS &amp; Preflight</button>
      </form>
    </section>

    <section class="card">
      <h2>Audit Report</h2>
      <div class="summary" id="summary"></div>
      <div class="findings" id="findings"></div>
      <div class="code-head">
        <label style="margin:0">Recommended Hardened Headers</label>
        <button class="copy-btn" id="copyBtn" type="button">Copy</button>
      </div>
      <pre id="recHeaders"></pre>
    </section>
  </div>
</div>
<script>
const PRESETS = {
  wildcardCreds: {
    origin: 'https://app.example.com',
    method: 'POST',
    credentials: 'include',
    reqHeaders: 'Authorization, Content-Type',
    rawHeaders: 'HTTP/1.1 200 OK\nAccess-Control-Allow-Origin: *\nAccess-Control-Allow-Credentials: true\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\nAccess-Control-Allow-Headers: Content-Type'
  },
  authWildcard: {
    origin: 'https://spa.example.org',
    method: 'GET',
    credentials: 'omit',
    reqHeaders: 'Authorization, X-Request-Id',
    rawHeaders: 'Access-Control-Allow-Origin: *\nAccess-Control-Allow-Methods: GET, OPTIONS\nAccess-Control-Allow-Headers: *'
  },
  missingVary: {
    origin: 'https://portal.example.net',
    method: 'PUT',
    credentials: 'include',
    reqHeaders: 'Content-Type',
    rawHeaders: 'Access-Control-Allow-Origin: https://portal.example.net\nAccess-Control-Allow-Credentials: true\nAccess-Control-Allow-Methods: GET, PUT, OPTIONS\nAccess-Control-Allow-Headers: Content-Type'
  },
  strictApi: {
    origin: 'https://app.example.com',
    method: 'POST',
    credentials: 'include',
    reqHeaders: 'Authorization, Content-Type',
    rawHeaders: 'Access-Control-Allow-Origin: https://app.example.com\nVary: Origin\nAccess-Control-Allow-Credentials: true\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\nAccess-Control-Allow-Headers: Authorization, Content-Type\nAccess-Control-Max-Age: 600\nCross-Origin-Opener-Policy: same-origin\nCross-Origin-Embedder-Policy: require-corp\nCross-Origin-Resource-Policy: same-site'
  }
};

const savedTheme = localStorage.getItem('cors-audit-theme');
if (savedTheme) document.documentElement.setAttribute('data-theme', savedTheme);
document.getElementById('themeToggle').addEventListener('click', () => {
  const cur = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
  document.documentElement.setAttribute('data-theme', cur);
  localStorage.setItem('cors-audit-theme', cur);
});

function esc(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

async function runAudit() {
  const payload = {
    origin: document.getElementById('origin').value,
    method: document.getElementById('method').value,
    credentials: document.getElementById('credentials').value,
    reqHeaders: document.getElementById('reqHeaders').value,
    rawHeaders: document.getElementById('rawHeaders').value
  };
  const res = await fetch('/api/audit', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload)
  });
  const data = await res.json();
  const verdictClass = data.verdict === 'ALLOWED' ? 'allowed' : 'blocked';
  document.getElementById('summary').innerHTML =
    '<div class="score-box"><span class="score-grade">' + esc(data.grade) + '</span><span class="score-num">' + esc(data.score) + '/100</span></div>' +
    '<span class="pill ' + verdictClass + '">Browser: ' + esc(data.verdict) + '</span>' +
    '<span class="pill preflight">' + (data.preflightRequired ? 'Preflight Required' : 'Simple Request') + '</span>';

  document.getElementById('findings').innerHTML = data.findings.map((f) =>
    '<div class="finding ' + esc(f.severity) + '">' +
      '<div class="finding-head"><span>' + esc(f.title) + '</span><span class="finding-sev">' + esc(f.severity) + '</span></div>' +
      '<p>' + esc(f.detail) + '</p>' +
    '</div>'
  ).join('');

  document.getElementById('recHeaders').textContent = data.recommendedHeaders;
}

document.getElementById('auditForm').addEventListener('submit', (e) => {
  e.preventDefault();
  runAudit();
});

document.querySelectorAll('.preset-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    const p = PRESETS[btn.dataset.preset];
    if (!p) return;
    document.getElementById('origin').value = p.origin;
    document.getElementById('method').value = p.method;
    document.getElementById('credentials').value = p.credentials;
    document.getElementById('reqHeaders').value = p.reqHeaders;
    document.getElementById('rawHeaders').value = p.rawHeaders;
    runAudit();
  });
});

document.getElementById('copyBtn').addEventListener('click', async () => {
  const text = document.getElementById('recHeaders').textContent;
  try {
    await navigator.clipboard.writeText(text);
    document.getElementById('copyBtn').textContent = 'Copied!';
    setTimeout(() => { document.getElementById('copyBtn').textContent = 'Copy'; }, 1200);
  } catch (_) {}
});

runAudit();
</script>
</body>
</html>`;

export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === '/health' && request.method === 'GET') {
      return makeResponse(JSON.stringify({ ok: true }), 200);
    }
    if (url.pathname === '/api/audit' && request.method === 'POST') {
      try {
        const body = await request.json();
        const result = auditCors(body || {});
        return makeResponse(JSON.stringify(result), 200);
      } catch (err) {
        return makeResponse(JSON.stringify({ error: 'Invalid JSON payload' }), 400);
      }
    }
    if (url.pathname === '/' && request.method === 'GET') {
      return makeResponse(HTML, 200, 'text/html; charset=utf-8');
    }
    return makeResponse(JSON.stringify({ error: 'Not found' }), 404);
  }
};