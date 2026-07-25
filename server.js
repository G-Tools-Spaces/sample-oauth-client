/**
 * MIP OAuth 2.0 Sample Client
 * ─────────────────────────────────────────────
 * Tests the full Authorization Code + PKCE flow against
 * the MeiCrypt Identity Platform (MIP) backend.
 *
 * Flow:
 *   1. GET  /login              — show login form (email + password)
 *   2. POST /login              — call MIP /api/v1/auth/login → get JWT (or mfaChallenge)
 *   2b. GET  /mfa               — show TOTP form if MFA required
 *   2c. POST /mfa               — call MIP /api/v1/mfa/verify → get JWT
 *   3.  server-side GET /oauth2/authorize with Bearer JWT → get code
 *   4.  Redirect browser to /callback?code=...&state=...
 *   5.  POST /oauth2/token      — exchange code + PKCE verifier → tokens
 *   6.  GET  /oauth2/introspect — verify access token
 *   7.  GET  /oauth2/logout     — RP-initiated session termination
 *
 * Run: node server.js
 * Visit: http://localhost:8765
 */

const http = require("http");
const https = require("https");
const crypto = require("crypto");
const url = require("url");
const querystring = require("querystring");

// ── Client credentials ────────────────────────────────────────────────────────
const CLIENT_ID     = "mip_R6Y8-42hLVot9ufW-EX3plYAC9RbUtmt9hSUwn_mv2w";
const CLIENT_SECRET = "mips_whusuKvrUFj4QWPLQvJ0_LRxV4ikeXBPFqgz8Q9ZksQep3FInEQ34EV1ckPI794H";
const REDIRECT_URI  = "http://localhost:8766/callback";
const POST_LOGOUT_REDIRECT_URI = "http://localhost:8766/bye";

// ── MIP Identity Platform endpoints ──────────────────────────────────────────
const MIP_ISSUER       = "http://localhost:8080";
const MIP_LOGIN_EP     = `${MIP_ISSUER}/api/v1/auth/login`;
const MIP_MFA_EP       = `${MIP_ISSUER}/api/v1/mfa/challenges/verify`;
const AUTHORIZATION_EP = `${MIP_ISSUER}/oauth2/authorize`;
const TOKEN_EP         = `${MIP_ISSUER}/oauth2/token`;
const INTROSPECTION_EP = `${MIP_ISSUER}/oauth2/introspect`;
const END_SESSION_EP   = `${MIP_ISSUER}/oauth2/logout`;

const PORT = 8766;

// ── In-memory state store (single-user demo) ─────────────────────────────────
let appState = {
  codeVerifier:    null,   // PKCE verifier (set at /login, used at /callback)
  stateParam:      null,   // anti-CSRF state
  pkceChallenge:   null,   // code_challenge
  mfaChallenge:    null,   // { challengeId, challengeToken } when MFA required
  mipAccessToken:  null,   // MIP JWT used to call /oauth2/authorize
  tokens:          null,   // OAuth tokens { access_token, id_token, refresh_token }
  introspect:      null,   // last introspection result
};

// ── PKCE helpers ──────────────────────────────────────────────────────────────
function base64url(buf) {
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}
function generateCodeVerifier() {
  return base64url(crypto.randomBytes(48));
}
function generateCodeChallenge(verifier) {
  return base64url(crypto.createHash("sha256").update(verifier).digest());
}

// ── HTTP helpers ─────────────────────────────────────────────────────────────

/** POST application/x-www-form-urlencoded (used for OAuth token/introspect) */
function postForm(rawUrl, params, basicAuth) {
  return new Promise((resolve, reject) => {
    const body = querystring.stringify(params);
    const parsed = new URL(rawUrl);
    const isHttps = parsed.protocol === "https:";
    const lib = isHttps ? https : http;
    const headers = {
      "Content-Type":  "application/x-www-form-urlencoded",
      "Content-Length": Buffer.byteLength(body),
    };
    if (basicAuth) {
      headers["Authorization"] = "Basic " +
        Buffer.from(`${basicAuth.user}:${basicAuth.pass}`).toString("base64");
    }
    const req = lib.request({
      hostname: parsed.hostname,
      port:     parsed.port || (isHttps ? 443 : 80),
      path:     parsed.pathname + (parsed.search || ""),
      method:   "POST",
      headers,
    }, (res) => {
      let data = "";
      res.on("data", (c) => (data += c));
      res.on("end", () => {
        try { resolve({ status: res.statusCode, body: JSON.parse(data) }); }
        catch { resolve({ status: res.statusCode, body: data }); }
      });
    });
    req.on("error", reject);
    req.write(body);
    req.end();
  });
}

/** POST application/json (used for MIP auth/login and mfa/verify) */
function postJson(rawUrl, payload, bearerToken) {
  return new Promise((resolve, reject) => {
    const body = JSON.stringify(payload);
    const parsed = new URL(rawUrl);
    const isHttps = parsed.protocol === "https:";
    const lib = isHttps ? https : http;
    const headers = {
      "Content-Type":   "application/json",
      "Content-Length": Buffer.byteLength(body),
    };
    if (bearerToken) headers["Authorization"] = `Bearer ${bearerToken}`;
    const req = lib.request({
      hostname: parsed.hostname,
      port:     parsed.port || (isHttps ? 443 : 80),
      path:     parsed.pathname,
      method:   "POST",
      headers,
    }, (res) => {
      let data = "";
      res.on("data", (c) => (data += c));
      res.on("end", () => {
        try { resolve({ status: res.statusCode, body: JSON.parse(data) }); }
        catch { resolve({ status: res.statusCode, body: data }); }
      });
    });
    req.on("error", reject);
    req.write(body);
    req.end();
  });
}

/** GET with Bearer token — follows a single redirect and returns the final Location */
function getWithBearer(rawUrl, bearerToken) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(rawUrl);
    const isHttps = parsed.protocol === "https:";
    const lib = isHttps ? https : http;
    const req = lib.request({
      hostname: parsed.hostname,
      port:     parsed.port || (isHttps ? 443 : 80),
      path:     parsed.pathname + (parsed.search || ""),
      method:   "GET",
      headers:  { "Authorization": `Bearer ${bearerToken}` },
    }, (res) => {
      let data = "";
      res.on("data", (c) => (data += c));
      res.on("end", () => {
        resolve({ status: res.statusCode, location: res.headers["location"] || null, body: data });
      });
    });
    req.on("error", reject);
    req.end();
  });
}

/** Read the body of an incoming POST request */
function readBody(req) {
  return new Promise((resolve) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => resolve(body));
  });
}

// ── HTML helpers ─────────────────────────────────────────────────────────────
function html(title, body) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width,initial-scale=1"/>
  <title>${title} — MIP OAuth Sample</title>
  <style>
    body{font-family:system-ui,sans-serif;max-width:860px;margin:40px auto;padding:0 20px;background:#f8fafc;color:#1e293b}
    h1{color:#0f172a;font-size:1.5rem;margin-bottom:4px}
    p.sub{color:#64748b;margin-top:0;font-size:.9rem}
    a.btn{display:inline-block;padding:10px 22px;border-radius:8px;background:#4f46e5;color:#fff;text-decoration:none;font-weight:600;margin:8px 4px 8px 0}
    a.btn.ghost{background:#e2e8f0;color:#334155}
    a.btn.red{background:#dc2626}
    pre{background:#1e293b;color:#e2e8f0;padding:18px;border-radius:10px;overflow-x:auto;font-size:.82rem;line-height:1.5}
    .card{background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:20px 24px;margin:16px 0}
    .ok{color:#16a34a;font-weight:600} .err{color:#dc2626;font-weight:600}
    .label{font-size:.78rem;font-weight:600;text-transform:uppercase;letter-spacing:.06em;color:#94a3b8;margin-bottom:4px}
  </style>
</head>
<body>
  <h1>🔐 MIP OAuth 2.0 Sample Client</h1>
  <p class="sub">Testing integration with MeiCrypt Identity Platform · <code>client_id: ${CLIENT_ID.slice(0,20)}…</code></p>
  ${body}
</body></html>`;
}

// ── HTML form helpers ─────────────────────────────────────────────────────────
function inputField(name, label, type = "text", extra = "") {
  return `<div style="margin-bottom:12px">
    <label style="display:block;font-size:.85rem;font-weight:600;margin-bottom:4px;color:#475569">${label}</label>
    <input name="${name}" type="${type}" ${extra}
      style="width:100%;box-sizing:border-box;padding:9px 12px;border:1px solid #cbd5e1;border-radius:8px;font-size:.95rem;outline:none"
      onfocus="this.style.borderColor='#6366f1'" onblur="this.style.borderColor='#cbd5e1'"/>
  </div>`;
}

// ── Route handlers ────────────────────────────────────────────────────────────

// GET / — home page
function handleHome(res) {
  const tokenSection = appState.tokens
    ? `<div class="card">
        <div class="label">✅ Active Session</div>
        <p class="ok">You are signed in.</p>
        <a class="btn ghost" href="/introspect">Introspect access token</a>
        <a class="btn ghost" href="/decode-id">Decode ID token</a>
        <a class="btn red" href="/logout">Sign out (RP-initiated logout)</a>
       </div>`
    : `<div class="card">
        <div class="label">No session</div>
        <p>Click below to start the OAuth 2.0 Authorization Code + PKCE flow.</p>
        <a class="btn" href="/login">Sign in via MIP</a>
       </div>`;

  const body = `
    ${tokenSection}
    <div class="card">
      <div class="label">Configuration</div>
      <pre>${JSON.stringify({
        issuer:        MIP_ISSUER,
        client_id:     CLIENT_ID,
        redirect_uri:  REDIRECT_URI,
        scopes:        "openid profile email",
        pkce:          "S256",
        grant:         "authorization_code",
      }, null, 2)}</pre>
    </div>`;
  end(res, 200, html("Home", body));
}

// GET /login — show email/password form and generate PKCE state
function handleLoginGet(res, errorMsg = null) {
  // Generate PKCE values now so they're ready after the user authenticates
  const verifier   = generateCodeVerifier();
  const challenge  = generateCodeChallenge(verifier);
  const state      = base64url(crypto.randomBytes(16));
  appState.codeVerifier   = verifier;
  appState.pkceChallenge  = challenge;
  appState.stateParam     = state;
  appState.tokens         = null;
  appState.introspect     = null;
  appState.mipAccessToken = null;
  appState.mfaChallenge   = null;

  const errHtml = errorMsg
    ? `<div class="card" style="background:#fef2f2;border-color:#fca5a5"><p class="err">${errorMsg}</p></div>`
    : "";

  const body = `
    ${errHtml}
    <div class="card" style="max-width:420px;margin:0 auto">
      <div class="label">Step 1 of 3 — Authenticate with MIP</div>
      <h2 style="margin:8px 0 18px;font-size:1.1rem">Sign in to your MIP account</h2>
      <form method="POST" action="/login">
        ${inputField("email", "Email address", "email", 'required placeholder="you@example.com"')}
        ${inputField("password", "Password", "password", 'required placeholder="••••••••"')}
        <button type="submit"
          style="width:100%;padding:11px;background:#4f46e5;color:#fff;border:none;border-radius:8px;font-size:1rem;font-weight:600;cursor:pointer;margin-top:4px">
          Continue →
        </button>
      </form>
    </div>`;
  end(res, 200, html("Sign In", body));
}

// POST /login — call MIP auth/login, handle MFA or proceed to /oauth2/authorize
async function handleLoginPost(req, res) {
  const raw    = await readBody(req);
  const fields = new URLSearchParams(raw);
  const email  = fields.get("email") || "";
  const password = fields.get("password") || "";

  const loginRes = await postJson(MIP_LOGIN_EP, { email, password });

  // MIP returns 200 (tokens) or 202 (MFA challenge required)
  if (loginRes.status !== 200 && loginRes.status !== 202) {
    const msg = loginRes.body?.message || loginRes.body?.detail || `Login failed (HTTP ${loginRes.status})`;
    return handleLoginGet(res, escHtml(msg));
  }

  const { tokens, mfaChallenge } = loginRes.body;

  if (mfaChallenge) {
    // MFA required — store challenge and show TOTP form
    appState.mfaChallenge = mfaChallenge;
    return redirect(res, "/mfa");
  }

  if (tokens?.accessToken) {
    appState.mipAccessToken = tokens.accessToken;
    return await doAuthorize(res);
  }

  handleLoginGet(res, "Unexpected login response — no tokens and no MFA challenge.");
}

// GET /mfa — show TOTP form
function handleMfaGet(res, errorMsg = null) {
  if (!appState.mfaChallenge) return redirect(res, "/login");

  const errHtml = errorMsg
    ? `<div class="card" style="background:#fef2f2;border-color:#fca5a5"><p class="err">${errorMsg}</p></div>`
    : "";

  const body = `
    ${errHtml}
    <div class="card" style="max-width:420px;margin:0 auto">
      <div class="label">Step 2 of 3 — Multi-Factor Authentication</div>
      <h2 style="margin:8px 0 6px;font-size:1.1rem">Enter your TOTP code</h2>
      <p style="color:#64748b;font-size:.88rem;margin-top:0">Open your authenticator app and enter the 6-digit code.</p>
      <form method="POST" action="/mfa">
        ${inputField("code", "6-digit TOTP code", "text",
          'required placeholder="123456" maxlength="6" autocomplete="one-time-code" pattern="[0-9]{6}"')}
        <button type="submit"
          style="width:100%;padding:11px;background:#4f46e5;color:#fff;border:none;border-radius:8px;font-size:1rem;font-weight:600;cursor:pointer;margin-top:4px">
          Verify →
        </button>
      </form>
      <p style="margin-top:12px;font-size:.82rem;color:#94a3b8"><a href="/login">← Back to login</a></p>
    </div>`;
  end(res, 200, html("MFA Verification", body));
}

// POST /mfa — verify TOTP, get JWT, then call /oauth2/authorize server-side
async function handleMfaPost(req, res) {
  if (!appState.mfaChallenge) return redirect(res, "/login");

  const raw    = await readBody(req);
  const fields = new URLSearchParams(raw);
  const code   = (fields.get("code") || "").trim();

  const { challengeId, challengeToken } = appState.mfaChallenge;

  const mfaRes = await postJson(MIP_MFA_EP, {
    challengeToken,
    factorType: "TOTP",
    proof: code,
  });

  if (mfaRes.status !== 200) {
    const msg = mfaRes.body?.message || mfaRes.body?.detail || `MFA verification failed (HTTP ${mfaRes.status})`;
    return handleMfaGet(res, escHtml(msg));
  }

  // MFA verify returns TokenResponse directly (not wrapped in a `tokens` key)
  const accessToken = mfaRes.body?.accessToken;
  if (!accessToken) {
    return handleMfaGet(res, "MFA succeeded but no access token was returned.");
  }

  appState.mipAccessToken = accessToken;
  appState.mfaChallenge   = null;
  return await doAuthorize(res);
}

// Internal: call /oauth2/authorize server-side with the MIP Bearer JWT
// Expects a 302 redirect to redirect_uri?code=...&state=...
async function doAuthorize(res) {
  const params = new URLSearchParams({
    response_type:         "code",
    client_id:             CLIENT_ID,
    redirect_uri:          REDIRECT_URI,
    scope:                 "openid profile email",
    state:                 appState.stateParam,
    code_challenge:        appState.pkceChallenge,
    code_challenge_method: "S256",
  });

  const authorizeUrl = `${AUTHORIZATION_EP}?${params}`;
  const authRes = await getWithBearer(authorizeUrl, appState.mipAccessToken);

  if (authRes.status === 302 && authRes.location) {
    // The backend redirected to redirect_uri?code=... — forward browser there
    return redirect(res, authRes.location);
  }

  // Something went wrong — show debug info
  const body = `<div class="card">
    <p class="err">Authorization failed (HTTP ${authRes.status})</p>
    <pre>${escHtml(String(authRes.body).slice(0, 800))}</pre>
    <a class="btn" href="/login">← Try again</a>
  </div>`;
  end(res, 400, html("Authorization Error", body));
}

// GET /callback — browser lands here with ?code=...&state=... from MIP
async function handleCallback(parsedUrl, res) {
  const params = new URLSearchParams(parsedUrl.search);
  const code   = params.get("code");
  const state  = params.get("state");
  const error  = params.get("error");

  if (error) {
    const body = `<div class="card"><p class="err">Authorization error: <b>${escHtml(error)}</b></p>
      <p>${escHtml(params.get("error_description") || "")}</p>
      <a class="btn" href="/">← Home</a></div>`;
    return end(res, 400, html("Error", body));
  }

  if (state !== appState.stateParam) {
    return end(res, 400, html("Error",
      `<div class="card"><p class="err">State mismatch — possible CSRF.</p><a class="btn" href="/">← Home</a></div>`));
  }

  // Step 3: exchange authorization code for tokens
  const tokenRes = await postForm(TOKEN_EP, {
    grant_type:    "authorization_code",
    client_id:     CLIENT_ID,
    client_secret: CLIENT_SECRET,
    redirect_uri:  REDIRECT_URI,
    code,
    code_verifier: appState.codeVerifier,
  });

  if (tokenRes.status !== 200) {
    const body = `<div class="card"><p class="err">Token exchange failed (HTTP ${tokenRes.status})</p>
      <pre>${JSON.stringify(tokenRes.body, null, 2)}</pre>
      <a class="btn" href="/login">← Try again</a></div>`;
    return end(res, 400, html("Token Exchange Failed", body));
  }

  appState.tokens         = tokenRes.body;
  appState.mipAccessToken = null; // clear — no longer needed

  // Decode JWT claims (no signature verification — demo only)
  let accessClaims = {}, idClaims = {};
  try { accessClaims = decodeJwt(tokenRes.body.access_token); } catch (_) {}
  try { idClaims     = decodeJwt(tokenRes.body.id_token);     } catch (_) {}

  const body = `
    <div class="card">
      <p class="ok">✅ Full OAuth 2.0 + PKCE flow succeeded!</p>
      <div style="font-size:.85rem;color:#475569;margin-bottom:8px">
        ✓ MIP login &nbsp;→&nbsp; ✓ MFA verified &nbsp;→&nbsp; ✓ Authorization code issued &nbsp;→&nbsp; ✓ Tokens exchanged
      </div>
      <a class="btn" href="/introspect">Introspect access token</a>
      <a class="btn" href="/decode-id">Decode ID token</a>
      <a class="btn red" href="/logout">Sign out</a>
      <a class="btn ghost" href="/">← Home</a>
    </div>
    <div class="card">
      <div class="label">Token Response</div>
      <pre>${JSON.stringify({
        token_type:        tokenRes.body.token_type,
        expires_in:        tokenRes.body.expires_in,
        scope:             tokenRes.body.scope,
        has_access_token:  !!tokenRes.body.access_token,
        has_id_token:      !!tokenRes.body.id_token,
        has_refresh_token: !!tokenRes.body.refresh_token,
      }, null, 2)}</pre>
    </div>
    <div class="card">
      <div class="label">Access Token Claims</div>
      <pre>${JSON.stringify(accessClaims, null, 2)}</pre>
    </div>
    <div class="card">
      <div class="label">ID Token Claims</div>
      <pre>${JSON.stringify(idClaims, null, 2)}</pre>
    </div>`;
  end(res, 200, html("🎉 Success", body));
}

// GET /introspect — call the introspection endpoint
async function handleIntrospect(res) {
  if (!appState.tokens?.access_token) return redirect(res, "/login");

  const result = await postForm(INTROSPECTION_EP,
    { token: appState.tokens.access_token },
    { user: CLIENT_ID, pass: CLIENT_SECRET }
  );
  appState.introspect = result.body;

  const active = result.body.active === true;
  const body = `
    <div class="card">
      <p class="${active ? "ok" : "err"}">${active ? "✅ Token is ACTIVE" : "❌ Token is NOT active / expired"}</p>
      <a class="btn ghost" href="/">← Home</a>
    </div>
    <div class="card">
      <div class="label">Introspection Response (HTTP ${result.status})</div>
      <pre>${JSON.stringify(result.body, null, 2)}</pre>
    </div>`;
  end(res, 200, html("Introspection", body));
}

// GET /decode-id — decode the id_token payload (no sig verify)
function handleDecodeId(res) {
  if (!appState.tokens?.id_token) return redirect(res, "/login");
  let claims = {};
  try { claims = decodeJwt(appState.tokens.id_token); } catch (e) { claims = { error: e.message }; }

  const body = `
    <div class="card">
      <div class="label">ID Token Decoded Claims</div>
      <pre>${JSON.stringify(claims, null, 2)}</pre>
    </div>
    <a class="btn ghost" href="/">← Home</a>`;
  end(res, 200, html("ID Token", body));
}

// GET /logout — RP-initiated logout
function handleLogout(res) {
  const idToken = appState.tokens?.id_token;
  appState = {
    codeVerifier: null, stateParam: null, pkceChallenge: null,
    mfaChallenge: null, mipAccessToken: null, tokens: null, introspect: null,
  };
  if (!idToken) return redirect(res, "/");

  const params = new URLSearchParams({
    id_token_hint:            idToken,
    post_logout_redirect_uri: POST_LOGOUT_REDIRECT_URI,
  });
  redirect(res, `${END_SESSION_EP}?${params}`);
}

// GET /bye — post-logout landing page
function handleBye(res) {
  const body = `<div class="card">
    <p class="ok">✅ You have been signed out.</p>
    <p>The MIP backend terminated your SSO session and revoked your OAuth tokens.</p>
    <a class="btn" href="/login">Sign in again</a>
    <a class="btn ghost" href="/">← Home</a>
  </div>`;
  end(res, 200, html("Signed Out", body));
}

// ── Utilities ─────────────────────────────────────────────────────────────────
function decodeJwt(token) {
  const parts = token.split(".");
  if (parts.length < 2) throw new Error("Not a JWT");
  const payload = parts[1].replace(/-/g, "+").replace(/_/g, "/");
  return JSON.parse(Buffer.from(payload, "base64").toString("utf-8"));
}
function escHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}
function redirect(res, location) {
  res.writeHead(302, { Location: location });
  res.end();
}
function end(res, status, body) {
  res.writeHead(status, { "Content-Type": "text/html; charset=utf-8" });
  res.end(body);
}

// ── Server ────────────────────────────────────────────────────────────────────
const server = http.createServer(async (req, res) => {
  const parsed  = url.parse(req.url, true);
  const path    = parsed.pathname;
  const method  = req.method.toUpperCase();

  try {
    if (path === "/" || path === "") {
      handleHome(res);
    } else if (path === "/login" && method === "GET") {
      handleLoginGet(res);
    } else if (path === "/login" && method === "POST") {
      await handleLoginPost(req, res);
    } else if (path === "/mfa" && method === "GET") {
      handleMfaGet(res);
    } else if (path === "/mfa" && method === "POST") {
      await handleMfaPost(req, res);
    } else if (path === "/callback") {
      await handleCallback(parsed, res);
    } else if (path === "/introspect") {
      await handleIntrospect(res);
    } else if (path === "/decode-id") {
      handleDecodeId(res);
    } else if (path === "/logout") {
      handleLogout(res);
    } else if (path === "/bye") {
      handleBye(res);
    } else {
      end(res, 404, html("404", `<p>Not found: <code>${escHtml(path)}</code></p><a href="/">← Home</a>`));
    }
  } catch (err) {
    console.error("Unhandled error:", err);
    end(res, 500, html("Server Error", `<div class="card"><p class="err">${escHtml(err.message)}</p><a class="btn" href="/">← Home</a></div>`));
  }
});

server.listen(PORT, () => {
  console.log(`
╔══════════════════════════════════════════════════════╗
║       MIP OAuth 2.0 Sample Client                   ║
╠══════════════════════════════════════════════════════╣
║  Client ID  : ${CLIENT_ID.slice(0, 38)}  ║
║  Redirect   : ${REDIRECT_URI.padEnd(38)}  ║
║  Identity   : ${MIP_ISSUER.padEnd(38)}  ║
╠══════════════════════════════════════════════════════╣
║  Open: http://localhost:${PORT}                       ║
╚══════════════════════════════════════════════════════╝
`);
});
