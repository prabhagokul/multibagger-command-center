// Cloudflare Pages Function — Google (Firebase) sign-in gate + owner/viewer dual view.
//
// HOW IT WORKS
//   1. A visitor hits any path with no valid session -> they get the login page, which shows
//      a single "Continue with Google" button (Firebase Authentication, free Spark plan).
//   2. After Google sign-in the browser holds a Firebase ID token (a signed JWT). The page
//      POSTs that token to /__login.
//   3. /__login VERIFIES the token server-side (RS256 signature against Google's public keys,
//      correct audience/issuer, not expired). Only then is a signed session cookie issued.
//      Owner emails -> full report; everyone else -> redacted viewer report.
//   4. Every later request is gated by that cookie; the raw report files (full.html/viewer.html)
//      are only fetched internally by role, so a viewer can never reach the full file.
//
// WHERE TO SEE YOUR CUSTOMERS
//   Firebase console -> Authentication -> Users : every Google account that has ever signed in,
//   with email, name, sign-up date and last-sign-in date.
//
// Env vars (optional overrides; sensible defaults are baked in):
//   COOKIE_SECRET  -> any long random string (signs the session cookie)
//   OWNER_EMAILS   -> comma-separated Google emails that get the FULL report
//   FB_PROJECT_ID  -> Firebase project id (audience check)

const enc = new TextEncoder();

// ---- Firebase project (public client config — the apiKey is NOT a secret) ----
const FB = {
  apiKey: "AIzaSyA0sVF8Kw7GaRe1EeSY5DYqlHmKDYiZ19w",
  authDomain: "multibagger-command-cent-630d7.firebaseapp.com",
  projectId: "multibagger-command-cent-630d7"
};
const DEFAULT_OWNER_EMAILS = "prabhagokul56@gmail.com,helpgokulbuild@gmail.com";

// ---------- session cookie (signed) ----------
async function hmac(secret, msg) {
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(msg));
  return btoa(String.fromCharCode(...new Uint8Array(sig))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
async function makeToken(role, secret) {
  const payload = role + "." + Date.now();
  return payload + "." + (await hmac(secret, payload));
}
async function roleFromCookie(cookieHeader, secret) {
  const m = /(?:^|;\s*)cc_auth=([^;]+)/.exec(cookieHeader || "");
  if (!m) return null;
  const parts = decodeURIComponent(m[1]).split(".");
  if (parts.length !== 3) return null;
  const [role, ts, sig] = parts;
  if (role !== "owner" && role !== "viewer") return null;
  const good = await hmac(secret, role + "." + ts);
  if (good !== sig) return null;
  if (Date.now() - Number(ts) > 1000 * 60 * 60 * 12) return null; // 12-hour backstop
  return role;
}

// ---------- Firebase ID token verification (RS256 via Google JWKs) ----------
function b64urlToBytes(s) {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function b64urlToJson(s) { return JSON.parse(new TextDecoder().decode(b64urlToBytes(s))); }

let _jwkCache = null, _jwkAt = 0;
async function getJwks() {
  if (_jwkCache && Date.now() - _jwkAt < 60 * 60 * 1000) return _jwkCache;
  const r = await fetch("https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com");
  const j = await r.json();
  _jwkCache = j.keys; _jwkAt = Date.now();
  return _jwkCache;
}
// Returns the verified email (lowercased) or null.
async function verifyIdToken(idToken, projectId) {
  try {
    const [h, p, s] = idToken.split(".");
    if (!h || !p || !s) return null;
    const header = b64urlToJson(h);
    if (header.alg !== "RS256" || !header.kid) return null;
    const jwks = await getJwks();
    const jwk = jwks.find(k => k.kid === header.kid);
    if (!jwk) return null;
    const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, b64urlToBytes(s), enc.encode(h + "." + p));
    if (!ok) return null;
    const claims = b64urlToJson(p);
    const now = Math.floor(Date.now() / 1000);
    if (claims.aud !== projectId) return null;
    if (claims.iss !== "https://securetoken.google.com/" + projectId) return null;
    if (!claims.exp || claims.exp < now - 60) return null;
    if (claims.iat && claims.iat > now + 300) return null;
    if (!claims.email || claims.email_verified === false) return null;
    return String(claims.email).toLowerCase();
  } catch (e) { return null; }
}

// ---------- login page (Google button only; phone hidden until Blaze) ----------
function loginPage(msg) {
  const err = msg ? `<p id="err" style="color:#ff6b6b;font-size:13px;margin:14px 0 0">${msg}</p>` : `<p id="err" style="color:#ff6b6b;font-size:13px;margin:14px 0 0;display:none"></p>`;
  const html = `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Multibagger Command Center — Sign in</title>
<style>
  *{box-sizing:border-box}
  body{margin:0;background:radial-gradient(1200px 600px at 50% -10%,#10202c,#0a0f15 60%);color:#e7eef6;font:15px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;display:flex;min-height:100vh;align-items:center;justify-content:center;padding:20px}
  .box{background:#121a24;border:1px solid #1f2b38;border-radius:18px;padding:34px 30px;width:360px;max-width:100%;box-shadow:0 18px 60px rgba(0,0,0,.5);text-align:center}
  .badge{display:inline-block;font-size:11px;letter-spacing:.5px;text-transform:uppercase;color:#2dd4bf;border:1px solid #1e3a37;background:#0e1b1a;border-radius:999px;padding:4px 11px;margin-bottom:16px}
  h1{font-size:21px;margin:0 0 6px} .sub{color:#8aa0b4;font-size:13px;margin:0 0 24px}
  .gbtn{width:100%;display:flex;align-items:center;justify-content:center;gap:11px;background:#fff;color:#1f2733;border:0;border-radius:11px;padding:13px 14px;font-size:15px;font-weight:700;cursor:pointer}
  .gbtn:hover{filter:brightness(.97)} .gbtn:disabled{opacity:.6;cursor:default}
  .g{width:19px;height:19px;flex:0 0 19px}
  .priv{color:#64788c;font-size:11.5px;margin-top:22px;line-height:1.55}
  a{color:#8aa0b4}
</style></head><body>
  <div class="box">
    <div class="badge">Members only</div>
    <h1>Multibagger Command Center</h1>
    <div class="sub">Sign in with your Google account to continue.</div>
    <button class="gbtn" id="gbtn" disabled>
      <svg class="g" viewBox="0 0 48 48"><path fill="#EA4335" d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z"/><path fill="#4285F4" d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z"/><path fill="#FBBC05" d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z"/><path fill="#34A853" d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z"/></svg>
      <span id="glabel">Continue with Google</span>
    </button>
    ${err}
    <div class="priv">Access is limited to approved members. We only receive your name and email from Google — never your password. Problems signing in? Email <a href="mailto:helpgokulbuild@gmail.com">helpgokulbuild@gmail.com</a>.</div>
  </div>
<script src="https://www.gstatic.com/firebasejs/10.14.1/firebase-app-compat.js"></script>
<script src="https://www.gstatic.com/firebasejs/10.14.1/firebase-auth-compat.js"></script>
<script>
  var cfg={apiKey:"${FB.apiKey}",authDomain:"${FB.authDomain}",projectId:"${FB.projectId}"};
  firebase.initializeApp(cfg);
  var auth=firebase.auth();
  auth.setPersistence(firebase.auth.Auth.Persistence.LOCAL);
  var provider=new firebase.auth.GoogleAuthProvider();
  provider.setCustomParameters({prompt:'select_account'});
  var btn=document.getElementById('gbtn'), lbl=document.getElementById('glabel'), errEl=document.getElementById('err');
  function fail(m){ errEl.textContent=m; errEl.style.display='block'; btn.disabled=false; lbl.textContent='Continue with Google'; }
  async function finish(user){
    try{
      lbl.textContent='Signing you in…'; btn.disabled=true;
      var idToken=await user.getIdToken(true);
      var r=await fetch('/__login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({idToken:idToken})});
      if(r.ok){ location.href='/'; } else { var t=await r.text(); fail(t||'Sign-in could not be completed.'); }
    }catch(e){ fail('Sign-in could not be completed. Please try again.'); }
  }
  // If arriving after a logout, make sure Google is fully signed out so the chooser shows.
  var params=new URLSearchParams(location.search);
  (async function(){
    try{
      if(params.get('signout')==='1'){ await auth.signOut(); history.replaceState({},'',location.pathname); }
      var res=await auth.getRedirectResult();
      if(res && res.user){ return finish(res.user); }
    }catch(e){}
    btn.disabled=false;
  })();
  btn.onclick=async function(){
    btn.disabled=true; lbl.textContent='Opening Google…'; errEl.style.display='none';
    try{
      var res=await auth.signInWithPopup(provider);
      if(res && res.user) return finish(res.user);
      fail('Sign-in was cancelled.');
    }catch(e){
      if(e && (e.code==='auth/popup-blocked'||e.code==='auth/cancelled-popup-request'||e.code==='auth/operation-not-supported-in-this-environment')){
        try{ await auth.signInWithRedirect(provider); return; }catch(e2){ fail('Could not open Google sign-in.'); }
      } else if(e && e.code==='auth/popup-closed-by-user'){ fail('Sign-in was cancelled.'); }
      else { fail('Could not open Google sign-in.'); }
    }
  };
</script>
</body></html>`;
  return new Response(html, { status: 200, headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" } });
}

export async function onRequest(context) {
  const { request, env } = context;
  const url = new URL(request.url);
  const path = url.pathname;
  const secret = env.COOKIE_SECRET || "change-me";
  const projectId = env.FB_PROJECT_ID || FB.projectId;
  const ownerEmails = (env.OWNER_EMAILS || DEFAULT_OWNER_EMAILS).toLowerCase().split(",").map(s => s.trim()).filter(Boolean);

  // Logout -> clear cookie and bounce to login with a flag so Google is signed out too.
  if (path === "/__logout") {
    return new Response(null, { status: 302, headers: { "Location": "/?signout=1", "Set-Cookie": "cc_auth=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax" } });
  }

  // Login submit: verify the Firebase ID token and issue a session cookie.
  if (request.method === "POST" && path === "/__login") {
    let idToken = "";
    try {
      const ct = request.headers.get("Content-Type") || "";
      if (ct.includes("application/json")) { const b = await request.json(); idToken = (b && b.idToken) || ""; }
      else { const f = await request.formData(); idToken = (f.get("idToken") || "").toString(); }
    } catch (e) { idToken = ""; }
    const email = idToken ? await verifyIdToken(idToken, projectId) : null;
    if (!email) return new Response("Sign-in could not be verified. Please try again.", { status: 401, headers: { "Cache-Control": "no-store" } });
    const role = ownerEmails.includes(email) ? "owner" : "viewer";
    const token = await makeToken(role, secret);
    // Session cookie (no Max-Age) -> cleared when the browser is fully closed; signed token is
    // only trusted for 12 hours as a backstop (see roleFromCookie).
    return new Response(JSON.stringify({ ok: true, role }), { status: 200, headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      "Set-Cookie": `cc_auth=${encodeURIComponent(token)}; Path=/; HttpOnly; Secure; SameSite=Lax`
    }});
  }

  // Everything else requires a valid session.
  const role = await roleFromCookie(request.headers.get("Cookie"), secret);
  if (!role) return loginPage("");

  // Serve the role's report. ASSETS serves the static file directly (no re-run of this
  // middleware), so there is no loop and the file path is never exposed.
  const assetUrl = new URL(url);
  assetUrl.pathname = role === "owner" ? "/full.html" : "/viewer.html";
  const assetRes = await env.ASSETS.fetch(new Request(assetUrl.toString(), { method: "GET" }));
  const headers = new Headers(assetRes.headers);
  headers.set("Cache-Control", "no-store");
  return new Response(assetRes.body, { status: assetRes.status, headers });
}
