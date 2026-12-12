"""The review page: one dependency-free HTML file with inline CSS and JS (no CDN, no fonts,
no images). Agent-written text is only ever inserted with textContent, and the page's
Content-Security-Policy allows exactly this script and style (by hash) and same-origin fetches."""

from __future__ import annotations

import base64
import hashlib

STYLE = """
:root{--bg:#fff;--fg:#1b1f24;--muted:#5b636e;--line:#d6dae0;--card:#f6f8fa;--ok:#116329;--bad:#a40e26;--acc:#0b57d0}
@media (prefers-color-scheme:dark){:root{--bg:#0d1117;--fg:#e6edf3;--muted:#9aa4af;--line:#30363d;--card:#161b22;
--ok:#3fb950;--bad:#f85149;--acc:#58a6ff}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:16px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:760px;margin:0 auto;padding:16px}h1{font-size:1.3rem;margin:0 0 4px}
.muted{color:var(--muted);font-size:.9rem}.bar{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:12px 0}
button{font:inherit;padding:10px 14px;border-radius:8px;border:1px solid var(--line);background:var(--card);
color:var(--fg);min-height:44px;cursor:pointer}button.ok{border-color:var(--ok);color:var(--ok)}
button.bad{border-color:var(--bad);color:var(--bad)}button:disabled{opacity:.5;cursor:default}
input[type=text]{font:inherit;padding:8px;border:1px solid var(--line);border-radius:8px;background:var(--bg);
color:var(--fg);width:100%}.card{border:1px solid var(--line);border-radius:10px;padding:12px;margin:12px 0;
background:var(--card)}.row{display:flex;gap:8px;align-items:center}.k{color:var(--muted);font-size:.85rem}
pre{white-space:pre-wrap;word-break:break-word;margin:4px 0;font:13px/1.4 ui-monospace,Menlo,Consolas,monospace}
#status{min-height:1.4em}.warn{color:var(--bad)}
"""

SCRIPT = r"""
"use strict";
const $ = (s) => document.querySelector(s);
const el = (tag, text, cls) => { const e = document.createElement(tag); if (text !== undefined) e.textContent = text;
  if (cls) e.className = cls; return e; };
const say = (msg, bad) => { const s = $("#status"); s.textContent = msg; s.className = bad ? "warn" : "muted"; };
function toBuf(s) { s = s.replace(/-/g, "+").replace(/_/g, "/"); while (s.length % 4) s += "=";
  const b = atob(s); const u = new Uint8Array(b.length); for (let i = 0; i < b.length; i++) u[i] = b.charCodeAt(i);
  return u.buffer; }
function toB64u(buf) { const u = new Uint8Array(buf); let s = ""; for (const c of u) s += String.fromCharCode(c);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); }
let view = null;
try { view = sessionStorage.getItem("cg_view"); } catch (e) { view = null; }
function keep(v) { view = v;
  try { if (v) sessionStorage.setItem("cg_view", v); else sessionStorage.removeItem("cg_view"); }
  catch (e) { /* storage blocked: stays in memory */ } }
async function post(path, body) {
  const r = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body || {}), credentials: "same-origin" });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || ("HTTP " + r.status));
  return j;
}
async function getAssertion(pk) {
  pk.challenge = toBuf(pk.challenge);
  (pk.allowCredentials || []).forEach((c) => { c.id = toBuf(c.id); });
  const c = await navigator.credentials.get({ publicKey: pk });
  return { id: c.id, rawId: toB64u(c.rawId), type: c.type, clientExtensionResults: c.getClientExtensionResults(),
    response: { clientDataJSON: toB64u(c.response.clientDataJSON),
      authenticatorData: toB64u(c.response.authenticatorData), signature: toB64u(c.response.signature),
      userHandle: c.response.userHandle ? toB64u(c.response.userHandle) : null } };
}
async function signIn() {
  try { const o = await post("/passkey/login/options");
    const credential = await getAssertion(o.publicKey);
    const r = await post("/passkey/login", { ticket: o.ticket, credential }); keep(r.view); await load();
  } catch (e) { say("Sign-in failed: " + e.message, true); }
}
async function signOut() { try { await post("/passkey/logout"); } catch (e) { /* already out */ }
  keep(null); await load(); }
async function decide(p, decision, reason) {
  const o = await post("/passkey/decision/options", { proposal_id: p.id, decision, digest: p.digest });
  say("Confirm with your passkey: " + o.message);
  const credential = await getAssertion(o.publicKey);
  return post("/passkey/decision", { ticket: o.ticket, credential, reason });
}
async function run(list, decision) {
  const reasonOf = (p) => (document.getElementById("reason-" + p.id) || {}).value || "";
  for (const p of list) {
    const leak = decision === "approve" && p.leak_sources.length && !("comment" in p.changes);
    const d = leak ? ((document.getElementById("leak-" + p.id) || {}).checked ? "approve+leak" : null) : decision;
    if (!d) { say(p.id + ": tick the leak check first", true); return; }
    try { const r = await decide(p, d, reasonOf(p)); say(p.id + ": " + r.state + " by " + r.reviewer); }
    catch (e) { say(p.id + ": " + e.message, true); await load(); return; }
  }
  await load();
}
function render(data) {
  const box = $("#list"); box.replaceChildren();
  $("#who").textContent = data.full ? ("Signed in as " + data.reviewer + " (full text shown)") :
    "Not signed in: titles and held comments are hidden.";
  $("#signin").hidden = !!data.full; $("#signout").hidden = !data.full; $("#batch").hidden = !data.full;
  const rows = data.proposals.filter((p) => p.state === "pending");
  if (!rows.length) { box.append(el("p", "No pending proposals.", "muted")); return; }
  for (const p of rows) {
    const card = el("div", undefined, "card");
    const head = el("div", undefined, "row");
    if (data.full) { const cb = document.createElement("input"); cb.type = "checkbox"; cb.className = "pick";
      cb.dataset.id = p.id; head.append(cb); }
    head.append(el("strong", p.id + "  " + p.issue_id));
    card.append(head, el("div", "agent: " + p.agent_id + "   expires: " + p.expires_at, "k"));
    if (p.kind === "release" && !data.full) card.append(el("div", "RELEASE (sign in to see what ships)", "warn"));
    if (!data.full) { card.append(el("div", "changes: " + p.fields.join(", "), "k")); box.append(card); continue; }
    if (p.release) {
      const r = p.release;
      card.append(el("div", (r.production ? "PRODUCTION RELEASE to " : "Release to ") + r.environment,
        r.production ? "warn" : "k"));
      card.append(el("pre", [r.repo + " @ " + r.sha_short + (r.ref ? "  (" + r.ref + ")" : ""),
        "artifacts: " + r.artifacts_short.join(", "), "checks: " + r.checks,
        "requested by: " + r.requested_by + (r.ticket ? "   ticket: " + r.ticket : "") +
        (r.pull_request ? "   PR #" + r.pull_request : "")].join("\n")));
    }
    card.append(el("div", "Proposed change", "k"), el("pre", JSON.stringify(p.changes, null, 2)));
    card.append(el("div", "Before", "k"), el("pre", JSON.stringify(p.before, null, 2)));
    card.append(el("div", "Rationale (written by the agent: untrusted)", "k"), el("pre", p.rationale));
    card.append(el("div", "Evidence", "k"), el("pre", JSON.stringify(p.evidence, null, 2)));
    card.append(el("div", "digest " + p.digest, "k"));
    if (p.leak_sources.length && !("comment" in p.changes)) {
      const lab = el("label", undefined, "row warn"); const cb = document.createElement("input");
      cb.type = "checkbox"; cb.id = "leak-" + p.id;
      lab.append(cb, el("span", "Written after the agent read " + p.leak_sources.join(", ") +
        ". I checked it carries nothing private.")); card.append(lab);
    }
    const reason = document.createElement("input"); reason.type = "text"; reason.id = "reason-" + p.id;
    reason.placeholder = "Reason (for a reject)"; card.append(reason);
    const bar = el("div", undefined, "bar");
    const a = el("button", "Approve", "ok"); a.onclick = () => run([p], "approve");
    const r = el("button", "Reject", "bad"); r.onclick = () => run([p], "reject");
    bar.append(a, r); card.append(bar); box.append(card);
  }
  window.current = rows;
}
function picked() { const ids = [...document.querySelectorAll(".pick:checked")].map((c) => c.dataset.id);
  return (window.current || []).filter((p) => ids.includes(p.id)); }
async function load() {
  try { const r = await fetch("/proposals", { credentials: "same-origin",
      headers: view ? { "X-CommitGuard-View": view } : {} }); render(await r.json()); }
  catch (e) { say("Couldn't load proposals: " + e.message, true); }
}
async function enroll() {
  try { const code = $("#code").value.trim();
    const o = await post("/passkey/enroll/options", { code });
    const pk = o.publicKey; pk.challenge = toBuf(pk.challenge); pk.user.id = toBuf(pk.user.id);
    (pk.excludeCredentials || []).forEach((c) => { c.id = toBuf(c.id); });
    const c = await navigator.credentials.create({ publicKey: pk });
    const credential = { id: c.id, rawId: toB64u(c.rawId), type: c.type,
      clientExtensionResults: c.getClientExtensionResults(),
      response: { clientDataJSON: toB64u(c.response.clientDataJSON),
        attestationObject: toB64u(c.response.attestationObject),
        transports: c.response.getTransports ? c.response.getTransports() : [] } };
    const r = await post("/passkey/enroll", { ticket: o.ticket, credential });
    say("Passkey enrolled for " + r.name + ". You can now review at /review.");
  } catch (e) { say("Enrollment failed: " + e.message, true); }
}
window.addEventListener("DOMContentLoaded", () => {
  if (!window.PublicKeyCredential) say("This browser doesn't support passkeys.", true);
  if (location.pathname === "/enroll") {
    $("#review").hidden = true; $("#enroll").hidden = false;
    const m = /code=([A-Za-z0-9-]+)/.exec(location.hash);
    if (m) { $("#code").value = m[1]; history.replaceState(null, "", "/enroll"); }
    $("#enroll-go").onclick = enroll; return;
  }
  $("#signin").onclick = signIn; $("#signout").onclick = signOut;
  $("#approve-sel").onclick = () => run(picked(), "approve");
  $("#reject-sel").onclick = () => run(picked(), "reject");
  load();
});
"""

PAGE = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>CommitGuard review</title>
<style>{STYLE}</style></head>
<body><main>
<section id="review">
<h1>CommitGuard review</h1>
<p class="muted">Each decision asks for your passkey and covers one proposal exactly as shown.
Confirm only prompts you started here.</p>
<div class="bar"><button id="signin">Sign in with passkey</button><button id="signout" hidden>Sign out</button>
<span id="who" class="muted"></span></div>
<div class="bar" id="batch" hidden><button id="approve-sel" class="ok">Approve selected</button>
<button id="reject-sel" class="bad">Reject selected</button><span class="muted">one passkey prompt each</span></div>
<div id="list"></div>
</section>
<section id="enroll" hidden>
<h1>Enroll a passkey</h1>
<p class="muted">Enter the code that <code>commitguard passkey-enroll</code> showed in your terminal.
It works once, for 10 minutes.</p>
<input type="text" id="code" autocomplete="one-time-code" autocapitalize="characters" spellcheck="false">
<div class="bar"><button id="enroll-go" class="ok">Create passkey</button></div>
</section>
<p id="status" class="muted" role="status"></p>
</main><script>{SCRIPT}</script></body></html>
"""


def _hash(text: str) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode() + "'"


CSP = (f"default-src 'none'; script-src {_hash(SCRIPT)}; style-src {_hash(STYLE)}; connect-src 'self'; "
       "img-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
