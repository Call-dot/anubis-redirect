/**
 * Anubis-gated redirect
 * ---------------------
 * Serves an Anubis-style proof-of-work challenge. Once the client solves it, a
 * signed auth cookie is issued and the visitor is redirected to TARGET.
 *
 * Implements the Anubis challenge protocol surface:
 *   GET /.within.website/x/cmd/anubis/api/make-challenge
 *   GET /.within.website/x/cmd/anubis/api/pass-challenge?response&nonce&elapsedTime&redir
 *   cookie: within.website-x-cmd-anubis-auth
 *
 * Proof of work: sha256(challenge + nonce) must have DIFFICULTY leading hex zeros.
 */

var TARGET = "https://example.com/";
var DIFFICULTY = 4; // leading hex zeros (~65k hashes on average)
var AUTH_COOKIE = "within.website-x-cmd-anubis-auth";
var CHALLENGE_COOKIE = "within.website-x-cmd-anubis-challenge";
var AUTH_TTL = 3600; // seconds
var CHALLENGE_TTL = 600; // seconds

var enc = new TextEncoder();

/* ------------------------------------------------------------------ utils */

function hex(bytes) {
  var b = new Uint8Array(bytes);
  var s = "";
  for (var i = 0; i < b.length; i++) s += b[i].toString(16).padStart(2, "0");
  return s;
}

function randomHex(nBytes) {
  return hex(crypto.getRandomValues(new Uint8Array(nBytes)));
}

function b64urlEncode(input) {
  var b = typeof input === "string" ? enc.encode(input) : new Uint8Array(input);
  var bin = "";
  for (var i = 0; i < b.length; i++) bin += String.fromCharCode(b[i]);
  var s = btoa(bin);
  var out = "";
  for (var j = 0; j < s.length; j++) {
    var c = s.charAt(j);
    if (c === "+") out += "-";
    else if (c === "/") out += "_";
    else if (c === "=") continue;
    else out += c;
  }
  return out;
}

function b64urlDecode(str) {
  var s = "";
  for (var i = 0; i < str.length; i++) {
    var c = str.charAt(i);
    if (c === "-") s += "+";
    else if (c === "_") s += "/";
    else s += c;
  }
  var rem = s.length % 4;
  if (rem === 2) s += "==";
  else if (rem === 3) s += "=";
  var bin = atob(s);
  var out = new Uint8Array(bin.length);
  for (var k = 0; k < bin.length; k++) out[k] = bin.charCodeAt(k);
  return out;
}

async function hmac(secret, data) {
  var key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(data)));
}

async function sha256hex(str) {
  return hex(await crypto.subtle.digest("SHA-256", enc.encode(str)));
}

function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  var r = 0;
  for (var i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}

function getCookie(request, name) {
  var header = request.headers.get("Cookie") || "";
  var parts = header.split(";");
  for (var i = 0; i < parts.length; i++) {
    var trimmed = parts[i].trim();
    var eq = trimmed.indexOf("=");
    if (eq < 0) continue;
    if (trimmed.slice(0, eq) === name) return trimmed.slice(eq + 1);
  }
  return null;
}

function isDigits(s) {
  if (!s || s.length > 20) return false;
  for (var i = 0; i < s.length; i++) {
    var c = s.charCodeAt(i);
    if (c < 48 || c > 57) return false;
  }
  return true;
}

function sanitizeRedir(value) {
  if (!value) return "/";
  if (value.charAt(0) !== "/") return "/";
  if (value.charAt(1) === "/") return "/";
  if (value.charCodeAt(1) === 92) return "/";
  return value;
}

/* --------------------------------------------------------------- handlers */

async function isAuthorized(request, secret) {
  var raw = getCookie(request, AUTH_COOKIE);
  if (!raw) return false;
  var idx = raw.lastIndexOf(".");
  if (idx < 0) return false;
  var payloadPart = raw.slice(0, idx);
  var sig = raw.slice(idx + 1);
  var expected = b64urlEncode(await hmac(secret, payloadPart));
  if (!timingSafeEqual(sig, expected)) return false;
  try {
    var payload = JSON.parse(new TextDecoder().decode(b64urlDecode(payloadPart)));
    return typeof payload.exp === "number" && payload.exp > Math.floor(Date.now() / 1000);
  } catch (err) {
    return false;
  }
}

async function issueChallenge(secret) {
  var challenge = randomHex(16);
  var sig = b64urlEncode(await hmac(secret, "challenge:" + challenge));
  return { challenge: challenge, cookie: challenge + "." + sig };
}

async function challengePage(secret) {
  var issued = await issueChallenge(secret);
  return new Response(renderPage(issued.challenge, DIFFICULTY), {
    status: 200,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "Set-Cookie":
        CHALLENGE_COOKIE + "=" + issued.cookie +
        "; Path=/; HttpOnly; SameSite=Lax; Max-Age=" + CHALLENGE_TTL + "; Secure"
    }
  });
}

async function makeChallenge(secret) {
  var issued = await issueChallenge(secret);
  var body = JSON.stringify({
    challenge: issued.challenge,
    rules: { algorithm: "fast", difficulty: DIFFICULTY, report_as: DIFFICULTY }
  });
  return new Response(body, {
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      "Set-Cookie":
        CHALLENGE_COOKIE + "=" + issued.cookie +
        "; Path=/; HttpOnly; SameSite=Lax; Max-Age=" + CHALLENGE_TTL + "; Secure"
    }
  });
}

async function passChallenge(request, url, secret) {
  var response = (url.searchParams.get("response") || "").toLowerCase();
  var nonce = url.searchParams.get("nonce") || "";
  var redir = sanitizeRedir(url.searchParams.get("redir"));

  var cookie = getCookie(request, CHALLENGE_COOKIE);
  if (!cookie) return failPage("No challenge cookie was found. Please reload the page.");

  var idx = cookie.lastIndexOf(".");
  if (idx < 0) return failPage("Malformed challenge cookie.");
  var challenge = cookie.slice(0, idx);
  var sig = cookie.slice(idx + 1);
  var expectedSig = b64urlEncode(await hmac(secret, "challenge:" + challenge));
  if (!timingSafeEqual(sig, expectedSig)) return failPage("Challenge signature is invalid.");

  if (!isDigits(nonce)) return failPage("Nonce is malformed.");

  var hash = await sha256hex(challenge + nonce);
  if (hash !== response) return failPage("Response does not match the challenge.");
  if (hash.slice(0, DIFFICULTY) !== "0".repeat(DIFFICULTY)) {
    return failPage("Proof of work was insufficient.");
  }

  var now = Math.floor(Date.now() / 1000);
  var payloadPart = b64urlEncode(JSON.stringify({ iat: now, exp: now + AUTH_TTL }));
  var token = payloadPart + "." + b64urlEncode(await hmac(secret, payloadPart));

  var headers = new Headers({
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store"
  });
  headers.append(
    "Set-Cookie",
    AUTH_COOKIE + "=" + token +
      "; Path=/; HttpOnly; SameSite=Lax; Max-Age=" + AUTH_TTL + "; Secure"
  );
  headers.append(
    "Set-Cookie",
    CHALLENGE_COOKIE + "=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0; Secure"
  );

  return new Response(successPage(redir), { status: 200, headers: headers });
}

/* ----------------------------------------------------------------- markup */

function failPage(message) {
  var body =
    '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">' +
    "<title>Verification failed</title>" +
    "<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;" +
    "background:#111;color:#e6e6e6;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;padding:24px}" +
    "main{max-width:560px}h1{font-size:1.2rem;color:#ff8080}p{line-height:1.6;color:#b9b9b9;" +
    "font-size:.9rem}a{color:#7cc4ff}</style></head><body><main>" +
    "<h1>Verification failed</h1><p>" + message + "</p>" +
    '<p><a href="/">Try again</a></p></main></body></html>';
  return new Response(body, {
    status: 403,
    headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" }
  });
}

function successPage(redir) {
  var attr = redir.split('"').join("&quot;");
  var body =
    '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">' +
    '<meta http-equiv="refresh" content="0; url=' + attr + '">' +
    "<title>Verified</title></head>" +
    '<body style="background:#111;color:#e6e6e6;font-family:ui-monospace,monospace;padding:2rem">' +
    '<p>Verified. Redirecting to <a style="color:#7cc4ff" href="' + attr + '">' + attr + "</a>...</p>" +
    "<script>location.replace(" + JSON.stringify(redir) + ");</script></body></html>";
  return body;
}

function renderPage(challenge, difficulty) {
  var workerSrc = [
    "var K = new Uint32Array([0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,",
    "0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,",
    "0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,",
    "0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,",
    "0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,",
    "0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,",
    "0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,",
    "0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);",
    "function rotr(x, n) { return (x >>> n) | (x << (32 - n)); }",
    "function sha256hex(bytes) {",
    "  var l = bytes.length;",
    "  var blocks = Math.ceil((l + 9) / 64);",
    "  var padded = new Uint8Array(blocks * 64);",
    "  padded.set(bytes);",
    "  padded[l] = 0x80;",
    "  var dv = new DataView(padded.buffer);",
    "  var bits = l * 8;",
    "  dv.setUint32(blocks * 64 - 8, Math.floor(bits / 4294967296));",
    "  dv.setUint32(blocks * 64 - 4, bits >>> 0);",
    "  var H = new Uint32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]);",
    "  var w = new Uint32Array(64);",
    "  for (var blk = 0; blk < blocks; blk++) {",
    "    var off = blk * 64;",
    "    for (var i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4);",
    "    for (var i = 16; i < 64; i++) {",
    "      var s0 = rotr(w[i-15],7) ^ rotr(w[i-15],18) ^ (w[i-15] >>> 3);",
    "      var s1 = rotr(w[i-2],17) ^ rotr(w[i-2],19) ^ (w[i-2] >>> 10);",
    "      w[i] = (w[i-16] + s0 + w[i-7] + s1) >>> 0;",
    "    }",
    "    var a=H[0],b=H[1],c=H[2],d=H[3],e=H[4],f=H[5],g=H[6],h=H[7];",
    "    for (var i = 0; i < 64; i++) {",
    "      var S1 = rotr(e,6) ^ rotr(e,11) ^ rotr(e,25);",
    "      var ch = (e & f) ^ (~e & g);",
    "      var t1 = (h + S1 + ch + K[i] + w[i]) >>> 0;",
    "      var S0 = rotr(a,2) ^ rotr(a,13) ^ rotr(a,22);",
    "      var maj = (a & b) ^ (a & c) ^ (b & c);",
    "      var t2 = (S0 + maj) >>> 0;",
    "      h=g; g=f; f=e; e=(d+t1)>>>0; d=c; c=b; b=a; a=(t1+t2)>>>0;",
    "    }",
    "    H[0]=(H[0]+a)>>>0; H[1]=(H[1]+b)>>>0; H[2]=(H[2]+c)>>>0; H[3]=(H[3]+d)>>>0;",
    "    H[4]=(H[4]+e)>>>0; H[5]=(H[5]+f)>>>0; H[6]=(H[6]+g)>>>0; H[7]=(H[7]+h)>>>0;",
    "  }",
    '  var out = "";',
    '  for (var i = 0; i < 8; i++) out += H[i].toString(16).padStart(8, "0");',
    "  return out;",
    "}",
    "self.onmessage = function (e) {",
    "  var challenge = e.data.challenge, difficulty = e.data.difficulty;",
    "  var enc = new TextEncoder();",
    "  var prefix = enc.encode(challenge);",
    "  var buf = new Uint8Array(prefix.length + 20);",
    "  buf.set(prefix);",
    '  var target = new Array(difficulty + 1).join("0");',
    "  var t0 = Date.now();",
    "  for (var nonce = 0; ; nonce++) {",
    "    var ns = String(nonce);",
    "    var n = prefix.length + ns.length;",
    "    for (var i = 0; i < ns.length; i++) buf[prefix.length + i] = ns.charCodeAt(i);",
    "    var h = sha256hex(buf.subarray(0, n));",
    "    if (h.slice(0, difficulty) === target) {",
    "      self.postMessage({ nonce: nonce, hash: h, elapsed: Date.now() - t0 });",
    "      return;",
    "    }",
    "    if ((nonce & 16383) === 0) self.postMessage({ progress: nonce });",
    "  }",
    "};"
  ].join("\n");

  var lines = [
    "<!DOCTYPE html>",
    '<html lang="en">',
    "<head>",
    '<meta charset="utf-8">',
    '<meta name="viewport" content="width=device-width, initial-scale=1">',
    '<meta name="robots" content="noindex">',
    "<title>Making sure you're not a bot!</title>",
    "<style>",
    "  :root { color-scheme: dark; }",
    "  * { box-sizing: border-box; }",
    "  body { margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center;",
    "         background:#111; color:#e6e6e6; padding:24px;",
    "         font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }",
    "  main { max-width: 620px; width:100%; }",
    "  h1 { font-size:1.3rem; margin:0 0 1.1rem; letter-spacing:-.01em; }",
    "  p { line-height:1.65; color:#b9b9b9; font-size:.9rem; margin:0 0 .9rem; }",
    "  strong { color:#e6e6e6; }",
    "  .bar { height:6px; background:#232323; border-radius:3px; overflow:hidden; margin:1.6rem 0 .7rem; }",
    "  .bar > div { height:100%; width:0%; background:#7cc4ff; transition: width .25s linear; }",
    "  #status { font-size:.82rem; color:#8a8a8a; margin:0; }",
    "  .err { color:#ff8080; }",
    "</style>",
    "</head>",
    "<body>",
    "<main>",
    "  <h1>Making sure you're not a bot!</h1>",
    "  <p>This site is protected by <strong>Anubis</strong>, a proof-of-work challenge that keeps",
    "     automated scrapers from hammering it. Your browser is solving a small puzzle &mdash;",
    "     this normally takes a second or two.</p>",
    '  <div class="bar"><div id="fill"></div></div>',
    '  <p id="status">Calculating proof of work&hellip;</p>',
    '  <noscript><p class="err">JavaScript is required to pass this check.</p></noscript>',
    "</main>",
    "<script>",
    "(function () {",
    "  var CHALLENGE = " + JSON.stringify(challenge) + ";",
    "  var DIFFICULTY = " + difficulty + ";",
    "  var WORKER_SRC = " + JSON.stringify(workerSrc) + ";",
    '  var statusEl = document.getElementById("status");',
    '  var fillEl = document.getElementById("fill");',
    "",
    '  var blob = new Blob([WORKER_SRC], { type: "application/javascript" });',
    "  var worker = new Worker(URL.createObjectURL(blob));",
    "",
    "  worker.onmessage = function (e) {",
    "    var d = e.data;",
    "    if (d.progress !== undefined) {",
    "      var pct = Math.min(95, Math.round(100 * (1 - Math.pow(0.5, d.progress / 65536))));",
    '      fillEl.style.width = pct + "%";',
    '      statusEl.textContent = "Calculating proof of work... " + d.progress.toLocaleString() + " hashes";',
    "      return;",
    "    }",
    '    fillEl.style.width = "100%";',
    '    statusEl.textContent = "Verifying...";',
    '    var q = "?response=" + encodeURIComponent(d.hash) +',
    '            "&nonce=" + encodeURIComponent(String(d.nonce)) +',
    '            "&elapsedTime=" + encodeURIComponent(String(d.elapsed)) +',
    '            "&redir=" + encodeURIComponent("/");',
    '    location.href = "/.within.website/x/cmd/anubis/api/pass-challenge" + q;',
    "  };",
    "",
    "  worker.onerror = function () {",
    '    statusEl.className = "err";',
    '    statusEl.textContent = "Could not run the proof-of-work worker.";',
    "  };",
    "",
    "  worker.postMessage({ challenge: CHALLENGE, difficulty: DIFFICULTY });",
    "})();",
    "</script>",
    "</body>",
    "</html>"
  ];
  return lines.join("\n");
}

/* ----------------------------------------------------------------- worker */

export default {
  async fetch(request, env) {
    var url = new URL(request.url);
    var secret = env.ANUBIS_SECRET || "insecure-default-secret";

    if (url.pathname === "/favicon.ico") {
      return new Response(null, { status: 204 });
    }

    if (url.pathname === "/.within.website/x/cmd/anubis/api/pass-challenge") {
      return passChallenge(request, url, secret);
    }

    if (url.pathname === "/.within.website/x/cmd/anubis/api/make-challenge") {
      return makeChallenge(secret);
    }

    if (url.pathname.indexOf("/.within.website/") === 0) {
      return new Response("Not found", { status: 404 });
    }

    if (await isAuthorized(request, secret)) {
      return Response.redirect(TARGET, 302);
    }

    return challengePage(secret);
  }
};
