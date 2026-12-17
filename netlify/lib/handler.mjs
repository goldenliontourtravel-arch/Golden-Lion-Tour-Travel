// EMS cloud backend: accounts, data sync and invoice files on Netlify Blobs.
// Dependencies are injected (getStore, env) so the same code runs on Netlify and in tests.
import { createHmac, randomBytes, scrypt as scryptCb, timingSafeEqual, createHash } from "node:crypto";
import { promisify } from "node:util";
const scrypt = promisify(scryptCb);

const COLLS = { tx: "id", emp: "id", bk: "id", log: "id", runs: "month", cfg: "id" };
const TOKEN_DAYS = 30, MAX_FILE = 5 * 1024 * 1024, MAX_JSON = 4 * 1024 * 1024;
const MAX_ROWS = 100000, MAX_BATCH = 2000, LOCK_AFTER = 5, LOCK_MS = 15 * 60 * 1000;
const SCRYPT = { N: 16384, r: 8, p: 1, len: 64 };

const sha = s => createHash("sha256").update(s).digest("hex");
const b64u = b => Buffer.from(b).toString("base64url");
const json = (o, status = 200, extra = {}) => new Response(JSON.stringify(o), {
  status, headers: { "content-type": "application/json", "cache-control": "no-store", ...extra } });
class HttpError extends Error { constructor(status, msg, extra) { super(msg); this.status = status; this.extra = extra; } }
const bad = (s, m, x) => { throw new HttpError(s, m, x); };
const safeEq = (a, b) => { const x = Buffer.from(a), y = Buffer.from(b); return x.length === y.length && timingSafeEqual(x, y); };
const emailOf = v => String(v || "").trim().toLowerCase();
const validEmail = e => e.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);

export function createHandler({ getStore, env = process.env }) {
  const store = name => getStore({ name, consistency: "strong" });
  const users = () => store("ems-users"), data = () => store("ems-data"),
        files = () => store("ems-files"), locks = () => store("ems-locks");

  const secret = () => {
    const s = env.AUTH_SECRET || "";
    if (s.length < 30) bad(500, "The server isn’t set up yet: add an AUTH_SECRET environment variable (30+ random characters) in Netlify, then redeploy.");
    return s;
  };
  const sign = body => b64u(createHmac("sha256", secret()).update(body).digest());
  const makeToken = u => {
    const body = b64u(JSON.stringify({ u: u.id, h: sha(u.email), v: u.tv || 0, x: Date.now() + TOKEN_DAYS * 864e5 }));
    return body + "." + sign(body);
  };
  const hashPw = async (pw, salt = randomBytes(16)) => ({
    salt: salt.toString("hex"), ...SCRYPT,
    hash: (await scrypt(pw, salt, SCRYPT.len, { N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p })).toString("hex") });
  const checkPw = async (pw, rec) => {
    const h = await scrypt(pw, Buffer.from(rec.salt, "hex"), rec.len, { N: rec.N, r: rec.r, p: rec.p });
    return safeEq(h.toString("hex"), rec.hash);
  };
  const DUMMY = { salt: "00".repeat(16), hash: "00".repeat(64), ...SCRYPT };

  async function authed(req) {
    const m = /^Bearer (.+)$/.exec(req.headers.get("authorization") || "");
    if (!m) bad(401, "Please sign in.");
    const [body, sig] = m[1].split(".");
    if (!body || !sig || !safeEq(sig, sign(body))) bad(401, "Please sign in again.");
    let p; try { p = JSON.parse(Buffer.from(body, "base64url").toString()); } catch { bad(401, "Please sign in again."); }
    if (!p || p.x < Date.now()) bad(401, "Your session expired. Please sign in again.");
    const rec = await users().get("u/" + p.h, { type: "json" });
    if (!rec || rec.id !== p.u || (rec.tv || 0) !== p.v) bad(401, "Your session ended. Please sign in again.");
    return rec;
  }
  async function body(req, max = MAX_JSON) {
    const len = +req.headers.get("content-length") || 0;
    if (len > max) bad(413, "That request is too large.");
    const t = await req.text();
    if (t.length > max) bad(413, "That request is too large.");
    try { return JSON.parse(t || "{}"); } catch { bad(400, "Bad request."); }
  }
  async function signupOpen() {
    const flag = String(env.ALLOW_SIGNUP ?? "").trim().toLowerCase();
    if (flag === "true") return true;
    if (flag === "false") return false;
    // default: only the very first account can be created
    const { blobs } = await users().list({ prefix: "u/" });
    return blobs.length === 0;
  }

  /* ---- accounts ---- */
  async function signup(req) {
    const { email, password } = await body(req, 10000), e = emailOf(email);
    if (!validEmail(e)) bad(400, "Enter a valid email address.");
    if (typeof password !== "string" || password.length < 8 || password.length > 200) bad(400, "Use a password of at least 8 characters.");
    secret();
    if (!(await signupOpen())) bad(403, "Sign-up is closed on this site. Sign in with your existing account.");
    const u = { id: randomBytes(16).toString("hex"), email: e, tv: 0, created: Date.now(), pw: await hashPw(password) };
    const r = await users().setJSON("u/" + sha(e), u, { onlyIfNew: true });
    if (r && r.modified === false) bad(409, "That email already has an account. Sign in instead.");
    return json({ token: makeToken(u), user: { id: u.id, email: u.email } });
  }
  async function login(req) {
    const { email, password } = await body(req, 10000), e = emailOf(email);
    secret();
    const lk = "l/" + sha(e), L = (await locks().get(lk, { type: "json" })) || { n: 0, until: 0 };
    if (L.until > Date.now()) {
      const s = Math.ceil((L.until - Date.now()) / 1000);
      bad(429, `Too many wrong attempts. Try again in ${Math.ceil(s / 60)} minute(s).`, { "retry-after": String(s) });
    }
    const u = await users().get("u/" + sha(e), { type: "json" });
    const ok = typeof password === "string" && password.length <= 200 && await checkPw(password, u ? u.pw : DUMMY) && !!u;
    if (!ok) {
      const n = (L.until && L.until <= Date.now() ? 0 : L.n) + 1;
      await locks().setJSON(lk, { n: n >= LOCK_AFTER ? 0 : n, until: n >= LOCK_AFTER ? Date.now() + LOCK_MS : 0 });
      bad(401, "Wrong email or password.");
    }
    if (L.n || L.until) await locks().delete(lk);
    return json({ token: makeToken(u), user: { id: u.id, email: u.email } });
  }
  async function logoutAll(req) {
    const u = await authed(req);
    u.tv = (u.tv || 0) + 1;
    await users().setJSON("u/" + sha(u.email), u);
    return json({ token: makeToken(u) });
  }
  async function changePassword(req) {
    const u = await authed(req), { current, next } = await body(req, 10000);
    if (typeof current !== "string" || !(await checkPw(current, u.pw))) bad(403, "Current password is wrong.");
    if (typeof next !== "string" || next.length < 8 || next.length > 200) bad(400, "Use a new password of at least 8 characters.");
    u.pw = await hashPw(next); u.tv = (u.tv || 0) + 1;
    await users().setJSON("u/" + sha(u.email), u);
    return json({ token: makeToken(u) });
  }

  /* ---- data: one JSON blob per collection, written with compare-and-swap ---- */
  const dkey = (uid, c) => `d/${uid}/${c}`;
  async function pull(req, u) {
    const known = (() => { try { return JSON.parse(new URL(req.url).searchParams.get("revs") || "{}") || {}; } catch { return {}; } })();
    const out = {}, revs = {};
    await Promise.all(Object.keys(COLLS).map(async c => {
      const e = await data().getWithMetadata(dkey(u.id, c), { type: "json" });
      revs[c] = e ? e.etag : "";
      if (known[c] === undefined || known[c] !== revs[c]) out[c] = e && e.data && Array.isArray(e.data.rows) ? e.data.rows : [];
    }));
    return json({ revs, data: out });
  }
  async function push(req, u) {
    const b = await body(req), c = b.coll, k = COLLS[c];
    if (!k) bad(400, "Unknown collection.");
    const up = Array.isArray(b.up) ? b.up : [], del = Array.isArray(b.del) ? b.del : [];
    if (up.length > MAX_BATCH || del.length > MAX_BATCH) bad(413, "Batch too large.");
    for (const r of up) {
      if (!r || typeof r !== "object" || Array.isArray(r) || typeof r[k] !== "string" || !r[k] || r[k].length > 64) bad(400, "A row is missing its id.");
      if (c === "cfg" && r[k] !== "cfg") bad(400, "Bad settings row.");
    }
    if (del.some(x => typeof x !== "string")) bad(400, "Bad delete list.");
    for (let attempt = 0; attempt < 8; attempt++) {
      const key = dkey(u.id, c), e = await data().getWithMetadata(key, { type: "json" });
      const m = new Map(((e && e.data && e.data.rows) || []).map(r => [r[k], r]));
      del.forEach(id => m.delete(id)); up.forEach(r => m.set(r[k], r));
      if (m.size > MAX_ROWS) bad(413, "Too many records.");
      const val = { rows: [...m.values()] };
      if (JSON.stringify(val).length > 5.5 * 1024 * 1024) bad(413, "This data set is too large for one record. Export older data and clear it.");
      const r = await data().setJSON(key, val, e ? { onlyIfMatch: e.etag } : { onlyIfNew: true });
      if (r && r.modified === false) { await new Promise(f => setTimeout(f, 40 + Math.random() * 120)); continue; }
      if (c === "tx") await Promise.all(del.filter(id => /^[\w-]{1,64}$/.test(id)).map(id => files().delete(`f/${u.id}/${id}`).catch(() => {})));
      return json({ rev: (r && r.etag) || "", prev: e ? e.etag : "" });
    }
    bad(409, "Another device was saving at the same moment. It will retry automatically.");
  }

  /* ---- invoice files ---- */
  const fid = id => /^[\w-]{1,64}$/.test(id || "") ? id : bad(400, "Bad file id.");
  async function filesRoute(req, u, rest) {
    if (!rest) {
      if (req.method !== "GET") bad(405, "Method not allowed.");
      const { blobs } = await files().list({ prefix: `f/${u.id}/` });
      return json({ ids: blobs.map(x => x.key.split("/").pop()) });
    }
    const id = fid(decodeURIComponent(rest)), key = `f/${u.id}/${id}`;
    if (req.method === "PUT") {
      const len = +req.headers.get("content-length") || 0;
      if (len > MAX_FILE) bad(413, "Invoice files can be up to 5 MB.");
      const buf = await req.arrayBuffer();
      if (buf.byteLength > MAX_FILE) bad(413, "Invoice files can be up to 5 MB.");
      let t = (req.headers.get("content-type") || "").split(";")[0].trim().toLowerCase();
      if (!/^[a-z0-9.+-]+\/[a-z0-9.+-]+$/.test(t)) t = "application/octet-stream";
      await files().set(key, buf, { metadata: { type: t } });
      return json({ ok: true });
    }
    if (req.method === "GET") {
      const e = await files().getWithMetadata(key, { type: "arrayBuffer" });
      if (!e) bad(404, "File not found.");
      return new Response(e.data, { headers: { "content-type": (e.metadata && e.metadata.type) || "application/octet-stream",
        "x-content-type-options": "nosniff", "content-security-policy": "sandbox", "cache-control": "private, no-store" } });
    }
    if (req.method === "DELETE") { await files().delete(key); return json({ ok: true }); }
    bad(405, "Method not allowed.");
  }

  /* ---- router ---- */
  return async function handle(req) {
    try {
      const url = new URL(req.url), path = url.pathname.replace(/^\/api\/?/, "").replace(/\/+$/, ""), m = req.method;
      if (path === "ping" && m === "GET") {
        let configured = (env.AUTH_SECRET || "").length >= 30, signup = false;
        try { signup = await signupOpen(); } catch {}
        return json({ ok: true, configured, signup });
      }
      if (m === "POST" && path === "signup") return await signup(req);
      if (m === "POST" && path === "login") return await login(req);
      const u = await authed(req);
      if (m === "GET" && path === "me") return json({ user: { id: u.id, email: u.email } });
      if (m === "POST" && path === "logout-all") return await logoutAll(req);
      if (m === "POST" && path === "password") return await changePassword(req);
      if (path === "data") {
        if (m === "GET") return await pull(req, u);
        if (m === "POST") return await push(req, u);
        bad(405, "Method not allowed.");
      }
      if (path === "files" || path.startsWith("files/")) return await filesRoute(req, u, path.slice(6));
      bad(404, "Not found.");
    } catch (e) {
      if (e instanceof HttpError) return json({ error: e.message }, e.status, e.extra);
      console.error(e);
      return json({ error: "Something went wrong on the server. Please try again." }, 500);
    }
  };
}
