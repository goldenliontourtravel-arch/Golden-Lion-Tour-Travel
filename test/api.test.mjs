import test from "node:test";
import assert from "node:assert/strict";
import { createHandler } from "../netlify/lib/handler.mjs";
import { makeFake } from "./fake-blobs.mjs";

const SECRET = "x".repeat(40);
const mk = (env = {}) => { const f = makeFake(); const h = createHandler({ getStore: f.getStore, env: { AUTH_SECRET: SECRET, ...env } }); return { h, f }; };
const call = (h, method, path, { token, json, raw, type } = {}) => h(new Request("http://x/api/" + path, {
  method, headers: { ...(token ? { authorization: "Bearer " + token } : {}), ...(json ? { "content-type": "application/json" } : type ? { "content-type": type } : {}) },
  body: json ? JSON.stringify(json) : raw }));
const J = async r => ({ s: r.status, ...(await r.json()) });

test("signup, login, wrong password, me", async () => {
  const { h } = mk();
  let r = await J(await call(h, "POST", "signup", { json: { email: "A@b.co", password: "password1" } }));
  assert.equal(r.s, 200); assert.ok(r.token);
  assert.equal((await J(await call(h, "GET", "me", { token: r.token }))).user.email, "a@b.co");
  assert.equal((await J(await call(h, "POST", "login", { json: { email: "a@b.co", password: "nope-nope" } }))).s, 401);
  assert.equal((await J(await call(h, "POST", "login", { json: { email: "a@B.co", password: "password1" } }))).s, 200);
  assert.equal((await J(await call(h, "GET", "me", { token: r.token + "x" }))).s, 401);
});
test("default: only the first account; ALLOW_SIGNUP overrides", async () => {
  const { h } = mk();
  await call(h, "POST", "signup", { json: { email: "a@b.co", password: "password1" } });
  assert.equal((await J(await call(h, "POST", "signup", { json: { email: "c@d.co", password: "password1" } }))).s, 403);
  assert.equal((await J(await call(h, "GET", "ping"))).signup, false);
  const o = mk({ ALLOW_SIGNUP: "true" });
  await call(o.h, "POST", "signup", { json: { email: "a@b.co", password: "password1" } });
  assert.equal((await J(await call(o.h, "POST", "signup", { json: { email: "c@d.co", password: "password1" } }))).s, 200);
  assert.equal((await J(await call(o.h, "POST", "signup", { json: { email: "c@d.co", password: "password1" } }))).s, 409);
  const c = mk({ ALLOW_SIGNUP: "false" });
  assert.equal((await J(await call(c.h, "POST", "signup", { json: { email: "a@b.co", password: "password1" } }))).s, 403);
});
test("missing AUTH_SECRET gives a clear error", async () => {
  const f = makeFake(), h = createHandler({ getStore: f.getStore, env: {} });
  const r = await J(await call(h, "POST", "signup", { json: { email: "a@b.co", password: "password1" } }));
  assert.equal(r.s, 500); assert.match(r.error, /AUTH_SECRET/);
  assert.equal((await J(await call(h, "GET", "ping"))).configured, false);
});
test("lockout after 5 wrong attempts", async () => {
  const { h } = mk();
  await call(h, "POST", "signup", { json: { email: "a@b.co", password: "password1" } });
  for (let i = 0; i < 5; i++) assert.equal((await J(await call(h, "POST", "login", { json: { email: "a@b.co", password: "bad-bad-bad" } }))).s, 401);
  assert.equal((await J(await call(h, "POST", "login", { json: { email: "a@b.co", password: "password1" } }))).s, 429);
});
test("data sync: upsert, delete, rev short-circuit, isolation between users", async () => {
  const { h } = mk({ ALLOW_SIGNUP: "true" });
  const a = (await J(await call(h, "POST", "signup", { json: { email: "a@b.co", password: "password1" } }))).token;
  const b = (await J(await call(h, "POST", "signup", { json: { email: "b@b.co", password: "password1" } }))).token;
  let r = await J(await call(h, "POST", "data", { token: a, json: { coll: "tx", up: [{ id: "t1", amt: 5 }, { id: "t2", amt: 7 }], del: [] } }));
  assert.equal(r.s, 200); assert.equal(r.prev, "");
  let g = await J(await call(h, "GET", "data", { token: a }));
  assert.equal(g.data.tx.length, 2); assert.deepEqual(g.data.emp, []);
  const g2 = await J(await call(h, "GET", "data?revs=" + encodeURIComponent(JSON.stringify(g.revs)), { token: a }));
  assert.deepEqual(g2.data, {});
  r = await J(await call(h, "POST", "data", { token: a, json: { coll: "tx", up: [], del: ["t1"] } }));
  assert.equal(r.prev, g.revs.tx);
  g = await J(await call(h, "GET", "data", { token: a }));
  assert.deepEqual(g.data.tx.map(x => x.id), ["t2"]);
  assert.deepEqual((await J(await call(h, "GET", "data", { token: b }))).data.tx, []);
  assert.equal((await J(await call(h, "POST", "data", { token: a, json: { coll: "nope", up: [] } }))).s, 400);
  assert.equal((await J(await call(h, "POST", "data", { token: a, json: { coll: "tx", up: [{ amt: 1 }] } }))).s, 400);
});
test("concurrent pushes to the same collection lose nothing", async () => {
  const { h } = mk();
  const t = (await J(await call(h, "POST", "signup", { json: { email: "a@b.co", password: "password1" } }))).token;
  await Promise.all(Array.from({ length: 12 }, (_, i) => call(h, "POST", "data", { token: t, json: { coll: "bk", up: [{ id: "b" + i }], del: [] } })));
  assert.equal((await J(await call(h, "GET", "data", { token: t }))).data.bk.length, 12);
});
test("invoice files: put/get/list/size limit/delete with transaction", async () => {
  const { h } = mk({ ALLOW_SIGNUP: "true" });
  const t = (await J(await call(h, "POST", "signup", { json: { email: "a@b.co", password: "password1" } }))).token;
  const o = (await J(await call(h, "POST", "signup", { json: { email: "o@b.co", password: "password1" } }))).token;
  const bytes = new Uint8Array([1, 2, 3, 250]);
  assert.equal((await call(h, "PUT", "files/t1", { token: t, raw: bytes, type: "application/pdf" })).status, 200);
  const got = await call(h, "GET", "files/t1", { token: t });
  assert.equal(got.headers.get("content-type"), "application/pdf");
  assert.deepEqual([...new Uint8Array(await got.arrayBuffer())], [1, 2, 3, 250]);
  assert.equal((await call(h, "GET", "files/t1", { token: o })).status, 404);
  assert.deepEqual((await J(await call(h, "GET", "files", { token: t }))).ids, ["t1"]);
  assert.equal((await call(h, "PUT", "files/big", { token: t, raw: new Uint8Array(5 * 1024 * 1024 + 1), type: "application/pdf" })).status, 413);
  assert.equal((await call(h, "PUT", "files/..%2Fx", { token: t, raw: bytes })).status, 400);
  await call(h, "POST", "data", { token: t, json: { coll: "tx", up: [{ id: "t1" }], del: [] } });
  await call(h, "POST", "data", { token: t, json: { coll: "tx", up: [], del: ["t1"] } });
  assert.equal((await call(h, "GET", "files/t1", { token: t })).status, 404);
});
test("sign out everywhere and password change revoke old tokens", async () => {
  const { h } = mk();
  const t = (await J(await call(h, "POST", "signup", { json: { email: "a@b.co", password: "password1" } }))).token;
  const n = (await J(await call(h, "POST", "logout-all", { token: t, json: {} }))).token;
  assert.equal((await J(await call(h, "GET", "me", { token: t }))).s, 401);
  assert.equal((await J(await call(h, "GET", "me", { token: n }))).s, 200);
  assert.equal((await J(await call(h, "POST", "password", { token: n, json: { current: "wrong-one", next: "newpassword" } }))).s, 403);
  const p = (await J(await call(h, "POST", "password", { token: n, json: { current: "password1", next: "newpassword" } }))).token;
  assert.equal((await J(await call(h, "GET", "me", { token: n }))).s, 401);
  assert.equal((await J(await call(h, "GET", "me", { token: p }))).s, 200);
  assert.equal((await J(await call(h, "POST", "login", { json: { email: "a@b.co", password: "newpassword" } }))).s, 200);
});
test("unauthenticated access is rejected", async () => {
  const { h } = mk();
  for (const [m, p] of [["GET", "data"], ["GET", "files"], ["PUT", "files/a"], ["GET", "me"]]) assert.equal((await call(h, m, p)).status, 401);
});
