// Tiny in-memory stand-in for Netlify Blobs (etags + conditional writes) used by the tests.
export function makeFake() {
  const stores = new Map(); let n = 0;
  const getStore = ({ name }) => {
    if (!stores.has(name)) stores.set(name, new Map());
    const m = stores.get(name);
    const enc = (v, t) => t === "json" ? JSON.parse(v) : t === "arrayBuffer" ? v.slice(0).buffer.slice(v.byteOffset, v.byteOffset + v.byteLength) : v;
    return {
      async get(k, o = {}) { const e = m.get(k); return e ? enc(e.buf, o.type) : null; },
      async getWithMetadata(k, o = {}) { const e = m.get(k); return e ? { data: enc(e.buf, o.type), etag: e.etag, metadata: e.meta } : null; },
      async _put(k, buf, o = {}) {
        const e = m.get(k);
        if (o.onlyIfNew && e) return { modified: false };
        if (o.onlyIfMatch && (!e || e.etag !== o.onlyIfMatch)) return { modified: false };
        const etag = `"e${++n}"`; m.set(k, { buf, etag, meta: o.metadata }); return { modified: true, etag };
      },
      async set(k, v, o) { return this._put(k, Buffer.from(v instanceof ArrayBuffer ? new Uint8Array(v) : v), o); },
      async setJSON(k, v, o) { return this._put(k, Buffer.from(JSON.stringify(v)), o); },
      async delete(k) { m.delete(k); },
      async list({ prefix = "" } = {}) { return { blobs: [...m.keys()].filter(k => k.startsWith(prefix)).map(key => ({ key, etag: m.get(key).etag })) }; },
    };
  };
  return { getStore, stores };
}
