/* 78Modeler3D — ระบบเข้าสู่ระบบด้วยคีย์ (Netlify Functions v2 + Netlify Blobs)
   - คีย์ผู้ใช้ 1 คีย์ ใช้ได้ครั้งเดียว: ครั้งแรกจะผูกกับ IP + อุปกรณ์ ต่อไปเข้าอัตโนมัติ
   - คีย์แอดมิน: สร้าง/ลบ/รีเซ็ตคีย์ (เก็บเฉพาะค่าแฮชไว้ในโค้ดนี้ หรือกำหนดเองด้วย env ADMIN_KEY) */
import { getStore } from "@netlify/blobs";
import crypto from "node:crypto";

const ADMIN_HASH_DEFAULT = "a607e082938dd63b1a03e9a03a2995f9fba257c3556c52b63d402aa392a2b6ee";
const env = (n) => (globalThis.Netlify && Netlify.env && Netlify.env.get(n)) || process.env[n] || "";
const sha = (s) => crypto.createHash("sha256").update(s).digest("hex");
const norm = (k) => String(k || "").toUpperCase().replace(/[^A-Z0-9]/g, "");
const json = (o, status = 200) =>
  new Response(JSON.stringify(o), { status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" } });
const adminHashes = () => {
  const list = [ADMIN_HASH_DEFAULT];
  const k = env("ADMIN_KEY");
  if (k) list.push(sha(norm(k)));
  return list;
};
const ALPHA = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
const rnd = (n) => Array.from(crypto.randomBytes(n), (b) => ALPHA[b % ALPHA.length]).join("");
const newKey = () => "GTA-" + rnd(4) + "-" + rnd(4) + "-" + rnd(4);

export default async (req, context) => {
  if (req.method !== "POST") return json({ ok: false, error: "method" }, 405);
  let body;
  try { body = await req.json(); } catch { return json({ ok: false, error: "bad_request" }, 400); }

  const opt = { consistency: "strong" };
  const keys = getStore({ name: "keys", ...opt });
  const claims = getStore({ name: "claims", ...opt });
  const sessions = getStore({ name: "sessions", ...opt });
  const ips = getStore({ name: "ips", ...opt });
  const attempts = getStore({ name: "attempts", ...opt });

  const ip = (context && context.ip) || req.headers.get("x-nf-client-connection-ip") || req.headers.get("x-forwarded-for") || "unknown";
  const ipH = sha(ip + "|" + (env("AUTH_SALT") || "gta-sa-pose-studio")).slice(0, 32);
  const token = (req.headers.get("authorization") || "").replace(/^Bearer\s+/i, "") || String(body.token || "");

  async function issueSession(role, keyId, extra = {}) {
    const t = crypto.randomBytes(32).toString("base64url");
    await sessions.setJSON(sha(t), { role, keyId, created: Date.now(), ...extra });
    return t;
  }
  async function getSession(t) {
    if (!t) return null;
    const s = await sessions.get(sha(t), { type: "json" });
    if (!s) return null;
    if (s.role === "admin") return adminHashes().includes(s.adminHash) ? s : null;
    const k = await keys.get(s.keyId, { type: "json" });
    if (!k || (k.expiresAt && Date.now() > k.expiresAt)) return null; // คีย์ถูกลบ/หมดอายุ = ออกจากระบบทันที
    return { ...s, key: k };
  }
  async function failAttempt() {
    const now = Date.now();
    let a = (await attempts.get(ipH, { type: "json" })) || { n: 0, t: now };
    if (now - a.t > 10 * 60 * 1000) a = { n: 0, t: now };
    a.n += 1;
    await attempts.setJSON(ipH, a);
  }

  switch (body.action) {
    case "session": {
      const s = await getSession(token);
      if (s) return json({ ok: true, role: s.role, hint: s.key ? s.key.hint : null, expiresAt: s.key ? s.key.expiresAt || null : null, via: "token" });
      const rec = await ips.get(ipH, { type: "json" });
      if (rec) {
        const k = await keys.get(rec.keyId, { type: "json" });
        if (k && k.ipH === ipH && !(k.expiresAt && Date.now() > k.expiresAt)) {
          const t = await issueSession("user", rec.keyId);
          return json({ ok: true, role: "user", token: t, hint: k.hint, expiresAt: k.expiresAt || null, via: "ip" });
        }
      }
      return json({ ok: false });
    }

    case "login": {
      const now = Date.now();
      const a = await attempts.get(ipH, { type: "json" });
      if (a && now - a.t <= 10 * 60 * 1000 && a.n >= 8) return json({ ok: false, error: "too_many" }, 429);
      const kn = norm(body.key);
      if (kn.length < 8) { await failAttempt(); return json({ ok: false, error: "invalid" }, 401); }
      const h = sha(kn);

      if (adminHashes().includes(h)) {
        const t = await issueSession("admin", null, { adminHash: h });
        await attempts.delete(ipH);
        return json({ ok: true, role: "admin", token: t });
      }
      const k = await keys.get(h, { type: "json" });
      if (!k) { await failAttempt(); return json({ ok: false, error: "invalid" }, 401); }

      if (k.usedAt) {
        if (k.expiresAt && now > k.expiresAt) return json({ ok: false, error: "expired" }, 403);
        const cur = token ? await getSession(token) : null;
        if (k.ipH === ipH || (cur && cur.keyId === h)) {
          const t = await issueSession("user", h);
          return json({ ok: true, role: "user", token: t, hint: k.hint, expiresAt: k.expiresAt || null });
        }
        await failAttempt();
        return json({ ok: false, error: "used" }, 403);
      }
      // ใช้ครั้งแรก: จองคีย์แบบ atomic กันสองคนกดพร้อมกัน
      const claim = await claims.set(h, String(now), { onlyIfNew: true });
      if (claim && claim.modified === false) return json({ ok: false, error: "used" }, 403);
      const expiresAt = k.durationMs ? now + k.durationMs : null; // นับอายุตั้งแต่ใช้ครั้งแรก
      const rec = { ...k, usedAt: now, ipH, expiresAt };
      await keys.setJSON(h, rec);
      await ips.setJSON(ipH, { keyId: h, t: now });
      await attempts.delete(ipH);
      const t = await issueSession("user", h);
      return json({ ok: true, role: "user", token: t, hint: k.hint, expiresAt, first: true });
    }

    case "logout": {
      if (token) await sessions.delete(sha(token));
      return json({ ok: true });
    }

    case "admin_list":
    case "admin_create":
    case "admin_delete":
    case "admin_reset":
    case "admin_extend": {
      const s = await getSession(token);
      if (!s || s.role !== "admin") return json({ ok: false, error: "forbidden" }, 403);

      if (body.action === "admin_create") {
        const count = Math.max(1, Math.min(50, parseInt(body.count, 10) || 1));
        const label = String(body.label || "").slice(0, 40);
        const hours = Math.max(0, Math.min(87600, parseFloat(body.hours) || 0)); // 0 = ไม่หมดอายุ (สูงสุด 10 ปี)
        const durationMs = Math.round(hours * 3600000);
        const out = [];
        for (let i = 0; i < count; i++) {
          const raw = newKey();
          const id = sha(norm(raw));
          const rec = { id, key: raw, hint: "GTA-••••-••••-" + raw.slice(-4), label, created: Date.now(), usedAt: null, ipH: null, durationMs, expiresAt: null };
          await keys.setJSON(id, rec);
          out.push(raw);
        }
        return json({ ok: true, created: out });
      }
      if (body.action === "admin_delete") {
        const id = String(body.id || "");
        await keys.delete(id);
        await claims.delete(id);
        return json({ ok: true });
      }
      if (body.action === "admin_reset") {
        const id = String(body.id || "");
        const k = await keys.get(id, { type: "json" });
        if (!k) return json({ ok: false, error: "not_found" }, 404);
        if (k.ipH) { const r = await ips.get(k.ipH, { type: "json" }); if (r && r.keyId === id) await ips.delete(k.ipH); }
        await keys.setJSON(id, { ...k, usedAt: null, ipH: null, expiresAt: null });
        await claims.delete(id);
        return json({ ok: true });
      }
      if (body.action === "admin_extend") {
        const id = String(body.id || "");
        const k = await keys.get(id, { type: "json" });
        if (!k) return json({ ok: false, error: "not_found" }, 404);
        const ms = Math.round(Math.max(0.01, Math.min(87600, parseFloat(body.hours) || 0)) * 3600000);
        if (k.usedAt && k.expiresAt) k.expiresAt = Math.max(k.expiresAt, Date.now()) + ms; // หมดแล้วก็ต่อจากตอนนี้
        else if (!k.usedAt && k.durationMs) k.durationMs += ms;
        else return json({ ok: false, error: "no_expiry" }, 400);
        await keys.setJSON(id, k);
        return json({ ok: true, expiresAt: k.expiresAt || null, durationMs: k.durationMs });
      }
      // admin_list
      const { blobs } = await keys.list();
      const rows = (await Promise.all(blobs.map((b) => keys.get(b.key, { type: "json" })))).filter(Boolean);
      rows.sort((x, y) => (y.created || 0) - (x.created || 0));
      return json({
        ok: true,
        keys: rows.map((k) => ({ id: k.id, key: k.key, hint: k.hint, label: k.label || "", created: k.created, usedAt: k.usedAt, ip: k.ipH ? k.ipH.slice(0, 6) : null, durationMs: k.durationMs || 0, expiresAt: k.expiresAt || null })),
      });
    }
  }
  return json({ ok: false, error: "unknown_action" }, 400);
};

export const config = { path: "/api/auth" };
                    
