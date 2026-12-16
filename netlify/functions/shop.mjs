import { getStore } from "@netlify/blobs";
import { createHmac, timingSafeEqual } from "node:crypto";

const store = getStore({ name: "nato-tactical-shop", consistency: "strong" });
const MANAGER_EMAIL = "hnato566@gmail.com";
const COOKIE = "nato_manager";
const SESSION_SECONDS = 60 * 60 * 24 * 7;

function sign(value) {
  return createHmac("sha256", process.env.SESSION_SECRET || "").update(value).digest("base64url");
}
function validSession(request) {
  const raw = (request.headers.get("cookie") || "").split(";").map(x => x.trim()).find(x => x.startsWith(COOKIE + "="))?.slice(COOKIE.length + 1);
  if (!raw || !process.env.SESSION_SECRET) return false;
  const [payload, signature] = raw.split(".");
  if (!payload || !signature) return false;
  const expected = sign(payload);
  try {
    if (!timingSafeEqual(Buffer.from(signature), Buffer.from(expected))) return false;
    const session = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    return session.email === MANAGER_EMAIL && session.exp > Date.now();
  } catch { return false; }
}
function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers } });
}
function cookie(value, maxAge) {
  return `${COOKIE}=${value}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${maxAge}`;
}
export default async (request) => {
  const url = new URL(request.url);
  if (request.method === "GET") {
    const action = url.searchParams.get("action") || "data";
    if (action === "session") return json({ authenticated: validSession(request) });
    if (action === "data") {
      const data = await store.get("shop-data", { type: "json" });
      const listed = await store.list({ prefix: "img_" });
      const images = {};
      for (const item of listed.blobs || []) {
        const value = await store.get(item.key);
        if (typeof value === "string" && value.startsWith("data:image/")) images[item.key.slice(4)] = value;
      }
      return json({ data: data || null, images });
    }
    return json({ error: "Not found" }, 404);
  }
  if (request.method !== "POST") return json({ error: "Method not allowed" }, 405);
  let body;
  try { body = await request.json(); } catch { return json({ error: "Invalid request" }, 400); }
  if (body.action === "login") {
    const configured = process.env.MANAGER_PASSWORD;
    if (!configured || !process.env.SESSION_SECRET) return json({ error: "بەشی پاراستن هێشتا ئامادە نییە." }, 503);
    const email = String(body.email || "").trim().toLowerCase();
    const password = String(body.password || "");
    if (email !== MANAGER_EMAIL || password.length < 8 || password !== configured) return json({ error: "ئیمەیڵ یان وشەی نهێنی هەڵەیە." }, 401);
    const payload = Buffer.from(JSON.stringify({ email: MANAGER_EMAIL, exp: Date.now() + SESSION_SECONDS * 1000 })).toString("base64url");
    return json({ ok: true }, 200, { "set-cookie": cookie(payload + "." + sign(payload), SESSION_SECONDS) });
  }
  if (body.action === "logout") return json({ ok: true }, 200, { "set-cookie": cookie("", 0) });
  if (!validSession(request)) return json({ error: "دەسەڵاتی بەڕێوەبەر پێویستە." }, 401);
  if (body.action === "saveData") {
    if (!body.data || !Array.isArray(body.data.items)) return json({ error: "Invalid shop data" }, 400);
    await store.setJSON("shop-data", body.data);
    return json({ ok: true });
  }
  if (body.action === "saveImage") {
    const key = String(body.key || "");
    const data = String(body.data || "");
    if (!/^img_[a-zA-Z0-9_-]{1,160}$/.test(key) || !data.startsWith("data:image/") || data.length > 8_000_000) return json({ error: "Invalid image" }, 400);
    await store.set(key, data);
    return json({ ok: true });
  }
  if (body.action === "deleteImage") {
    const key = String(body.key || "");
    if (!/^img_[a-zA-Z0-9_-]{1,160}$/.test(key)) return json({ error: "Invalid image key" }, 400);
    await store.delete(key);
    return json({ ok: true });
  }
  return json({ error: "Unknown action" }, 400);
};
