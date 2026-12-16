import { getStore } from "@netlify/blobs";
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";

const db = () => getStore("nato-tactical-private");
const ADMIN_EMAIL = "hnato566@gmail.com";
const COOKIE = "nato_manager_session";
const SESSION_MS = 7 * 24 * 60 * 60 * 1000;
const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...headers }
  });
const hash = value => createHash("sha256").update(value).digest("hex");
const safeEqual = (a, b) => {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && timingSafeEqual(x, y);
};
const getCookie = req => (req.headers.get("cookie") || "")
  .split(";").map(v => v.trim()).find(v => v.startsWith(COOKIE + "="))?.slice(COOKIE.length + 1);
const validShopKey = key => typeof key === "string" &&
  (/^shop\/data$/.test(key) || /^shop\/img_[A-Za-z0-9_-]{1,100}$/.test(key));
async function isManager(req) {
  const token = getCookie(req);
  if (!token) return false;
  const s = db();
  const key = "auth/session_" + hash(token);
  const entry = await s.get(key, { type: "json" });
  if (!entry || entry.email !== ADMIN_EMAIL || entry.expires < Date.now()) {
    if (entry) await s.delete(key);
    return false;
  }
  return true;
}
const setCookie = token => `${COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=604800`;
const clearCookie = `${COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0`;
async function issueSession() {
  const token = randomBytes(32).toString("base64url");
  await db().setJSON("auth/session_" + hash(token), {
    email: ADMIN_EMAIL,
    expires: Date.now() + SESSION_MS
  });
  return token;
}
export default async req => {
  try {
    if (req.method !== "POST") return json({ error: "Method not allowed" }, 405);
    const body = await req.json();
    const action = body.action;
    const s = db();

    if (action === "status" || action === "auth") {
      return json({ authenticated: await isManager(req) });
    }
    if (action === "login") {
      const configuredPassword = process.env.MANAGER_PASSWORD;
      if (!configuredPassword || configuredPassword.length < 12) {
        return json({ error: "بەڕێوەبەر هێشتا وشەی نهێنیی نوێی بۆ دانەنراوە. پێویستە لە Netlify دابنرێت." }, 503);
      }
      const email = String(body.email || "").trim().toLowerCase();
      const password = typeof body.password === "string" ? body.password : "";
      if (email !== ADMIN_EMAIL || !safeEqual(password, configuredPassword)) {
        return json({ error: "ئیمەیڵ یان وشەی نهێنی هەڵەیە." }, 401);
      }
      const token = await issueSession();
      return json({ ok: true }, 200, { "Set-Cookie": setCookie(token) });
    }
    if (action === "logout") {
      const token = getCookie(req);
      if (token) await s.delete("auth/session_" + hash(token));
      return json({ ok: true }, 200, { "Set-Cookie": clearCookie });
    }

    if (action === "get") {
      if (!validShopKey(body.key)) return json({ error: "Invalid key" }, 400);
      return json({ data: await s.get(body.key, { type: "json" }) });
    }
    if (action === "list") {
      if (body.prefix !== "shop/") return json({ error: "Invalid prefix" }, 400);
      const { blobs } = await s.list({ prefix: "shop/" });
      const docs = await Promise.all(blobs.map(async item => ({
        id: item.key.slice(5),
        data: await s.get(item.key, { type: "json" })
      })));
      return json({ docs });
    }

    if (!(await isManager(req))) return json({ error: "دەبێت تەنیا بە ئیمەیڵی بەڕێوەبەر بچیتەژوورەوە." }, 401);
    if (action === "set") {
      if (!validShopKey(body.key)) return json({ error: "Invalid key" }, 400);
      await s.setJSON(body.key, body.value);
      return json({ ok: true });
    }
    if (action === "delete") {
      if (!/^shop\/img_[A-Za-z0-9_-]{1,100}$/.test(String(body.key || ""))) return json({ error: "Invalid key" }, 400);
      await s.delete(body.key);
      return json({ ok: true });
    }
    return json({ error: "Unknown action" }, 400);
  } catch (error) {
    return json({ error: "هەڵەی ناوخۆیی لە سیستەمی بەڕێوەبەر." }, 500);
  }
};
