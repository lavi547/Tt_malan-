import { getStore } from "@netlify/blobs";
import { createHmac, randomBytes, scryptSync, timingSafeEqual } from "node:crypto";

const json = (d, s = 200) =>
  new Response(JSON.stringify(d), { status: s, headers: { "content-type": "application/json; charset=utf-8" } });
const secret = () => process.env.AUTH_SECRET || "";
const mac = (body) => createHmac("sha256", secret()).update(body).digest("base64url");
const same = (a, b) => {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && timingSafeEqual(x, y);
};
const sign = (p) => {
  const body = Buffer.from(JSON.stringify(p)).toString("base64url");
  return body + "." + mac(body);
};
function verify(t) {
  if (!t || !secret()) return null;
  const [body, sig] = t.split(".");
  if (!body || !sig || !same(sig, mac(body))) return null;
  try {
    const p = JSON.parse(Buffer.from(body, "base64url").toString());
    return p.exp > Date.now() ? p : null;
  } catch { return null; }
}
const hash = (pass, salt) => scryptSync(pass, salt, 32).toString("hex");

const handler = async (req) => {
  if (!secret()) return json({ error: "השרת לא הוגדר: חסר AUTH_SECRET" }, 500);
  const url = new URL(req.url);
  const [route, id] = url.pathname.replace(/^\/api\/?/, "").split("/").filter(Boolean).map(decodeURIComponent);
  const items = getStore("warehouse-items");
  const users = getStore("warehouse-users");
  const body = async () => (req.method === "GET" || req.method === "DELETE" ? {} : await req.json().catch(() => ({})));

  if (route === "login" && req.method === "POST") {
    const b = await body();
    const n = String(b.name || "").trim().toLowerCase();
    const pass = String(b.pass || "");
    if (!n || !pass) return json({ error: "חסר שם משתמש או סיסמה" }, 400);
    let role = null;
    const mu = (process.env.MANAGER_USER || "").trim().toLowerCase();
    if (mu && n === mu && same(pass, process.env.MANAGER_PASS || "")) role = "manager";
    else {
      const u = await users.get("user:" + encodeURIComponent(n), { type: "json" });
      if (u && same(hash(pass, u.salt), u.hash)) role = "worker";
    }
    if (!role) return json({ error: "שם משתמש או סיסמה שגויים" }, 401);
    const user = { name: n, role };
    return json({ token: sign({ ...user, exp: Date.now() + 12 * 3600e3 }), user });
  }

  const me = verify((req.headers.get("authorization") || "").replace(/^Bearer /, ""));
  if (!me) return json({ error: "לא מחובר" }, 401);

  if (route === "me") return json({ user: { name: me.name, role: me.role } });

  if (route === "items") {
    if (req.method === "GET") {
      const { blobs } = await items.list({ prefix: "item:" });
      const all = (await Promise.all(blobs.map((b) => items.get(b.key, { type: "json" })))).filter(Boolean);
      return json({ items: all });
    }
    if (req.method === "POST") {
      const b = await body();
      const code = String(b.code || "").trim().slice(0, 100);
      const name = String(b.name || "").trim().slice(0, 200);
      if (!code || !name) return json({ error: "חסר שם או ברקוד" }, 400);
      const it = {
        code, name,
        cost: Math.max(0, Number(b.cost) || 0),
        qty: Math.max(0, Math.floor(Number(b.qty) || 0)),
        loc: String(b.loc || "").trim().slice(0, 200),
        locCode: String(b.locCode || "").trim().slice(0, 100),
        boxCode: String(b.boxCode || "").trim().slice(0, 100),
        ...(b.kind === "shelf" || b.kind === "box" ? { kind: b.kind, shelf: String(b.shelf || "").trim().slice(0, 100) } : {}),
        t: Date.now(), by: me.name,
      };
      await items.setJSON("item:" + encodeURIComponent(code), it);
      return json({ ok: true });
    }
    if (req.method === "DELETE" && id) {
      await items.delete("item:" + encodeURIComponent(id));
      return json({ ok: true });
    }
  }

  if (route === "users") {
    if (me.role !== "manager") return json({ error: "למנהל בלבד" }, 403);
    if (req.method === "GET") {
      const { blobs } = await users.list({ prefix: "user:" });
      const all = blobs.map((b) => ({ name: decodeURIComponent(b.key.slice(5)) })).sort((a, b) => a.name.localeCompare(b.name, "he"));
      return json({ users: all });
    }
    if (req.method === "POST") {
      const b = await body();
      const n = String(b.name || "").trim().toLowerCase();
      const pass = String(b.pass || "");
      if (!/^[^\s\/]{2,30}$/.test(n)) return json({ error: "שם משתמש: 2–30 תווים, בלי רווחים" }, 400);
      if (pass.length < 6) return json({ error: "הסיסמה חייבת להכיל לפחות 6 תווים" }, 400);
      if (n === (process.env.MANAGER_USER || "").trim().toLowerCase()) return json({ error: "השם תפוס" }, 409);
      const key = "user:" + encodeURIComponent(n);
      if (await users.get(key, { type: "json" })) return json({ error: "המשתמש כבר קיים" }, 409);
      const salt = randomBytes(16).toString("hex");
      await users.setJSON(key, { salt, hash: hash(pass, salt), created: Date.now() });
      return json({ ok: true });
    }
    if (req.method === "DELETE" && id) {
      await users.delete("user:" + encodeURIComponent(id.toLowerCase()));
      return json({ ok: true });
    }
  }

  return json({ error: "לא נמצא" }, 404);
};

export default async (req) => {
  try { return await handler(req); }
  catch (e) { return json({ error: "שגיאת שרת: " + (e && e.message ? e.message : e) }, 500); }
};

export const config = { path: "/api/*" };
