// API đọc và ghi dữ liệu lịch trình.
// GET  /api/data                      → { docs, storage, canLogin }
// POST /api/data  { password, ops }   → { ok: true }   (ops rỗng = kiểm tra mật khẩu)
import { createHash, timingSafeEqual } from "node:crypto";
import seed from "../lib/seed.js";

const HASH = "dalat:docs";
const PATH = /^(?:(?:days|events|costs|stays|places|food|todos)\/[A-Za-z0-9_-]{1,64}|meta\/(?:trip|budget))$/;
const MAX_OPS = 100;
const MAX_DOC = 20000;
const MAX_FAILS = 10;
const FAIL_WINDOW = 900; // giây

// Nạp dữ liệu gốc đúng một lần, kể cả khi hai yêu cầu đến cùng lúc.
const SEED_SCRIPT = `if redis.call('HEXISTS', KEYS[1], '__seeded') == 1 then return 0 end
redis.call('HSET', KEYS[1], '__seeded', '1', unpack(ARGV))
return 1`;

// Vercel đặt tên biến theo tiền tố bạn chọn khi nối Redis, nên dò theo phần đuôi.
function redisConfig(env = process.env) {
  const pairs = [["REST_API_URL", "REST_API_TOKEN"], ["REDIS_REST_URL", "REDIS_REST_TOKEN"]];
  const first = ["KV_REST_API_URL", "UPSTASH_REDIS_REST_URL"];
  const keys = [...first, ...Object.keys(env).filter(k => !first.includes(k)).sort()];
  for (const key of keys) {
    for (const [u, t] of pairs) {
      if (!key.endsWith("_" + u)) continue;
      const url = env[key], token = env[key.slice(0, -u.length) + t];
      if (url && token && /^https?:\/\//.test(url)) return { url: url.replace(/\/+$/, ""), token };
    }
  }
  return null;
}

async function call(cfg, path, body) {
  const res = await fetch(cfg.url + path, {
    method: "POST",
    headers: { authorization: "Bearer " + cfg.token, "content-type": "application/json" },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(8000),
  });
  const data = await res.json().catch(() => null);
  if (!res.ok || !data || data.error) throw new Error(`Redis ${res.status}: ${data?.error ?? "phản hồi lạ"}`);
  return data;
}
const command = async (cfg, ...args) => (await call(cfg, "", args)).result;
async function transaction(cfg, commands) {
  const results = await call(cfg, "/multi-exec", commands);
  const bad = results.find(r => r.error);
  if (bad) throw new Error("Redis: " + bad.error);
  return results.map(r => r.result);
}

const reply = (body, status = 200) =>
  Response.json(body, { status, headers: { "cache-control": "no-store" } });

const password = () => (process.env.EDIT_PASSWORD ?? "").normalize("NFC");
const digest = s => createHash("sha256").update(s).digest();
const matches = given => typeof given === "string" && timingSafeEqual(digest(given.normalize("NFC")), digest(password()));

function checkOp(op) {
  if (!op || typeof op.path !== "string" || !PATH.test(op.path)) return false;
  if (op.op === "delete") return !op.path.startsWith("meta/");
  if (op.op !== "set") return false;
  const d = op.data;
  return !!d && typeof d === "object" && !Array.isArray(d) && JSON.stringify(d).length <= MAX_DOC;
}

export async function GET() {
  const cfg = redisConfig();
  const canLogin = !!password();
  if (!cfg) return reply({ docs: seed, storage: false, canLogin });
  try {
    const flat = await command(cfg, "HGETALL", HASH);
    const docs = {};
    let seeded = false;
    for (let i = 0; i < flat.length; i += 2) {
      if (flat[i] === "__seeded") seeded = true;
      else docs[flat[i]] = JSON.parse(flat[i + 1]);
    }
    return reply({ docs: seeded ? docs : seed, storage: true, canLogin });
  } catch (error) {
    console.error(error);
    return reply({ error: "storage_error" }, 503);
  }
}

export async function POST(request) {
  const cfg = redisConfig();
  if (!cfg) return reply({ error: "no_storage" }, 503);
  if (!password()) return reply({ error: "no_password" }, 503);

  let body;
  try { body = await request.json(); } catch { return reply({ error: "invalid" }, 400); }
  const ops = body?.ops;
  if (!Array.isArray(ops) || ops.length > MAX_OPS) return reply({ error: "invalid" }, 400);

  try {
    // Chặn dò mật khẩu: quá 10 lần sai từ một địa chỉ IP thì khóa 15 phút.
    const ip = request.headers.get("x-real-ip") || (request.headers.get("x-forwarded-for") || "").split(",")[0].trim() || "unknown";
    const failKey = "dalat:fail:" + ip;
    if (Number(await command(cfg, "GET", failKey)) >= MAX_FAILS) return reply({ error: "too_many" }, 429);
    if (!matches(body.password)) {
      await transaction(cfg, [["INCR", failKey], ["EXPIRE", failKey, FAIL_WINDOW]]);
      return reply({ error: "wrong_password" }, 401);
    }

    if (!ops.every(checkOp)) return reply({ error: "invalid" }, 400);

    const args = Object.entries(seed).flatMap(([path, data]) => [path, JSON.stringify(data)]);
    await command(cfg, "EVAL", SEED_SCRIPT, 1, HASH, ...args);

    if (ops.length) {
      await transaction(cfg, ops.map(op => op.op === "set"
        ? ["HSET", HASH, op.path, JSON.stringify(op.data)]
        : ["HDEL", HASH, op.path]));
    }
    return reply({ ok: true });
  } catch (error) {
    console.error(error);
    return reply({ error: "storage_error" }, 503);
  }
}
