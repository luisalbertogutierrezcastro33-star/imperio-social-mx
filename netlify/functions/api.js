const crypto = require("node:crypto");

const API_URL = "https://igprovider.com/api/v2";

function json(data, statusCode = 200, headers = {}) {
  return {
    statusCode,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      ...headers,
    },
    body: JSON.stringify(data),
  };
}

async function provider(fields) {
  const apiKey = process.env.IGPROVIDER_API_KEY;
  if (!apiKey) throw new Error("Falta configurar IGPROVIDER_API_KEY en las variables de entorno de Netlify.");
  const body = new URLSearchParams({ key: apiKey, ...fields });
  const response = await fetch(API_URL, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body,
  });
  if (!response.ok) throw new Error(`IGProvider respondió HTTP ${response.status}.`);
  const data = await response.json();
  if (data && typeof data === "object" && data.error) throw new Error(String(data.error));
  return data;
}

function sign(value, secret) {
  return crypto.createHmac("sha256", secret).update(value).digest("base64url");
}

function makeSession(secret) {
  const payload = Buffer.from(JSON.stringify({
    exp: Date.now() + 8 * 60 * 60 * 1000,
  })).toString("base64url");
  return `${payload}.${sign(payload, secret)}`;
}

function isAdmin(event) {
  const secret = process.env.SESSION_SECRET;
  if (!secret) return false;
  const headers = event.headers || {};
  const cookieHeader = headers.cookie || headers.Cookie || "";
  const match = cookieHeader.match(/(?:^|;\s*)imperio_admin=([^;]+)/);
  if (!match) return false;

  const parts = match[1].split(".");
  if (parts.length !== 2) return false;
  const [payload, signature] = parts;
  const expected = sign(payload, secret);

  const a = Buffer.from(signature);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return false;

  try {
    const data = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    return Number(data.exp) > Date.now();
  } catch {
    return false;
  }
}

function readBody(event) {
  try {
    return event.body ? JSON.parse(event.body) : {};
  } catch {
    return {};
  }
}

exports.handler = async (event) => {
  const route = event.queryStringParameters?.route || "";
  const method = event.httpMethod || "GET";

  try {
    if (route === "/services" && method === "GET") {
      const data = await provider({ action: "services" });
      return json({ services: Array.isArray(data) ? data : [] });
    }

    if (route === "/login" && method === "POST") {
      const body = readBody(event);
      const adminPassword = process.env.ADMIN_PASSWORD;
      const sessionSecret = process.env.SESSION_SECRET;

      if (!adminPassword || !sessionSecret) {
        return json({ error: "Faltan ADMIN_PASSWORD o SESSION_SECRET en las variables de entorno de Netlify." }, 500);
      }
      if (typeof body.password !== "string" || body.password !== adminPassword) {
        return json({ error: "Contraseña incorrecta." }, 401);
      }

      const token = makeSession(sessionSecret);
      return json({ ok: true }, 200, {
        "set-cookie": `imperio_admin=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=28800`,
      });
    }

    if (route === "/logout" && method === "POST") {
      return json({ ok: true }, 200, {
        "set-cookie": "imperio_admin=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0",
      });
    }

    if (route === "/balance" && method === "GET") {
      if (!isAdmin(event)) return json({ error: "Inicia sesión como administrador." }, 401);
      const data = await provider({ action: "balance" });
      return json({ balance: data });
    }

    if (route === "/order" && method === "POST") {
      if (!isAdmin(event)) return json({ error: "Inicia sesión como administrador." }, 401);
      const body = readBody(event);
      const service = Number(body.service);
      const quantity = Number(body.quantity);
      const link = typeof body.link === "string" ? body.link.trim() : "";

      if (!Number.isInteger(service) || service <= 0) {
        return json({ error: "Selecciona un servicio válido." }, 400);
      }
      if (!Number.isInteger(quantity) || quantity <= 0) {
        return json({ error: "La cantidad debe ser un entero mayor que cero." }, 400);
      }

      let parsed;
      try {
        parsed = new URL(link);
      } catch {
        return json({ error: "Escribe un enlace válido." }, 400);
      }
      if (!["http:", "https:"].includes(parsed.protocol)) {
        return json({ error: "El enlace debe comenzar con http:// o https://." }, 400);
      }

      const data = await provider({
        action: "add",
        service: String(service),
        link,
        quantity: String(quantity),
      });
      return json({ result: data });
    }

    return json({ error: "Ruta no encontrada." }, 404);
  } catch (error) {
    return json({
      error: error instanceof Error ? error.message : "Error interno.",
    }, 502);
  }
};
