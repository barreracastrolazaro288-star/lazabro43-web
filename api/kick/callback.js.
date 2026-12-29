const crypto = require("crypto");

const REDIRECT_URI = "https://lazabro43webhtml.vercel.app/api/kick/callback";

function readCookies(header = "") {
  return Object.fromEntries(header.split(";").map(item => {
    const i = item.indexOf("=");
    return i < 0 ? ["", ""] : [item.slice(0, i).trim(), decodeURIComponent(item.slice(i + 1).trim())];
  }));
}
function cookie(name, value, maxAge, path = "/") {
  return `${name}=${encodeURIComponent(value)}; HttpOnly; Secure; SameSite=Lax; Path=${path}; Max-Age=${maxAge}`;
}
function signSession(payload, secret) {
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const signature = crypto.createHmac("sha256", secret).update(body).digest("base64url");
  return `${body}.${signature}`;
}

module.exports = async (req, res) => {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).send("Método no permitido.");
  }

  const cookies = readCookies(req.headers.cookie);
  const { code, state, error } = req.query || {};
  const clearOAuthCookies = [
    cookie("kick_oauth_state", "", 0, "/api/kick"),
    cookie("kick_oauth_verifier", "", 0, "/api/kick")
  ];

  if (error) {
    res.setHeader("Set-Cookie", clearOAuthCookies);
    return res.redirect(302, "/#juegos");
  }
  if (!code || !state || !cookies.kick_oauth_state ||
      state !== cookies.kick_oauth_state || !cookies.kick_oauth_verifier) {
    res.setHeader("Set-Cookie", clearOAuthCookies);
    return res.status(400).send("No se pudo validar el inicio de sesión. Volvé a intentarlo desde la página.");
  }

  const { KICK_CLIENT_ID, KICK_CLIENT_SECRET, KICK_SESSION_SECRET } = process.env;
  if (!KICK_CLIENT_ID || !KICK_CLIENT_SECRET || !KICK_SESSION_SECRET) {
    res.setHeader("Set-Cookie", clearOAuthCookies);
    return res.status(500).send("Falta configurar una variable privada en Vercel.");
  }

  try {
    const tokenResponse = await fetch("https://id.kick.com/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        client_id: KICK_CLIENT_ID,
        client_secret: KICK_CLIENT_SECRET,
        redirect_uri: REDIRECT_URI,
        code_verifier: cookies.kick_oauth_verifier,
        code
      })
    });
    const tokenData = await tokenResponse.json();
    if (!tokenResponse.ok || !tokenData.access_token) {
      res.setHeader("Set-Cookie", clearOAuthCookies);
      return res.status(502).send("Kick no pudo completar la autorización. Revisá la URL de retorno y volvé a intentar.");
    }

    const userResponse = await fetch("https://api.kick.com/public/v1/users", {
      headers: { Authorization: `Bearer ${tokenData.access_token}` }
    });
    const userData = await userResponse.json();
    const user = userData && Array.isArray(userData.data) ? userData.data[0] : null;
    if (!userResponse.ok || !user || !user.user_id) {
      res.setHeader("Set-Cookie", clearOAuthCookies);
      return res.status(502).send("Kick autorizó la cuenta, pero no se pudo leer el perfil.");
    }

    const session = signSession({
      id: String(user.user_id),
      name: String(user.name || user.username || "Usuario de Kick").slice(0, 40),
      expiresAt: Date.now() + 24 * 60 * 60 * 1000
    }, KICK_SESSION_SECRET);

    res.setHeader("Set-Cookie", [
      ...clearOAuthCookies,
      cookie("kick_session", session, 86400, "/")
    ]);
    return res.redirect(302, "/#juegos");
  } catch (err) {
    res.setHeader("Set-Cookie", clearOAuthCookies);
    return res.status(502).send("No se pudo conectar con Kick. Probá de nuevo más tarde.");
  }
};
