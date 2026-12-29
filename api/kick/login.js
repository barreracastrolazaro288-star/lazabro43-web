const crypto = require("crypto");

const REDIRECT_URI = "https://lazabro43webhtml.vercel.app/api/kick/callback";

function setCookie(name, value, maxAge) {
  return `${name}=${encodeURIComponent(value)}; HttpOnly; Secure; SameSite=Lax; Path=/api/kick; Max-Age=${maxAge}`;
}

module.exports = (req, res) => {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).send("Método no permitido.");
  }
  const clientId = process.env.KICK_CLIENT_ID;
  if (!clientId) return res.status(500).send("Falta KICK_CLIENT_ID en las variables de Vercel.");

  const verifier = crypto.randomBytes(32).toString("base64url");
  const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
  const state = crypto.randomBytes(24).toString("hex");

  res.setHeader("Set-Cookie", [
    setCookie("kick_oauth_state", state, 600),
    setCookie("kick_oauth_verifier", verifier, 600)
  ]);

  const params = new URLSearchParams({
    client_id: clientId,
    response_type: "code",
    redirect_uri: REDIRECT_URI,
    scope: "user:read",
    state,
    code_challenge: challenge,
    code_challenge_method: "S256"
  });
  return res.redirect(302, `https://id.kick.com/oauth/authorize?${params.toString()}`);
};
