const crypto = require("crypto");

function readCookies(header = "") {
  return Object.fromEntries(header.split(";").map(item => {
    const i = item.indexOf("=");
    return i < 0 ? ["", ""] : [item.slice(0, i).trim(), decodeURIComponent(item.slice(i + 1).trim())];
  }));
}

module.exports = (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  const raw = readCookies(req.headers.cookie).kick_session;
  const secret = process.env.KICK_SESSION_SECRET;
  if (!raw || !secret) return res.status(200).json({ connected: false });

  const [body, signature] = raw.split(".");
  if (!body || !signature) return res.status(200).json({ connected: false });
  const expected = crypto.createHmac("sha256", secret).update(body).digest("base64url");
  const actualBuffer = Buffer.from(signature);
  const expectedBuffer = Buffer.from(expected);
  if (actualBuffer.length !== expectedBuffer.length ||
      !crypto.timingSafeEqual(actualBuffer, expectedBuffer)) {
    return res.status(200).json({ connected: false });
  }

  try {
    const payload = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
    if (!payload.expiresAt || payload.expiresAt < Date.now()) {
      return res.status(200).json({ connected: false });
    }
    return res.status(200).json({
      connected: true,
      user: { id: payload.id, name: payload.name }
    });
  } catch (err) {
    return res.status(200).json({ connected: false });
  }
};
