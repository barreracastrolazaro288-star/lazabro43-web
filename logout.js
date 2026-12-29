module.exports = (req, res) => {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).end();
  }
  res.setHeader("Set-Cookie",
    "kick_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0");
  return res.status(200).json({ ok: true });
};
