const express = require("express");
const cookieParser = require("cookie-parser");
const crypto = require("crypto");

const app = express();

const COOKIE_SECRET = "ganti_ini_dengan_secret_panjang_acak";

// User lab sederhana
// Login default:
// username: jamal
// password: JamalStrong123
const USERS = {
  jamal: {
    name: "Jamal Babon",
    bio: "Pemilik MiniSocial Lab.",
    passwordSalt: "mini-social-salt-2026",
    passwordHash:
      "5a9304d3b4347f9e4cb5532e8fc862fc86945338d039af55aa0928abc9947d26d39d0f48ed59dd1f81e12d2d6ed19915f6daed34b6d8241977b9a5f36269cf4f"
  }
};

// Rate limit sederhana
const FAILED_LOGIN = new Map();
const MAX_FAILED = 5;
const LOCK_TIME_MS = 2 * 60 * 1000;

app.use(express.urlencoded({ extended: false }));
app.use(cookieParser(COOKIE_SECRET));

// Security headers dasar
app.use((req, res, next) => {
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Permissions-Policy", "geolocation=(), camera=(), microphone=()");
  res.setHeader(
    "Content-Security-Policy",
    "default-src 'self'; script-src 'none'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; form-action 'self'; base-uri 'self'"
  );
  res.setHeader("Cache-Control", "no-store");
  next();
});

function getClientIp(req) {
  const forwarded = req.headers["x-forwarded-for"];
  if (forwarded) {
    return forwarded.split(",")[0].trim();
  }

  return req.socket.remoteAddress || "unknown";
}

function isLocked(ip) {
  const data = FAILED_LOGIN.get(ip);

  if (!data) return false;

  if (data.lockedUntil > Date.now()) {
    return true;
  }

  if (data.lockedUntil <= Date.now()) {
    FAILED_LOGIN.delete(ip);
  }

  return false;
}

function recordFailedLogin(ip) {
  const data = FAILED_LOGIN.get(ip) || {
    count: 0,
    lockedUntil: 0
  };

  data.count += 1;

  if (data.count >= MAX_FAILED) {
    data.lockedUntil = Date.now() + LOCK_TIME_MS;
  }

  FAILED_LOGIN.set(ip, data);
}

function clearFailedLogin(ip) {
  FAILED_LOGIN.delete(ip);
}

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString("hex");
}

function verifyPassword(password, salt, storedHash) {
  const calculatedHash = hashPassword(password, salt);

  const calculatedBuffer = Buffer.from(calculatedHash, "hex");
  const storedBuffer = Buffer.from(storedHash, "hex");

  if (calculatedBuffer.length !== storedBuffer.length) {
    return false;
  }

  return crypto.timingSafeEqual(calculatedBuffer, storedBuffer);
}

function getLoggedInUser(req) {
  const username = req.signedCookies.session_user;

  if (!username) return null;
  if (!USERS[username]) return null;

  return username;
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function loginPage(error = "") {
  return `
<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8">
  <title>MiniSocial Login</title>
  <style>
    body {
      background: #0f172a;
      color: white;
      font-family: Arial, sans-serif;
      height: 100vh;
      margin: 0;
      display: flex;
      justify-content: center;
      align-items: center;
    }

    .box {
      width: 340px;
      background: #1e293b;
      padding: 30px;
      border-radius: 20px;
      text-align: center;
      box-shadow: 0 20px 50px rgba(0,0,0,0.4);
    }

    h1 {
      margin-bottom: 5px;
    }

    .subtitle {
      color: #94a3b8;
      font-size: 14px;
      margin-bottom: 20px;
    }

    input {
      width: 100%;
      padding: 12px;
      margin-top: 10px;
      border: none;
      border-radius: 10px;
      box-sizing: border-box;
    }

    button {
      width: 100%;
      padding: 12px;
      margin-top: 12px;
      border: none;
      border-radius: 10px;
      background: #3b82f6;
      color: white;
      font-size: 16px;
      cursor: pointer;
    }

    button:hover {
      background: #2563eb;
    }

    .error {
      margin-top: 15px;
      color: #f87171;
      font-weight: bold;
    }

    .hint {
      margin-top: 18px;
      color: #64748b;
      font-size: 13px;
    }
  </style>
</head>
<body>
  <div class="box">
    <h1>MiniSocial</h1>
    <div class="subtitle">Login untuk masuk ke akunmu</div>

    <form method="POST" action="/">
      <input type="text" name="username" placeholder="Username" autocomplete="off" required>
      <input type="password" name="password" placeholder="Password" autocomplete="off" required>
      <button type="submit">Login</button>
    </form>

    ${error ? `<div class="error">${escapeHtml(error)}</div>` : ""}

    <div class="hint">
      Mini social media lab untuk latihan audit keamanan.
    </div>
  </div>
</body>
</html>
`;
}

function homePage(username) {
  const user = USERS[username];

  return `
<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8">
  <title>MiniSocial Home</title>
  <style>
    body {
      background: #0f172a;
      color: white;
      font-family: Arial, sans-serif;
      margin: 0;
    }

    .navbar {
      background: #1e293b;
      padding: 15px 25px;
      display: flex;
      justify-content: space-between;
      align-items: center;
    }

    .container {
      max-width: 700px;
      margin: 40px auto;
      padding: 0 20px;
    }

    .card {
      background: #1e293b;
      padding: 25px;
      border-radius: 18px;
      margin-bottom: 20px;
      box-shadow: 0 10px 30px rgba(0,0,0,0.25);
    }

    .profile-name {
      font-size: 26px;
      font-weight: bold;
    }

    .username {
      color: #94a3b8;
      margin-top: 5px;
    }

    .bio {
      margin-top: 20px;
      color: #cbd5e1;
    }

    .post {
      margin-top: 10px;
      color: #e2e8f0;
    }

    button {
      background: #ef4444;
      color: white;
      padding: 10px 14px;
      border-radius: 10px;
      border: none;
      cursor: pointer;
    }

    button:hover {
      background: #dc2626;
    }
  </style>
</head>
<body>
  <div class="navbar">
    <strong>MiniSocial</strong>

    <form method="POST" action="/logout">
      <button type="submit">Logout</button>
    </form>
  </div>

  <div class="container">
    <div class="card">
      <div class="profile-name">${escapeHtml(user.name)}</div>
      <div class="username">@${escapeHtml(username)}</div>
      <div class="bio">${escapeHtml(user.bio)}</div>
    </div>

    <div class="card">
      <h3>Postingan Private</h3>
      <div class="post">
        Selamat datang di area private. Halaman ini hanya boleh terlihat setelah login berhasil.
      </div>
    </div>
  </div>
</body>
</html>
`;
}

app.get("/", (req, res) => {
  const username = getLoggedInUser(req);

  if (username) {
    return res.redirect("/home");
  }

  return res.send(loginPage());
});

app.post("/", (req, res) => {
  const ip = getClientIp(req);

  if (isLocked(ip)) {
    return res.status(429).send(loginPage("Terlalu banyak percobaan login. Coba lagi nanti."));
  }

  const username = String(req.body.username || "").trim();
  const password = String(req.body.password || "");

  const user = USERS[username];

  if (!user) {
    recordFailedLogin(ip);
    return res.status(401).send(loginPage("Username atau password salah."));
  }

  const validPassword = verifyPassword(password, user.passwordSalt, user.passwordHash);

  if (!validPassword) {
    recordFailedLogin(ip);
    return res.status(401).send(loginPage("Username atau password salah."));
  }

  clearFailedLogin(ip);

  res.cookie("session_user", username, {
    httpOnly: true,
    signed: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    maxAge: 60 * 60 * 1000
  });

  return res.redirect("/home");
});

app.get("/home", (req, res) => {
  const username = getLoggedInUser(req);

  if (!username) {
    return res.redirect("/");
  }

  return res.send(homePage(username));
});

app.post("/logout", (req, res) => {
  res.clearCookie("session_user");
  return res.redirect("/");
});

app.get("/health", (req, res) => {
  return res.json({
    status: "ok",
    app: "mini-social-lab"
  });
});

app.use((req, res) => {
  res.status(404).send("404 - Halaman tidak ditemukan");
});

module.exports = app;

if (require.main === module) {
  app.listen(3000, () => {
    console.log("MiniSocial berjalan di http://localhost:3000");
  });
}
