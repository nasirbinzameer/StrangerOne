
const express = require("express");
const http = require("http");
const { Server } = require("socket.io");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const app = express();
const server = http.createServer(app);
const io = new Server(server);

app.use(express.json({ limit: "10kb" }));

// TRUST HTTPS PROXY (for Cloudflare Tunnel)
app.set("trust proxy", 1);

// REPORT STORAGE
const reportsFile = path.join(__dirname, "reports.json");

function readReports() {
  try {
    if (!fs.existsSync(reportsFile)) return [];

    const data = JSON.parse(fs.readFileSync(reportsFile, "utf8"));
    return Array.isArray(data) ? data : [];
  } catch (error) {
    console.error("Could not read reports:", error);
    return [];
  }
}

function writeReports(reports) {
  try {
    fs.writeFileSync(
      reportsFile,
      JSON.stringify(reports, null, 2),
      "utf8"
    );
    return true;
  } catch (error) {
    console.error("Could not save reports:", error);
    return false;
  }
}

function saveReport(report) {
  const reports = readReports();
  reports.push(report);
  return writeReports(reports);
}

// BAN STORAGE
const bansFile = path.join(__dirname, "banned-users.json");

function readBans() {
  try {
    if (!fs.existsSync(bansFile)) return [];

    const data = JSON.parse(fs.readFileSync(bansFile, "utf8"));
    return Array.isArray(data) ? data : [];
  } catch (error) {
    console.error("Could not read bans:", error);
    return [];
  }
}

function writeBans(bans) {
  try {
    fs.writeFileSync(
      bansFile,
      JSON.stringify(bans, null, 2),
      "utf8"
    );
    return true;
  } catch (error) {
    console.error("Could not save bans:", error);
    return false;
  }
}

function isValidUserId(userId) {
  const uuidV4 =
    /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

  return typeof userId === "string" && uuidV4.test(userId);
}

// ADMIN SECURITY
const ADMIN_PASSWORD = process.env.IMNRK_ADMIN_PASSWORD;

// A new secret is created each time the server starts.
// This means admin sessions end when the server restarts.
const sessionSecret = crypto.randomBytes(32);

function createSignature(expiry) {
  return crypto
    .createHmac("sha256", sessionSecret)
    .update(String(expiry))
    .digest("hex");
}

function safeEqual(a, b) {
  const bufferA = Buffer.from(String(a));
  const bufferB = Buffer.from(String(b));

  if (bufferA.length !== bufferB.length) return false;

  return crypto.timingSafeEqual(bufferA, bufferB);
}

function getCookie(req, name) {
  const cookies = req.headers.cookie || "";

  const cookie = cookies
    .split(";")
    .map(item => item.trim())
    .find(item => item.startsWith(name + "="));

  return cookie ? cookie.substring(name.length + 1) : null;
}

function isAdmin(req) {
  const token = getCookie(req, "imnrk_admin");

  if (!token) return false;

  const parts = token.split(".");
  if (parts.length !== 2) return false;

  const [expiry, signature] = parts;
  const expiryNumber = Number(expiry);

  if (!Number.isFinite(expiryNumber) || expiryNumber < Date.now()) {
    return false;
  }

  return safeEqual(signature, createSignature(expiry));
}

function requireAdmin(req, res, next) {
  if (!isAdmin(req)) {
    return res.status(401).json({
      error: "Please log in as admin."
    });
  }

  next();
}

// ADMIN LOGIN
app.post("/admin/login", (req, res) => {
  if (!ADMIN_PASSWORD) {
    return res.status(500).json({
      error: "Admin password is not configured. Restart the server after setting it."
    });
  }

  const password = req.body?.password;

  if (
    typeof password !== "string" ||
    !safeEqual(password, ADMIN_PASSWORD)
  ) {
    return res.status(401).json({
      error: "Incorrect password."
    });
  }

  const expiry = Date.now() + 2 * 60 * 60 * 1000;
  const signature = createSignature(expiry);
  const token = `${expiry}.${signature}`;

  const secure =
    req.secure ||
    req.headers["x-forwarded-proto"] === "https";

  res.setHeader(
    "Set-Cookie",
    `imnrk_admin=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=7200${secure ? "; Secure" : ""}`
  );

  res.json({ success: true });
});

// CHECK ADMIN SESSION
app.get("/admin/session", requireAdmin, (req, res) => {
  res.json({ loggedIn: true });
});

// ADMIN LOGOUT
app.post("/admin/logout", (req, res) => {
  res.setHeader(
    "Set-Cookie",
    "imnrk_admin=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
  );

  res.json({ success: true });
});

// GET REPORTS - ADMIN ONLY
app.get("/admin/api/reports", requireAdmin, (req, res) => {
  res.json(readReports());
});

// MARK REPORT AS REVIEWED - ADMIN ONLY
app.post("/admin/api/reports/:id/review", requireAdmin, (req, res) => {
  const reports = readReports();

  const report = reports.find(
    item => item.id === req.params.id
  );

  if (!report) {
    return res.status(404).json({
      error: "Report not found."
    });
  }

  report.status = "reviewed";

  if (!writeReports(reports)) {
    return res.status(500).json({
      error: "Could not update report."
    });
  }

  res.json({ success: true });
});

// GET ALL BANNED USERS - ADMIN ONLY
app.get("/admin/api/bans", requireAdmin, (req, res) => {
  res.json(readBans());
});

// BAN A USER - ADMIN ONLY
app.post("/admin/api/bans", requireAdmin, (req, res) => {
  const userId = req.body?.userId;
  const reason = req.body?.reason;

  if (!isValidUserId(userId)) {
    return res.status(400).json({
      error: "A valid user ID is required."
    });
  }

  if (typeof reason !== "string" || !reason.trim()) {
    return res.status(400).json({
      error: "A ban reason is required."
    });
  }

  const bans = readBans();
  const normalizedId = userId.toLowerCase();

  const alreadyBanned = bans.some(
    ban => ban.userId === normalizedId
  );

  if (alreadyBanned) {
    return res.status(409).json({
      error: "This user is already banned."
    });
  }

  const newBan = {
    userId: normalizedId,
    reason: reason.trim().slice(0, 300),
    date: new Date().toISOString()
  };

  bans.push(newBan);

  if (!writeBans(bans)) {
    return res.status(500).json({
      error: "Could not save the ban."
    });
  }

  // Disconnect this user if currently connected
  for (const connectedSocket of io.sockets.sockets.values()) {
    if (connectedSocket.data.userId === normalizedId) {
      connectedSocket.emit("user_banned");
      connectedSocket.disconnect(true);
    }
  }

  console.log("USER BANNED:", normalizedId);

  res.json({
    success: true,
    ban: newBan
  });
});

// UNBAN A USER - ADMIN ONLY
app.delete("/admin/api/bans/:userId", requireAdmin, (req, res) => {
  const userId = req.params.userId;

  if (!isValidUserId(userId)) {
    return res.status(400).json({
      error: "Invalid user ID."
    });
  }

  const normalizedId = userId.toLowerCase();
  const bans = readBans();

  const updatedBans = bans.filter(
    ban => ban.userId !== normalizedId
  );

  if (updatedBans.length === bans.length) {
    return res.status(404).json({
      error: "Ban not found."
    });
  }

  if (!writeBans(updatedBans)) {
    return res.status(500).json({
      error: "Could not remove the ban."
    });
  }

  console.log("USER UNBANNED:", normalizedId);

  res.json({ success: true });
});

// WEBSITE FILES
app.use(express.static(path.join(__dirname, "public")));

let waitingUsers = [];
let previousMatches = new Map();

function haveMet(user1, user2) {
  return previousMatches.get(user1)?.has(user2) || false;
}

function rememberMatch(user1, user2) {
  if (!previousMatches.has(user1)) {
    previousMatches.set(user1, new Set());
  }

  if (!previousMatches.has(user2)) {
    previousMatches.set(user2, new Set());
  }

  previousMatches.get(user1).add(user2);
  previousMatches.get(user2).add(user1);
}

function removeFromQueue(socketId) {
  waitingUsers = waitingUsers.filter(id => id !== socketId);
}

function endChat(socket, notifyPartner = true) {
  removeFromQueue(socket.id);

  const partnerId = socket.data.partnerId;
  socket.data.partnerId = null;

  if (partnerId) {
    const partner = io.sockets.sockets.get(partnerId);

    if (partner) {
      partner.data.partnerId = null;

      if (notifyPartner) {
        partner.emit("partner_left");
      }
    }
  }
}

function hasSharedInterest(user1, user2) {
  const interests1 = user1.data.interests || [];
  const interests2 = user2.data.interests || [];

  return interests1.some(interest => interests2.includes(interest));
}

function findPartner(socket) {
  if (socket.data.partnerId) return;

  removeFromQueue(socket.id);

  let selectedIndex = -1;
  let fallbackIndex = -1;

  for (let i = 0; i < waitingUsers.length; i++) {
    const partner = io.sockets.sockets.get(waitingUsers[i]);

    if (
      !partner ||
      !partner.connected ||
      partner.data.partnerId ||
      haveMet(socket.id, partner.id)
    ) {
      continue;
    }

    if (fallbackIndex === -1) {
      fallbackIndex = i;
    }

    if (hasSharedInterest(socket, partner)) {
      selectedIndex = i;
      break;
    }
  }

  if (selectedIndex === -1) {
    selectedIndex = fallbackIndex;
  }

  if (selectedIndex !== -1) {
    const partnerId = waitingUsers.splice(selectedIndex, 1)[0];
    const partner = io.sockets.sockets.get(partnerId);

    if (partner && partner.connected && !partner.data.partnerId) {
      socket.data.partnerId = partner.id;
      partner.data.partnerId = socket.id;

      rememberMatch(socket.id, partner.id);

      socket.emit("chat_found", { initiator: true });
      partner.emit("chat_found", { initiator: false });

      console.log("Users matched:", socket.id, partner.id);
      return;
    }
  }

  waitingUsers.push(socket.id);
  socket.emit("waiting");
}

// CHECK USER ID AND BAN STATUS BEFORE CONNECTION
io.use((socket, next) => {
  const userId = socket.handshake.auth?.userId;

  if (!isValidUserId(userId)) {
    return next(new Error("A valid browser ID is required."));
  }

  const normalizedId = userId.toLowerCase();
  const bans = readBans();

  const banned = bans.some(
    ban => ban.userId === normalizedId
  );

  if (banned) {
    return next(new Error("You are banned from StrangerOne."));
  }

  socket.data.userId = normalizedId;
  next();
});

io.on("connection", (socket) => {
  console.log("User connected:", socket.id);
  console.log("Browser ID:", socket.data.userId);

  socket.data.partnerId = null;
  socket.data.interests = [];
  socket.data.messageTimes = [];

  // WEBRTC VIDEO SIGNALLING
  socket.on("video_offer", (offer) => {
    const partnerId = socket.data.partnerId;

    if (partnerId) {
      io.to(partnerId).emit("video_offer", offer);
    }
  });

  socket.on("video_answer", (answer) => {
    const partnerId = socket.data.partnerId;

    if (partnerId) {
      io.to(partnerId).emit("video_answer", answer);
    }
  });

  socket.on("ice_candidate", (candidate) => {
    const partnerId = socket.data.partnerId;

    if (partnerId) {
      io.to(partnerId).emit("ice_candidate", candidate);
    }
  });

  // FIND A STRANGER
  socket.on("find_partner", (interests) => {
    if (Array.isArray(interests)) {
      socket.data.interests = interests
        .filter(item => typeof item === "string")
        .slice(0, 15);
    }

    findPartner(socket);
  });

  // SEND CHAT MESSAGES
  socket.on("send_message", (data) => {
    const partnerId = socket.data.partnerId;

    if (!partnerId) return;

    const message = typeof data === "string" ? data : data?.message;

    if (typeof message !== "string") return;

    const cleanMessage = message.trim().slice(0, 1000);

    if (!cleanMessage) return;

    const now = Date.now();

    socket.data.messageTimes = socket.data.messageTimes.filter(
      time => now - time < 5000
    );

    if (socket.data.messageTimes.length >= 5) {
      socket.emit("rate_limit_warning");
      return;
    }

    socket.data.messageTimes.push(now);

    socket.emit("message_sent", {
      message: cleanMessage
    });

    io.to(partnerId).emit("receive_message", {
      message: cleanMessage
    });
  });

  // NEXT STRANGER
  socket.on("next_partner", () => {
    endChat(socket);
    findPartner(socket);
  });

  // END CHAT
  socket.on("end_chat", () => {
    endChat(socket);
    socket.emit("chat_ended");
  });

  // REPORT STRANGER
  socket.on("report_stranger", (reason) => {
    const allowedReasons = [
      "Harassment",
      "Inappropriate content",
      "Spam",
      "Threats",
      "Other"
    ];

    if (
      typeof reason !== "string" ||
      !allowedReasons.includes(reason)
    ) {
      return;
    }

    const partnerId = socket.data.partnerId;

    if (!partnerId) return;

    const partner = io.sockets.sockets.get(partnerId);

    if (!partner || !partner.connected) return;

    const report = {
      id: Date.now().toString() + "-" + crypto.randomBytes(4).toString("hex"),
      reporterId: socket.id,
      reportedUserId: partnerId,
      reporterPermanentId: socket.data.userId,
      reportedPermanentId: partner.data.userId,
      reason: reason,
      date: new Date().toISOString(),
      status: "pending"
    };

    const saved = saveReport(report);

    if (!saved) {
      socket.emit("report_error");
      return;
    }

    console.log("NEW USER REPORT");
    console.log("Reporter:", socket.id);
    console.log("Reporter browser ID:", socket.data.userId);
    console.log("Reported user:", partnerId);
    console.log("Reported browser ID:", partner.data.userId);
    console.log("Reason:", reason);
    console.log("Date:", report.date);
    console.log("-------------------------");

    partner.data.partnerId = null;
    partner.emit("partner_left");

    socket.data.partnerId = null;
    socket.emit("report_submitted");
  });

  // DISCONNECT
  socket.on("disconnect", () => {
    removeFromQueue(socket.id);
    endChat(socket, true);

    previousMatches.delete(socket.id);

    for (const matches of previousMatches.values()) {
      matches.delete(socket.id);
    }

    console.log("User disconnected:", socket.id);
  });
});

// START SERVER
const PORT = 3000;

server.listen(PORT, "0.0.0.0", () => {
  console.log(`StrangerOne server running at http://localhost:${PORT}`);
  console.log("StrangerOne admin dashboard: http://localhost:3000/admin.html");

  if (!ADMIN_PASSWORD) {
    console.log("WARNING: Admin password is not configured!");
  }
});
