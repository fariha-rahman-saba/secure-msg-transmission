import express from "express";
import http from "http";
import { Server } from "socket.io";
import cors from "cors";
import bodyParser from "body-parser";
import crypto from "crypto";

const app = express();
app.use(cors());
app.use(bodyParser.json());

const server = http.createServer(app);
const io = new Server(server, { cors: { origin: "*" } });

const PORT = 3000;

// In-memory stores
// users: { username: { publicKeyPem, socketId, lastSeen, rateCounter, failCount } }
const users = new Map();

// Simple IDS parameters
const RATE_WINDOW_MS = 10000; // window for counting messages
const RATE_LIMIT = 20; // messages per window
const SIGN_FAIL_THRESHOLD = 3; // fail count to mark suspicious

app.post("/register", (req, res) => {
  const { username, publicKeyPem } = req.body;
  if (!username || !publicKeyPem) return res.status(400).json({ error: "username & publicKeyPem required" });
  users.set(username, {
    publicKeyPem,
    socketId: null,
    lastSeen: Date.now(),
    rateTimestamps: [],
    failCount: 0,
    blacklisted: false
  });
  console.log(`[REGISTER] ${username}`);
  res.json({ ok: true });
});

app.get("/users", (req, res) => {
  const list = [...users.keys()];
  res.json({ users: list });
});

app.get("/get_public", (req, res) => {
  const username = req.query.username;
  const user = users.get(username);
  if (!user) return res.status(404).json({ error: "no user" });
  // We stored `publicKeyPem` as a JSON string at register time
  return res.json({ publicKeyPem: user.publicKeyPem });
});

io.on("connection", (socket) => {
  console.log("socket connected", socket.id);

  socket.on("bind", (username) => {
    const user = users.get(username);
    if (!user) {
      socket.emit("error", "user not registered");
      return;
    }
    user.socketId = socket.id;
    user.lastSeen = Date.now();
    console.log(`[BIND] ${username} -> ${socket.id}`);
  });

  socket.on("send_message", (payload) => {
    /**
     payload = {
       from, to, encryptedKey (base64), ciphertext (base64), iv (base64), signature (base64), metadata
     }
     */
    const { from, to, encryptedKey, ciphertext, iv, signature } = payload;
    const sender = users.get(from);
    const receiver = users.get(to);

    if (!sender) return socket.emit("delivery_error", { error: "unknown sender" });
    if (sender.blacklisted) return socket.emit("delivery_error", { error: "sender blacklisted" });
    if (!receiver) return socket.emit("delivery_error", { error: "unknown recipient" });

    // IDS: rate limiting
    const now = Date.now();
    sender.rateTimestamps = sender.rateTimestamps.filter(ts => now - ts < RATE_WINDOW_MS);
    sender.rateTimestamps.push(now);
    if (sender.rateTimestamps.length > RATE_LIMIT) {
      // raise alert
      console.warn(`[IDS ALERT] Rate limit exceeded by ${from}: ${sender.rateTimestamps.length}`);
      io.to(sender.socketId).emit("ids_alert", { type: "rate_limit", detail: "too many messages" });
      // optionally mark blacklisted (demo: we just warn)
    }

    // Verify signature using stored sender.publicKeyPem
    // Signature scheme: RSA-PSS with SHA-256 and saltLength 32
    try {
      const verifier = crypto.createVerify("sha256");

      // Server and client must agree on the exact bytes signed.
      // In this implementation, client signs: concat(ciphertext || encryptedKey || iv)
      const buffCiphertext = Buffer.from(ciphertext, "base64");
      const buffEncryptedKey = Buffer.from(encryptedKey, "base64");
      const buffIv = Buffer.from(iv, "base64");

      verifier.update(Buffer.concat([buffCiphertext, buffEncryptedKey, buffIv]));
      verifier.end();

      const publicKey = sender.publicKeyPem; // PEM string
      const sigBuf = Buffer.from(signature, "base64");

      const ok = verifier.verify(
        {
          key: publicKey,
          padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
          saltLength: 32
        },
        sigBuf
      );

      if (!ok) {
        sender.failCount = (sender.failCount || 0) + 1;
        console.warn(`[IDS] signature verification FAILED for ${from}. count=${sender.failCount}`);
        io.to(sender.socketId).emit("ids_alert", { type: "signature_fail", detail: "signature invalid" });
        if (sender.failCount >= SIGN_FAIL_THRESHOLD) {
          sender.blacklisted = true;
          console.error(`[IDS ACTION] ${from} blacklisted due to repeated signature failures.`);
          io.to(sender.socketId).emit("blacklisted", { reason: "repeated signature failures" });
        }
        return socket.emit("delivery_error", { error: "signature invalid" });
      }

      // signature OK -> reset failCount
      sender.failCount = 0;

      // Forward to recipient (server does NOT decrypt)
      if (receiver.socketId) {
        io.to(receiver.socketId).emit("incoming_message", {
          from,
          encryptedKey,
          ciphertext,
          iv,
          metadata: { ts: Date.now() }
        });
        socket.emit("delivered", { to });
        console.log(`[DELIVER] ${from} -> ${to}`);
      } else {
        // recipient offline; store or return error (demo: return error)
        socket.emit("delivery_error", { error: "recipient offline (demo: no persistence)" });
      }
    } catch (err) {
      console.error("verification error", err);
      socket.emit("delivery_error", { error: "verification error" });
    }
  });

  socket.on("disconnect", () => {
    // clear socketId mapping
    for (const [username, info] of users) {
      if (info.socketId === socket.id) {
        info.socketId = null;
        info.lastSeen = Date.now();
        console.log(`[DISCONNECT] ${username}`);
      }
    }
  });
});

server.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});
