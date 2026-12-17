const express = require("express");
const cors = require("cors");
const axios = require("axios");

const app = express();
app.use(express.json());

// ruleid: node-cors-credentials-any-origin
app.use(cors({ origin: true, credentials: true }));
// ruleid: node-cors-credentials-any-origin
app.use(cors({ credentials: true, origin: "*" }));
// ok: node-cors-credentials-any-origin
app.use(cors({ origin: ["https://ornek.test"], credentials: true }));
// ok: node-cors-credentials-any-origin
app.use(cors({ origin: "*" }));

app.get("/proxy", async (req, res) => {
  // ruleid: node-ssrf-user-controlled-url
  const r = await axios.get(req.query.url);
  // ruleid: node-ssrf-user-controlled-url
  const r2 = await fetch(`${req.body.base}/status`);
  // ok: node-ssrf-user-controlled-url
  const r3 = await fetch("https://api.ornek.test/status?q=" + encodeURIComponent(req.query.q));
  res.json([r.data, await r2.text(), await r3.text()]);
});

app.get("/calc", (req, res) => {
  // ruleid: node-dynamic-code-user-input
  const fn = new Function("x", req.body.code);
  // ruleid: node-dynamic-code-user-input
  const fn2 = Function(req.query.expr);
  // ok: node-dynamic-code-user-input
  const safe = new Function("a", "b", "return a + b");
  res.json([fn(1), fn2(), safe(1, 2)]);
});

// ruleid: express-mutating-route-without-auth
app.delete("/api/users/:id", async (req, res) => res.sendStatus(204));
// ruleid: express-mutating-route-without-auth
app.post("/api/orders", createOrder);
// ok: express-mutating-route-without-auth
app.put("/api/users/:id", requireAuth, async (req, res) => res.sendStatus(204));
// ok: express-mutating-route-without-auth
app.get("/api/users", async (req, res) => res.json([]));
// ok: express-mutating-route-without-auth
axios.post("/api/orders", { id: 1 });

const admin = express.Router();
admin.use(passport.authenticate("jwt", { session: false }));
// ok: express-mutating-route-without-auth
admin.delete("/users/:id", async (req, res) => res.sendStatus(204));

// Mount yoluyla uygulanan yetki middleware'i sonraki route'ları korur
const api = express();
api.use("/api", requireAuth);
// ok: express-mutating-route-without-auth
api.post("/api/notes", createNote);

// session() ve passport.initialize() erişimi reddetmez
const site = express();
site.use(session({ secret: process.env.SESSION_SECRET }));
site.use(passport.initialize());
// ruleid: express-mutating-route-without-auth
site.post("/notes", createNote);

function Page({ router }) {
  // ok: node-ssrf-user-controlled-url
  return fetch(router.query.id);
}

module.exports = { app, admin, api, site, Page };
