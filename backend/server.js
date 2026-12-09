const express = require("express");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");
const { DynamoDBClient } = require("@aws-sdk/client-dynamodb");
const { DynamoDBDocumentClient, GetCommand, PutCommand, DeleteCommand, ScanCommand } = require("@aws-sdk/lib-dynamodb");
const { SSMClient, GetParameterCommand } = require("@aws-sdk/client-ssm");
const { S3Client, PutObjectCommand, GetObjectCommand, ListObjectsV2Command } = require("@aws-sdk/client-s3");
const { getSignedUrl } = require("@aws-sdk/s3-request-presigner");

const REGION = process.env.AWS_REGION || "ap-south-1";
const BUCKET = process.env.FILES_BUCKET;
const T = {
  hospitals: "raabta_hospitals",
  requests: "raabta_requests",
  audit: "raabta_audit",
  users: "raabta_users",
  ambulances: "raabta_ambulances",
};

const db = DynamoDBDocumentClient.from(new DynamoDBClient({ region: REGION }), {
  marshallOptions: { removeUndefinedValues: true },
});
const s3 = new S3Client({ region: REGION });
const ssm = new SSMClient({ region: REGION });

let JWT_SECRET;
async function loadSecret() {
  const r = await ssm.send(new GetParameterCommand({ Name: "/raabta/secret_key", WithDecryption: true }));
  JWT_SECRET = r.Parameter.Value;
}

const newId = () => crypto.randomUUID();
const now = () => new Date().toISOString();
const toNum = (v) => (Number.isFinite(Number(v)) ? Number(v) : 0);
const h = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

async function scan(table) {
  let items = [];
  let key;
  do {
    const r = await db.send(new ScanCommand({ TableName: table, ExclusiveStartKey: key }));
    items = items.concat(r.Items || []);
    key = r.LastEvaluatedKey;
  } while (key);
  return items;
}
const get = async (table, key) => (await db.send(new GetCommand({ TableName: table, Key: key }))).Item;
const put = (table, item) => db.send(new PutCommand({ TableName: table, Item: item }));
const del = (table, key) => db.send(new DeleteCommand({ TableName: table, Key: key }));
async function audit(hospitalId, action, detail) {
  try {
    await put(T.audit, { hospital_id: String(hospitalId || "system"), time: now(), action, detail: detail || {} });
  } catch (e) {
    console.error("audit failed", e.message);
  }
}

function auth(required, role) {
  return (req, res, next) => {
    const header = req.headers.authorization || "";
    const token = header.startsWith("Bearer ") ? header.slice(7) : null;
    if (token) {
      try { req.user = jwt.verify(token, JWT_SECRET); }
      catch (e) { if (required) return res.status(401).json({ message: "Invalid or expired token" }); }
    }
    if (required && !req.user) return res.status(401).json({ message: "Login required" });
    if (role && req.user.role !== role) return res.status(403).json({ message: "Admin only" });
    next();
  };
}
const adminOnly = auth(true, "ADMIN");

const app = express();
app.use(cors());
app.use(express.json({ limit: "10mb" }));

app.get("/api/health", (req, res) => res.json({ status: "ok", time: now() }));

// ---------- AUTH ----------
const userView = (u, token) => ({
  token, id: u.id, email: u.email, name: u.name, fullName: u.name, username: u.name, role: u.role,
});
const makeToken = (u) => jwt.sign({ id: u.id, email: u.email, name: u.name, role: u.role }, JWT_SECRET, { expiresIn: "8h" });

app.post("/api/auth/signup", h(async (req, res) => {
  const b = req.body || {};
  const email = String(b.email || b.username || "").toLowerCase().trim();
  if (!email || !b.password) return res.status(400).json({ message: "Email and password required" });
  if (await get(T.users, { email })) return res.status(409).json({ message: "Email already registered" });
  const user = {
    email, id: newId(), name: b.name || b.fullName || b.username || email,
    passwordHash: await bcrypt.hash(String(b.password), 10),
    role: "PUBLIC", createdAt: now(),
  };
  await put(T.users, user);
  res.status(201).json({ message: "Signup successful", ...userView(user, makeToken(user)) });
}));

app.post("/api/auth/login", h(async (req, res) => {
  const b = req.body || {};
  const email = String(b.email || b.username || "").toLowerCase().trim();
  const user = email ? await get(T.users, { email }) : null;
  if (!user || !(await bcrypt.compare(String(b.password || ""), user.passwordHash))) {
    return res.status(401).json({ message: "Invalid email or password" });
  }
  res.json(userView(user, makeToken(user)));
}));

async function seedAdmin() {
  const email = (process.env.ADMIN_EMAIL || "").toLowerCase();
  const pw = process.env.ADMIN_PASSWORD;
  if (!email || !pw) return;
  if (await get(T.users, { email })) return;
  await put(T.users, {
    email, id: newId(), name: "Admin", passwordHash: await bcrypt.hash(pw, 10), role: "ADMIN", createdAt: now(),
  });
  console.log("Admin user created");
}

// ---------- HOSPITALS ----------
function distanceKm(lat1, lon1, lat2, lon2) {
  const R = 6371, r = Math.PI / 180;
  const dLat = (lat2 - lat1) * r, dLon = (lon2 - lon1) * r;
  const a = Math.sin(dLat / 2) ** 2 + Math.cos(lat1 * r) * Math.cos(lat2 * r) * Math.sin(dLon / 2) ** 2;
  return 2 * R * Math.asin(Math.sqrt(a));
}

app.get("/api/hospitals/nearest", h(async (req, res) => {
  const q = req.query;
  const lat = toNum(q.lat ?? q.latitude);
  const lon = toNum(q.lng ?? q.lon ?? q.longitude);
  const type = String(q.emergencyType ?? q.type ?? "").toLowerCase();
  const ranked = (await scan(T.hospitals)).map((x) => {
    const d = distanceKm(lat, lon, toNum(x.latitude ?? x.lat), toNum(x.longitude ?? x.lng ?? x.lon));
    const icu = toNum(x.availableIcuBeds ?? x.icuBeds);
    const doctors = toNum(x.availableDoctors ?? x.doctors);
    const blood = x.bloodBankAvailable === true || x.bloodBankAvailable === "true" ? 10 : 0;
    const specialty = String(x.emergencyType ?? x.specialty ?? x.emergencyTypes ?? "").toLowerCase();
    const match = type && specialty.includes(type) ? 25 : 0;
    const score = 100 - d * 2 + icu * 3 + blood + doctors * 2 + match;
    return { ...x, distance: Math.round(d * 100) / 100, distanceKm: Math.round(d * 100) / 100, score: Math.round(score * 100) / 100 };
  });
  ranked.sort((a, b) => b.score - a.score);
  res.json(ranked);
}));

function crud(path, table, label, hospitalIdField) {
  app.get(`/api/${path}`, h(async (req, res) => res.json(await scan(table))));
  app.get(`/api/${path}/:id`, h(async (req, res) => {
    const item = await get(table, { id: req.params.id });
    item ? res.json(item) : res.status(404).json({ message: "Not found" });
  }));
  app.post(`/api/${path}`, adminOnly, h(async (req, res) => {
    const item = { ...req.body, id: newId(), createdAt: now() };
    await put(table, item);
    await audit(hospitalIdField ? item.id : item.hospitalId, `CREATE_${label}`, { id: item.id, name: item.name });
    res.status(201).json(item);
  }));
  app.put(`/api/${path}/:id`, adminOnly, h(async (req, res) => {
    const old = await get(table, { id: req.params.id });
    if (!old) return res.status(404).json({ message: "Not found" });
    const item = { ...old, ...req.body, id: req.params.id, updatedAt: now() };
    await put(table, item);
    await audit(hospitalIdField ? item.id : item.hospitalId, `UPDATE_${label}`, { id: item.id });
    res.json(item);
  }));
  app.delete(`/api/${path}/:id`, adminOnly, h(async (req, res) => {
    await del(table, { id: req.params.id });
    await audit(hospitalIdField ? req.params.id : "system", `DELETE_${label}`, { id: req.params.id });
    res.json({ message: "Deleted" });
  }));
}

// ---------- AMBULANCES ----------
app.post("/api/ambulances/auto-dispatch", h(async (req, res) => {
  const q = { ...req.query, ...(req.body || {}) };
  const hospitalId = q.hospitalId;
  const requestId = q.requestId || q.emergencyRequestId;
  const amb = (await scan(T.ambulances)).find(
    (a) => String(a.status || "").toUpperCase() === "AVAILABLE" &&
      (!hospitalId || String(a.hospitalId || a.hospital_id) === String(hospitalId))
  );
  if (!amb) return res.status(404).json({ message: "No ambulance available" });
  amb.status = "DISPATCHED";
  amb.updatedAt = now();
  if (requestId) amb.requestId = requestId;
  await put(T.ambulances, amb);
  if (requestId) {
    const r = await get(T.requests, { id: requestId });
    if (r) await put(T.requests, { ...r, status: "AMBULANCE_EN_ROUTE", ambulanceId: amb.id, updatedAt: now() });
  }
  res.json(amb);
}));

crud("hospitals", T.hospitals, "HOSPITAL", true);
crud("ambulances", T.ambulances, "AMBULANCE", false);

// ---------- EMERGENCY REQUESTS ----------
app.post("/api/emergency-requests", h(async (req, res) => {
  const item = { ...req.body, id: newId(), status: "RECEIVED", createdAt: now() };
  await put(T.requests, item);
  await audit(item.hospitalId, "EMERGENCY_REQUEST", { id: item.id, type: item.emergencyType || item.type });
  res.status(201).json(item);
}));
app.get("/api/emergency-requests", adminOnly, h(async (req, res) => res.json(await scan(T.requests))));
app.get("/api/emergency-requests/:id", h(async (req, res) => {
  const item = await get(T.requests, { id: req.params.id });
  item ? res.json(item) : res.status(404).json({ message: "Not found" });
}));
app.put("/api/emergency-requests/:id/status", h(async (req, res) => {
  const r = await get(T.requests, { id: req.params.id });
  if (!r) return res.status(404).json({ message: "Not found" });
  const item = { ...r, status: req.body.status || r.status, updatedAt: now() };
  await put(T.requests, item);
  res.json(item);
}));
app.put("/api/emergency-requests/:id/complete", h(async (req, res) => {
  const r = await get(T.requests, { id: req.params.id });
  if (!r) return res.status(404).json({ message: "Not found" });
  const item = { ...r, status: "COMPLETED", outcome: (req.body && req.body.outcome) || r.outcome || "TREATED", completedAt: now() };
  await put(T.requests, item);
  await audit(item.hospitalId, "CASE_CLOSED", { id: item.id, outcome: item.outcome });
  res.json(item);
}));

// ---------- DASHBOARD ----------
app.get("/api/dashboard/stats", adminOnly, h(async (req, res) => {
  const [hs, ams, rs] = await Promise.all([scan(T.hospitals), scan(T.ambulances), scan(T.requests)]);
  const countBy = (arr, f) => arr.reduce((m, x) => { const k = String(f(x) || "UNKNOWN"); m[k] = (m[k] || 0) + 1; return m; }, {});
  const icu = hs.reduce((s, x) => s + toNum(x.availableIcuBeds ?? x.icuBeds), 0);
  res.json({
    totalHospitals: hs.length, totalAmbulances: ams.length, totalPatients: 0,
    totalEmergencyRequests: rs.length, totalEmergencies: rs.length,
    totalIcuBeds: icu, availableIcuBeds: icu,
    emergencyTypeCounts: countBy(rs, (r) => r.emergencyType || r.type),
    ambulanceStatusCounts: countBy(ams, (a) => a.status),
  });
}));

// ---------- FILES (S3) ----------
app.post("/api/files", adminOnly, h(async (req, res) => {
  const { filename, contentType, data } = req.body || {};
  if (!filename || !data) return res.status(400).json({ message: "filename and data (base64) required" });
  const key = `uploads/${Date.now()}-${String(filename).replace(/[^a-zA-Z0-9._-]/g, "_")}`;
  await s3.send(new PutObjectCommand({ Bucket: BUCKET, Key: key, Body: Buffer.from(data, "base64"), ContentType: contentType || "application/octet-stream" }));
  res.status(201).json({ key });
}));
app.get("/api/files", adminOnly, h(async (req, res) => {
  const r = await s3.send(new ListObjectsV2Command({ Bucket: BUCKET, Prefix: "uploads/" }));
  res.json((r.Contents || []).map((o) => ({ key: o.Key, size: o.Size, lastModified: o.LastModified })));
}));
app.get("/api/files/url", adminOnly, h(async (req, res) => {
  const url = await getSignedUrl(s3, new GetObjectCommand({ Bucket: BUCKET, Key: String(req.query.key) }), { expiresIn: 300 });
  res.json({ url });
}));

// ---------- SIMPLE AI HELPERS (keyword rules) ----------
app.post("/api/ai/classify-severity", h(async (req, res) => {
  const text = String((req.body && req.body.symptoms) || "").toLowerCase();
  let type = "general";
  if (/chest|heart|cardiac|palpitation/.test(text)) type = "cardiac";
  else if (/accident|bleed|fracture|injur|burn|wound/.test(text)) type = "trauma";
  else if (/pregnan|labou?r|delivery|contraction/.test(text)) type = "maternity";
  const severity = /unconscious|not breathing|severe|heavy bleeding|collapse/.test(text) ? "CRITICAL"
    : type === "general" ? "LOW" : "HIGH";
  res.json({ emergencyType: type, type, severity, priority: severity });
}));
app.post("/api/ai/chatbot", h(async (req, res) => {
  const reply = "If this is an emergency, tap Request Help and we will find the nearest hospital with space for you.";
  res.json({ reply, response: reply, message: reply });
}));

app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ message: "Server error" });
});

(async () => {
  await loadSecret();
  await seedAdmin();
  app.listen(3000, "127.0.0.1", () => console.log("Raabta API on port 3000"));
})().catch((e) => { console.error(e); process.exit(1); });