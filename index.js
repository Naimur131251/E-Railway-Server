/**
 * E-Railway — Bangladesh railway e-ticket backend.
 * Single-file Express server (plain JavaScript).
 *
 * Modes:
 *  - MONGODB_URI set   -> MongoDB (native driver), seeded if empty.
 *  - MONGODB_URI empty -> in-memory demo store, seeded on every start.
 * Route logic is shared through a small data-layer abstraction (store).
 */
import "dotenv/config";
import express from "express";
import cors from "cors";
import crypto from "node:crypto";
import { MongoClient } from "mongodb";

const PORT = Number(process.env.PORT) || 5000;
const CLIENT_URL = (process.env.CLIENT_URL || "http://localhost:3000").replace(
  /\/$/,
  "",
);
const SERVER_PUBLIC_URL = (
  process.env.SERVER_PUBLIC_URL || `http://localhost:${PORT}`
).replace(/\/$/, "");
const SESSION_SECRET =
  process.env.SESSION_SECRET || "erail-dev-secret-change-me";
if (!process.env.SESSION_SECRET) {
  console.warn(
    "[E-Railway] WARNING: SESSION_SECRET is not set — using a dev fallback secret. Set SESSION_SECRET in .env before going live.",
  );
}
const COOKIE_NAME = "erailway_session";
const SESSION_MAX_AGE_SEC = 7 * 24 * 60 * 60; // 7 days
const SERVICE_CHARGE_PER_SEAT = 20; // BDT
const HOLD_MINUTES = 10;
const MAX_SEATS_PER_BOOKING = 4;
const BD_PHONE_RE = /^01[3-9]\d{8}$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const WEEKDAYS = [
  "Sunday",
  "Monday",
  "Tuesday",
  "Wednesday",
  "Thursday",
  "Friday",
  "Saturday",
];
const ROLES = ["passenger", "operator", "admin"];

// ---------------------------------------------------------------- helpers
const nowIso = () => new Date().toISOString();
const uid = () => crypto.randomUUID();

function dhakaToday() {
  // en-CA formats as YYYY-MM-DD
  return new Intl.DateTimeFormat("en-CA", {
    timeZone: "Asia/Dhaka",
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
  }).format(new Date());
}
function dhakaTodayStartIso() {
  // Asia/Dhaka is UTC+6 year-round (no DST).
  return new Date(`${dhakaToday()}T00:00:00+06:00`).toISOString();
}
function isValidDateStr(s) {
  if (!DATE_RE.test(s || "")) return false;
  const d = new Date(`${s}T12:00:00Z`);
  return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === s;
}
function weekdayName(dateStr) {
  return WEEKDAYS[new Date(`${dateStr}T12:00:00Z`).getUTCDay()];
}
function timeToMins(t) {
  const [h, m] = String(t).split(":").map(Number);
  return h * 60 + m;
}
function durationMins(dep, arr) {
  let diff = timeToMins(arr) - timeToMins(dep);
  if (diff <= 0) diff += 24 * 60; // overnight train
  return diff;
}
const roundTo5 = (n) => Math.round(n / 5) * 5;

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(password, salt, 64).toString("hex");
  return `scrypt:${salt}:${hash}`;
}
function verifyPassword(password, stored) {
  const parts = String(stored || "").split(":");
  if (parts.length !== 3 || parts[0] !== "scrypt") return false;
  const expected = Buffer.from(parts[2], "hex");
  const actual = crypto.scryptSync(password, parts[1], 64);
  return (
    expected.length === actual.length &&
    crypto.timingSafeEqual(expected, actual)
  );
}

// HMAC-signed JWT (HS256) built with Node crypto — no extra dependency.
const b64url = (buf) => Buffer.from(buf).toString("base64url");
function signToken(payload) {
  const header = b64url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const body = b64url(
    JSON.stringify({
      ...payload,
      exp: Math.floor(Date.now() / 1000) + SESSION_MAX_AGE_SEC,
    }),
  );
  const sig = crypto
    .createHmac("sha256", SESSION_SECRET)
    .update(`${header}.${body}`)
    .digest("base64url");
  return `${header}.${body}.${sig}`;
}
function verifyToken(token) {
  try {
    const [header, body, sig] = String(token || "").split(".");
    if (!header || !body || !sig) return null;
    const expected = crypto
      .createHmac("sha256", SESSION_SECRET)
      .update(`${header}.${body}`)
      .digest("base64url");
    const a = Buffer.from(sig);
    const b = Buffer.from(expected);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
    const payload = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
    if (!payload.exp || payload.exp < Math.floor(Date.now() / 1000))
      return null;
    return payload;
  } catch {
    return null;
  }
}
function parseCookies(req) {
  const out = {};
  for (const part of String(req.headers.cookie || "").split(";")) {
    const idx = part.indexOf("=");
    if (idx > 0)
      out[part.slice(0, idx).trim()] = decodeURIComponent(
        part.slice(idx + 1).trim(),
      );
  }
  return out;
}
function setSessionCookie(res, user) {
  const token = signToken({ sub: user.id, role: user.role });
  res.setHeader(
    "Set-Cookie",
    `${COOKIE_NAME}=${token}; HttpOnly; Path=/; Max-Age=${SESSION_MAX_AGE_SEC}; SameSite=Lax`,
  );
}
function clearSessionCookie(res) {
  res.setHeader(
    "Set-Cookie",
    `${COOKIE_NAME}=; HttpOnly; Path=/; Max-Age=0; SameSite=Lax`,
  );
}

function publicUser(u) {
  return u
    ? { id: u.id, name: u.name, phone: u.phone, email: u.email, role: u.role }
    : null;
}
function publicBooking(b) {
  if (!b) return null;
  const { userId, ...rest } = b;
  return rest;
}
function escapeRegExp(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

// ---------------------------------------------------------------- seed data
function seedStations() {
  const rows = [
    ["dhaka", "DHK", "Dhaka (Kamalapur)", "ঢাকা (কমলাপুর)", "Dhaka"],
    ["airport", "AIR", "Dhaka Airport", "ঢাকা বিমানবন্দর", "Dhaka"],
    ["narayanganj", "NAR", "Narayanganj", "নারায়ণগঞ্জ", "Narayanganj"],
    ["cumilla", "CUM", "Cumilla", "কুমিল্লা", "Cumilla"],
    ["feni", "FEN", "Feni", "ফেনী", "Feni"],
    ["brahmanbaria", "BRA", "Brahmanbaria", "ব্রাহ্মণবাড়িয়া", "Brahmanbaria"],
    ["chattogram", "CTG", "Chattogram", "চট্টগ্রাম", "Chattogram"],
    ["khulna", "KHL", "Khulna", "খুলনা", "Khulna"],
    ["jashore", "JAS", "Jashore", "যশোর", "Jashore"],
    ["rajshahi", "RAJ", "Rajshahi", "রাজশাহী", "Rajshahi"],
    ["ishwardi", "ISH", "Ishwardi", "ঈশ্বরদী", "Pabna"],
    ["bogura", "BOG", "Bogura", "বগুড়া", "Bogura"],
    ["sirajganj", "SIR", "Sirajganj", "সিরাজগঞ্জ", "Sirajganj"],
    ["rangpur", "RAN", "Rangpur", "রংপুর", "Rangpur"],
    ["dinajpur", "DIN", "Dinajpur", "দিনাজপুর", "Dinajpur"],
    ["sylhet", "SYL", "Sylhet", "সিলেট", "Sylhet"],
    ["sreemangal", "SRM", "Sreemangal", "শ্রীমঙ্গল", "Moulvibazar"],
    ["mymensingh", "MYM", "Mymensingh", "ময়মনসিংহ", "Mymensingh"],
  ];
  return rows.map(([id, code, name, nameBn, city]) => ({
    id,
    code,
    name,
    nameBn,
    city,
  }));
}

const CLASS_DEFS = {
  "Shovon Chair": {
    ratePerKm: 1.25,
    minFare: 50,
    coachNames: ["SHA", "SHB", "SHC", "SHD"],
    seatCount: 60,
  },
  Snigdha: {
    ratePerKm: 2.4,
    minFare: 90,
    coachNames: ["SNA", "SNB", "SNC"],
    seatCount: 52,
  },
  "AC Seat": {
    ratePerKm: 2.9,
    minFare: 120,
    coachNames: ["ACA", "ACB"],
    seatCount: 48,
  },
  "AC Berth": {
    ratePerKm: 4.3,
    minFare: 200,
    coachNames: ["ABA", "ABB"],
    seatCount: 40,
  },
};
function makeClass(name, coachCount) {
  const def = CLASS_DEFS[name];
  return {
    name,
    ratePerKm: def.ratePerKm,
    minFare: def.minFare,
    coaches: def.coachNames
      .slice(0, coachCount)
      .map((coachName) => ({ name: coachName, seatCount: def.seatCount })),
  };
}
// stops: [stationId, arrival|null, departure|null, cumulativeKm]
function makeTrain(id, number, name, offDay, stops, classes) {
  return {
    id,
    number,
    name,
    offDay,
    stops: stops.map(([stationId, arrival, departure, km]) => ({
      stationId,
      arrival,
      departure,
      km,
    })),
    classes,
  };
}
function seedTrains() {
  const SH = (n) => makeClass("Shovon Chair", n);
  const SN = (n) => makeClass("Snigdha", n);
  const AC = (n) => makeClass("AC Seat", n);
  const AB = (n) => makeClass("AC Berth", n);
  return [
    makeTrain(
      "subarna-express-701",
      "701",
      "Subarna Express",
      "Monday",
      [
        ["dhaka", null, "07:00", 0],
        ["airport", "07:20", "07:23", 11],
        ["brahmanbaria", "09:05", "09:07", 110],
        ["cumilla", "10:00", "10:03", 163],
        ["feni", "11:05", "11:07", 245],
        ["chattogram", "12:40", null, 346],
      ],
      [SN(3), AC(2), AB(2)],
    ),
    makeTrain(
      "mahanagar-provati-703",
      "703",
      "Mahanagar Provati",
      null,
      [
        ["dhaka", null, "07:45", 0],
        ["airport", "08:05", "08:08", 11],
        ["brahmanbaria", "10:00", "10:03", 110],
        ["cumilla", "11:05", "11:10", 163],
        ["feni", "12:25", "12:28", 245],
        ["chattogram", "14:15", null, 346],
      ],
      [SH(4), SN(3), AC(2)],
    ),
    makeTrain(
      "mahanagar-godhuli-704",
      "704",
      "Mahanagar Godhuli",
      null,
      [
        ["chattogram", null, "15:00", 0],
        ["feni", "16:35", "16:38", 101],
        ["cumilla", "17:55", "18:00", 183],
        ["brahmanbaria", "19:05", "19:08", 236],
        ["airport", "21:05", "21:08", 335],
        ["dhaka", "21:35", null, 346],
      ],
      [SH(4), SN(3), AC(2)],
    ),
    makeTrain(
      "turna-741",
      "741",
      "Turna",
      null,
      [
        ["dhaka", null, "23:30", 0],
        ["airport", "23:50", "23:53", 11],
        ["brahmanbaria", "01:45", "01:48", 110],
        ["cumilla", "02:55", "03:00", 163],
        ["feni", "04:20", "04:23", 245],
        ["chattogram", "06:40", null, 346],
      ],
      [SH(4), SN(2), AB(2)],
    ),
    makeTrain(
      "sundarban-express-725",
      "725",
      "Sundarban Express",
      "Wednesday",
      [
        ["dhaka", null, "08:15", 0],
        ["airport", "08:35", "08:38", 11],
        ["ishwardi", "13:10", "13:15", 210],
        ["jashore", "15:50", "15:55", 330],
        ["khulna", "17:45", null, 412],
      ],
      [SH(4), SN(3), AC(2)],
    ),
    makeTrain(
      "chitra-express-763",
      "763",
      "Chitra Express",
      "Monday",
      [
        ["dhaka", null, "19:30", 0],
        ["airport", "19:50", "19:53", 11],
        ["ishwardi", "00:20", "00:25", 210],
        ["jashore", "03:00", "03:05", 330],
        ["khulna", "05:10", null, 412],
      ],
      [SH(4), SN(2), AB(2)],
    ),
    makeTrain(
      "silk-city-753",
      "753",
      "Silk City",
      "Sunday",
      [
        ["dhaka", null, "14:40", 0],
        ["airport", "15:00", "15:03", 11],
        ["ishwardi", "19:00", "19:05", 210],
        ["rajshahi", "20:20", null, 288],
      ],
      [SH(4), SN(3), AC(2)],
    ),
    makeTrain(
      "padma-express-759",
      "759",
      "Padma Express",
      "Tuesday",
      [
        ["dhaka", null, "23:00", 0],
        ["airport", "23:20", "23:23", 11],
        ["ishwardi", "03:30", "03:35", 210],
        ["rajshahi", "04:50", null, 288],
      ],
      [SH(4), SN(2), AB(2)],
    ),
    makeTrain(
      "parabat-express-709",
      "709",
      "Parabat Express",
      "Tuesday",
      [
        ["dhaka", null, "06:30", 0],
        ["airport", "06:50", "06:53", 11],
        ["brahmanbaria", "08:40", "08:43", 110],
        ["sreemangal", "11:00", "11:03", 235],
        ["sylhet", "13:05", null, 319],
      ],
      [SH(4), SN(3), AC(2)],
    ),
    makeTrain(
      "jayantika-717",
      "717",
      "Jayantika",
      "Thursday",
      [
        ["dhaka", null, "11:15", 0],
        ["airport", "11:35", "11:38", 11],
        ["brahmanbaria", "13:40", "13:45", 110],
        ["sreemangal", "16:20", "16:25", 235],
        ["sylhet", "19:00", null, 319],
      ],
      [SH(4), SN(2)],
    ),
    makeTrain(
      "rangpur-express-771",
      "771",
      "Rangpur Express",
      "Sunday",
      [
        ["dhaka", null, "09:10", 0],
        ["airport", "09:30", "09:33", 11],
        ["sirajganj", "12:20", "12:25", 145],
        ["bogura", "15:10", "15:15", 270],
        ["rangpur", "18:40", null, 395],
      ],
      [SH(4), SN(3), AC(2)],
    ),
    makeTrain(
      "kurigram-express-797",
      "797",
      "Kurigram Express",
      "Wednesday",
      [
        ["dhaka", null, "20:45", 0],
        ["airport", "21:05", "21:08", 11],
        ["sirajganj", "00:10", "00:15", 145],
        ["bogura", "02:50", "02:55", 270],
        ["rangpur", "06:15", null, 395],
      ],
      [SH(4), SN(2), AB(2)],
    ),
    makeTrain(
      "agnibina-735",
      "735",
      "Agnibina",
      null,
      [
        ["dhaka", null, "11:00", 0],
        ["airport", "11:20", "11:23", 11],
        ["mymensingh", "14:40", null, 120],
      ],
      [SH(3), SN(2)],
    ),
    makeTrain(
      "tista-express-707",
      "707",
      "Tista Express",
      null,
      [
        ["dhaka", null, "07:30", 0],
        ["airport", "07:50", "07:53", 11],
        ["sirajganj", "10:50", "10:55", 145],
        ["bogura", "13:30", "13:35", 270],
        ["rangpur", "16:40", "16:45", 395],
        ["dinajpur", "17:50", null, 460],
      ],
      [SH(4), SN(2)],
    ),
  ];
}
function seedUsers() {
  const base = [
    ["Admin", "01710000001", "admin@erailway.bd", "Admin123", "admin"],
    [
      "Operator",
      "01710000002",
      "operator@erailway.bd",
      "Operator123",
      "operator",
    ],
    ["Demo User", "01710000003", "demo@erailway.bd", "Demo1234", "passenger"],
  ];
  return base.map(([name, phone, email, password, role]) => ({
    id: uid(),
    name,
    phone,
    email,
    passwordHash: hashPassword(password),
    role,
    createdAt: nowIso(),
  }));
}

// Seat labels: 4 per row (A B C D) -> 1A, 1B, ... e.g. 60 seats = 1A..15D
function seatLabels(seatCount) {
  const labels = [];
  for (let i = 0; i < seatCount; i += 1) {
    labels.push(`${Math.floor(i / 4) + 1}${"ABCD"[i % 4]}`);
  }
  return labels;
}
// Deterministic demo pre-booked seats (~16% popular trains, ~8% others).
const POPULAR_TRAINS = ["Subarna", "Sundarban", "Parabat", "Rangpur"];
function isPreBooked(train, date, className, coach, seat) {
  const key = `${train.id}|${date}|${className}|${coach}|${seat}`;
  let h = 0x811c9dc5; // FNV-1a
  for (let i = 0; i < key.length; i += 1) {
    h ^= key.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  const pct = POPULAR_TRAINS.some((n) => train.name.includes(n)) ? 16 : 8;
  return h % 100 < pct;
}
function classFare(cls, segmentKm) {
  return roundTo5(Math.max(cls.minFare, segmentKm * cls.ratePerKm));
}

// ---------------------------------------------------------------- data layer
// Both stores expose the same async interface; routes never branch on mode.
// Exception: reserveBooking() — memory mode does a synchronous check+insert
// (no await in between, so it is atomic); Mongo mode inserts unique seatLocks.
class MemoryStore {
  constructor() {
    this.mode = "demo";
    this.stations = seedStations();
    this.trains = seedTrains();
    this.users = seedUsers();
    this.bookings = [];
    this.payments = [];
  }

  async listStations() {
    return this.stations;
  }
  async listTrains() {
    return this.trains;
  }
  async getTrain(id) {
    return this.trains.find((t) => t.id === id) || null;
  }
  async createTrain(train) {
    this.trains.push(train);
    return train;
  }
  async updateTrain(id, train) {
    const i = this.trains.findIndex((t) => t.id === id);
    if (i === -1) return null;
    this.trains[i] = { ...train, id };
    return this.trains[i];
  }
  async deleteTrain(id) {
    const i = this.trains.findIndex((t) => t.id === id);
    if (i === -1) return false;
    this.trains.splice(i, 1);
    return true;
  }
  async countTrains() {
    return this.trains.length;
  }

  async findUserByEmail(email) {
    return (
      this.users.find((u) => u.email === String(email).toLowerCase()) || null
    );
  }
  async findUserById(id) {
    return this.users.find((u) => u.id === id) || null;
  }
  async createUser(user) {
    this.users.push(user);
    return user;
  }
  async listUsers() {
    return [...this.users].sort((a, b) =>
      a.createdAt.localeCompare(b.createdAt),
    );
  }
  async updateUserRole(id, role) {
    const u = this.users.find((x) => x.id === id);
    if (!u) return null;
    u.role = role;
    return u;
  }
  async countUsers() {
    return this.users.length;
  }

  async getBooking(id) {
    return this.bookings.find((b) => b.id === id) || null;
  }
  async pnrExists(pnr) {
    return this.bookings.some((b) => b.pnr === pnr);
  }
  async listBookingsByUser(userId) {
    return this.bookings
      .filter((b) => b.userId === userId)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }
  async listBookingsAdmin({ search, status, page, limit }) {
    let rows = [...this.bookings].sort((a, b) =>
      b.createdAt.localeCompare(a.createdAt),
    );
    if (status) rows = rows.filter((b) => b.status === status);
    if (search) {
      const q = search.toLowerCase();
      rows = rows.filter((b) =>
        [b.pnr, b.passengerName, b.passengerPhone, b.trainName].some((f) =>
          String(f || "")
            .toLowerCase()
            .includes(q),
        ),
      );
    }
    const total = rows.length;
    return { bookings: rows.slice((page - 1) * limit, page * limit), total };
  }
  async activeBookingsForDate(date) {
    return this.bookings.filter(
      (b) =>
        b.date === date &&
        (b.status === "pending_payment" || b.status === "confirmed"),
    );
  }
  async updateBooking(id, patch) {
    const b = this.bookings.find((x) => x.id === id);
    if (!b) return null;
    Object.assign(b, patch);
    return b;
  }
  // Synchronous on purpose: check + insert with no await in between.
  reserveBooking(booking) {
    const taken = new Set();
    for (const b of this.bookings) {
      if (b.trainId !== booking.trainId || b.date !== booking.date) continue;
      if (b.status !== "pending_payment" && b.status !== "confirmed") continue;
      for (const s of b.seats) taken.add(`${s.className}|${s.coach}|${s.seat}`);
    }
    for (const s of booking.seats) {
      if (taken.has(`${s.className}|${s.coach}|${s.seat}`)) {
        const e = new Error("SEAT_TAKEN");
        e.code = "SEAT_TAKEN";
        throw e;
      }
    }
    this.bookings.push(booking);
    return booking;
  }
  async releaseSeats() {
    /* memory mode: status change alone frees the seat */
  }
  async expireStale(now) {
    const expired = [];
    for (const b of this.bookings) {
      if (
        b.status === "pending_payment" &&
        b.holdExpiresAt &&
        b.holdExpiresAt <= now
      ) {
        b.status = "expired";
        expired.push(b);
      }
    }
    return expired;
  }
  async summaryStats(todayStartIso) {
    const confirmed = this.bookings.filter((b) => b.status === "confirmed");
    return {
      totalBookings: this.bookings.length,
      confirmedBookings: confirmed.length,
      revenue: confirmed.reduce(
        (sum, b) => sum + (b.fare ? b.fare.total : 0),
        0,
      ),
      todayBookings: this.bookings.filter((b) => b.createdAt >= todayStartIso)
        .length,
    };
  }

  async createPayment(payment) {
    this.payments.push(payment);
    return payment;
  }
  async findPaymentByTranId(tranId) {
    return this.payments.find((p) => p.tranId === tranId) || null;
  }
  async updatePayment(id, patch) {
    const p = this.payments.find((x) => x.id === id);
    if (!p) return null;
    Object.assign(p, patch);
    return p;
  }
}

class MongoStore {
  constructor(uri) {
    this.mode = "mongodb";
    this.uri = uri;
  }

  async init() {
    this.client = new MongoClient(this.uri);
    await this.client.connect();
    const db = this.client.db(); // database name comes from the URI
    this.usersCol = db.collection("users");
    this.stationsCol = db.collection("stations");
    this.trainsCol = db.collection("trains");
    this.bookingsCol = db.collection("bookings");
    this.paymentsCol = db.collection("payments");
    this.seatLocksCol = db.collection("seatLocks");
    // If the same index already exists with different options (e.g. sparse),
    // warn and keep running instead of crashing the server.
    const ensureIndex = async (col, keys, options) => {
      try {
        await col.createIndex(keys, options);
      } catch (err) {
        if (err && (err.code === 85 || err.code === 86)) {
          console.warn(
            `[E-Railway] Index already exists with different options, skipping: ${JSON.stringify(keys)}`,
          );
          return;
        }
        throw err;
      }
    };
    await ensureIndex(
      this.usersCol,
      { email: 1 },
      { unique: true, sparse: true },
    );
    await ensureIndex(
      this.bookingsCol,
      { pnr: 1 },
      { unique: true, sparse: true },
    );
    await ensureIndex(this.bookingsCol, { trainId: 1, date: 1, status: 1 });
    const seedIfEmpty = async (col, docs) => {
      if ((await col.countDocuments()) === 0) {
        await col.insertMany(docs.map((d) => ({ _id: d.id, ...d })));
      }
    };
    await seedIfEmpty(this.stationsCol, seedStations());
    await seedIfEmpty(this.trainsCol, seedTrains());
    await seedIfEmpty(this.usersCol, seedUsers());
  }

  clean(doc) {
    if (!doc) return null;
    const { _id, ...rest } = doc;
    return rest;
  }
  cleanAll(docs) {
    return docs.map((d) => this.clean(d));
  }

  async listStations() {
    return this.cleanAll(await this.stationsCol.find({}).toArray());
  }
  async listTrains() {
    return this.cleanAll(await this.trainsCol.find({}).toArray());
  }
  async getTrain(id) {
    return this.clean(await this.trainsCol.findOne({ _id: id }));
  }
  async createTrain(train) {
    await this.trainsCol.insertOne({ _id: train.id, ...train });
    return train;
  }
  async updateTrain(id, train) {
    const doc = { ...train, id };
    const r = await this.trainsCol.replaceOne({ _id: id }, { _id: id, ...doc });
    return r.matchedCount ? doc : null;
  }
  async deleteTrain(id) {
    const r = await this.trainsCol.deleteOne({ _id: id });
    return r.deletedCount > 0;
  }
  async countTrains() {
    return this.trainsCol.countDocuments();
  }

  async findUserByEmail(email) {
    return this.clean(
      await this.usersCol.findOne({ email: String(email).toLowerCase() }),
    );
  }
  async findUserById(id) {
    return this.clean(await this.usersCol.findOne({ _id: id }));
  }
  async createUser(user) {
    await this.usersCol.insertOne({ _id: user.id, ...user });
    return user;
  }
  async listUsers() {
    return this.cleanAll(
      await this.usersCol.find({}).sort({ createdAt: 1 }).toArray(),
    );
  }
  async updateUserRole(id, role) {
    const r = await this.usersCol.findOneAndUpdate(
      { _id: id },
      { $set: { role } },
      { returnDocument: "after" },
    );
    return this.clean(r);
  }
  async countUsers() {
    return this.usersCol.countDocuments();
  }

  async getBooking(id) {
    return this.clean(await this.bookingsCol.findOne({ _id: id }));
  }
  async pnrExists(pnr) {
    return (await this.bookingsCol.countDocuments({ pnr })) > 0;
  }
  async listBookingsByUser(userId) {
    return this.cleanAll(
      await this.bookingsCol.find({ userId }).sort({ createdAt: -1 }).toArray(),
    );
  }
  async listBookingsAdmin({ search, status, page, limit }) {
    const query = {};
    if (status) query.status = status;
    if (search) {
      const rx = { $regex: escapeRegExp(search), $options: "i" };
      query.$or = [
        { pnr: rx },
        { passengerName: rx },
        { passengerPhone: rx },
        { trainName: rx },
      ];
    }
    const total = await this.bookingsCol.countDocuments(query);
    const bookings = await this.bookingsCol
      .find(query)
      .sort({ createdAt: -1 })
      .skip((page - 1) * limit)
      .limit(limit)
      .toArray();
    return { bookings: this.cleanAll(bookings), total };
  }
  async activeBookingsForDate(date) {
    return this.cleanAll(
      await this.bookingsCol
        .find({
          date,
          status: { $in: ["pending_payment", "confirmed"] },
        })
        .toArray(),
    );
  }
  async updateBooking(id, patch) {
    const r = await this.bookingsCol.findOneAndUpdate(
      { _id: id },
      { $set: patch },
      { returnDocument: "after" },
    );
    return this.clean(r);
  }
  // Unique seatLocks _id per seat prevents double booking; roll back on clash.
  async reserveBooking(booking) {
    const locks = booking.seats.map((s) => ({
      _id: `${booking.trainId}_${booking.date}_${s.className}_${s.coach}_${s.seat}`,
      bookingId: booking.id,
      trainId: booking.trainId,
      date: booking.date,
      createdAt: nowIso(),
    }));
    try {
      await this.seatLocksCol.insertMany(locks, { ordered: true });
    } catch (err) {
      await this.seatLocksCol
        .deleteMany({ bookingId: booking.id })
        .catch(() => {});
      if (
        err &&
        (err.code === 11000 ||
          (err.writeErrors || []).some((w) => w.code === 11000))
      ) {
        const e = new Error("SEAT_TAKEN");
        e.code = "SEAT_TAKEN";
        throw e;
      }
      throw err;
    }
    try {
      await this.bookingsCol.insertOne({ _id: booking.id, ...booking });
    } catch (err) {
      await this.seatLocksCol
        .deleteMany({ bookingId: booking.id })
        .catch(() => {});
      throw err;
    }
    return booking;
  }
  async releaseSeats(booking) {
    await this.seatLocksCol.deleteMany({ bookingId: booking.id });
  }
  async expireStale(now) {
    const stale = await this.bookingsCol
      .find({
        status: "pending_payment",
        holdExpiresAt: { $lte: now },
      })
      .toArray();
    if (!stale.length) return [];
    const ids = stale.map((b) => b._id);
    await this.bookingsCol.updateMany(
      { _id: { $in: ids } },
      { $set: { status: "expired" } },
    );
    await this.seatLocksCol.deleteMany({ bookingId: { $in: ids } });
    return this.cleanAll(stale).map((b) => ({ ...b, status: "expired" }));
  }
  async summaryStats(todayStartIso) {
    const rows = await this.bookingsCol
      .aggregate([
        {
          $group: {
            _id: null,
            totalBookings: { $sum: 1 },
            confirmedBookings: {
              $sum: { $cond: [{ $eq: ["$status", "confirmed"] }, 1, 0] },
            },
            revenue: {
              $sum: {
                $cond: [{ $eq: ["$status", "confirmed"] }, "$fare.total", 0],
              },
            },
            todayBookings: {
              $sum: { $cond: [{ $gte: ["$createdAt", todayStartIso] }, 1, 0] },
            },
          },
        },
      ])
      .toArray();
    const r = rows[0] || {};
    return {
      totalBookings: r.totalBookings || 0,
      confirmedBookings: r.confirmedBookings || 0,
      revenue: r.revenue || 0,
      todayBookings: r.todayBookings || 0,
    };
  }

  async createPayment(payment) {
    await this.paymentsCol.insertOne({ _id: payment.id, ...payment });
    return payment;
  }
  async findPaymentByTranId(tranId) {
    return this.clean(await this.paymentsCol.findOne({ tranId }));
  }
  async updatePayment(id, patch) {
    const r = await this.paymentsCol.findOneAndUpdate(
      { _id: id },
      { $set: patch },
      { returnDocument: "after" },
    );
    return this.clean(r);
  }
}

// ---------------------------------------------------------------- app setup
let store = null; // set in start()

const app = express();
app.use(cors({ origin: CLIENT_URL, credentials: true }));
app.use(express.json());
app.use(express.urlencoded({ extended: true })); // SSLCommerz callbacks

const ah = (fn) => (req, res, next) =>
  Promise.resolve(fn(req, res, next)).catch(next);
function fail(res, status, message) {
  return res.status(status).json({ error: message });
}

// Attach req.user (fresh from store) when a valid session cookie is present.
app.use(
  ah(async (req, res, next) => {
    req.user = null;
    const token = parseCookies(req)[COOKIE_NAME];
    if (token) {
      const payload = verifyToken(token);
      if (payload && payload.sub)
        req.user = await store.findUserById(payload.sub);
    }
    next();
  }),
);
function requireAuth(req, res, next) {
  if (!req.user) return fail(res, 401, "আগে লগইন করুন।");
  return next();
}
function requireStaff(req, res, next) {
  if (!req.user) return fail(res, 401, "আগে লগইন করুন।");
  if (req.user.role !== "operator" && req.user.role !== "admin") {
    return fail(res, 403, "এই কাজের অনুমতি আপনার নেই।");
  }
  return next();
}
function requireAdmin(req, res, next) {
  if (!req.user) return fail(res, 401, "আগে লগইন করুন।");
  if (req.user.role !== "admin")
    return fail(res, 403, "শুধু অ্যাডমিন এই কাজ করতে পারবেন।");
  return next();
}

// Lazy expiry: pending bookings past their 10-minute hold become expired.
async function expireStaleBookings() {
  await store.expireStale(nowIso());
}

async function stationMap() {
  const stations = await store.listStations();
  return new Map(stations.map((s) => [s.id, s]));
}
function stopInfo(stop, stationsById, time) {
  const st = stationsById.get(stop.stationId) || {};
  return {
    stationId: stop.stationId,
    name: st.name || stop.stationId,
    nameBn: st.nameBn || stop.stationId,
    time,
  };
}
// Occupied seats for one train+date: Map "class|coach|seat" -> held|booked
function occupancyMap(activeBookings, trainId) {
  const map = new Map();
  for (const b of activeBookings) {
    if (b.trainId !== trainId) continue;
    const status = b.status === "confirmed" ? "booked" : "held";
    for (const s of b.seats)
      map.set(`${s.className}|${s.coach}|${s.seat}`, status);
  }
  return map;
}
function validateJourney(train, fromId, toId) {
  const fromIdx = train.stops.findIndex((s) => s.stationId === fromId);
  const toIdx = train.stops.findIndex((s) => s.stationId === toId);
  if (fromIdx === -1 || toIdx === -1 || fromIdx >= toIdx) return null;
  return { fromStop: train.stops[fromIdx], toStop: train.stops[toIdx] };
}

// ---------------------------------------------------------------- health
app.get("/api/health", (req, res) => {
  res.json({ ok: true, mode: store.mode });
});

// ---------------------------------------------------------------- auth
app.post(
  "/api/auth/register",
  ah(async (req, res) => {
    const { name, phone, email, password } = req.body || {};
    if (!name || !String(name).trim()) return fail(res, 400, "আপনার নাম দিন।");
    if (!BD_PHONE_RE.test(String(phone || ""))) {
      return fail(
        res,
        400,
        "সঠিক ১১ ডিজিটের মোবাইল নম্বর দিন (01 দিয়ে শুরু)।",
      );
    }
    if (!EMAIL_RE.test(String(email || "")))
      return fail(res, 400, "সঠিক ইমেইল ঠিকানা দিন।");
    if (!password || String(password).length < 6) {
      return fail(res, 400, "পাসওয়ার্ড কমপক্ষে ৬ অক্ষরের হতে হবে।");
    }
    const normalizedEmail = String(email).trim().toLowerCase();
    if (await store.findUserByEmail(normalizedEmail)) {
      return fail(
        res,
        409,
        "এই ইমেইল দিয়ে আগেই অ্যাকাউন্ট খোলা হয়েছে। লগইন করুন।",
      );
    }
    const user = {
      id: uid(),
      name: String(name).trim(),
      phone: String(phone),
      email: normalizedEmail,
      passwordHash: hashPassword(String(password)),
      role: "passenger",
      createdAt: nowIso(),
    };
    await store.createUser(user);
    setSessionCookie(res, user);
    return res.status(201).json({ user: publicUser(user) });
  }),
);

app.post(
  "/api/auth/login",
  ah(async (req, res) => {
    const { email, password } = req.body || {};
    const user = email
      ? await store.findUserByEmail(String(email).trim())
      : null;
    if (!user || !verifyPassword(String(password || ""), user.passwordHash)) {
      return fail(res, 401, "ইমেইল বা পাসওয়ার্ড ভুল হয়েছে।");
    }
    setSessionCookie(res, user);
    return res.json({ user: publicUser(user) });
  }),
);

app.post("/api/auth/logout", (req, res) => {
  clearSessionCookie(res);
  res.json({ ok: true });
});

app.get("/api/auth/me", (req, res) => {
  res.json({ user: publicUser(req.user) });
});

// ---------------------------------------------------------------- stations & trains
app.get(
  "/api/stations",
  ah(async (req, res) => {
    const stations = await store.listStations();
    res.json({
      stations: stations.map((s) => ({
        id: s.id,
        code: s.code,
        name: s.name,
        nameBn: s.nameBn,
        city: s.city,
      })),
    });
  }),
);

app.get(
  "/api/trains/search",
  ah(async (req, res) => {
    const { from, to, date } = req.query;
    const classFilter = req.query.class || null;
    if (!from || !to || !date)
      return fail(res, 400, "কোথা থেকে, কোথায় ও তারিখ দিন।");
    if (!isValidDateStr(date))
      return fail(res, 400, "সঠিক তারিখ দিন (YYYY-MM-DD)।");
    if (date < dhakaToday())
      return fail(res, 400, "অতীতের তারিখে টিকিট খোঁজা যাবে না।");
    if (from === to)
      return fail(res, 400, "যাত্রা শুরুর ও গন্তব্যের স্টেশন এক হতে পারবে না।");

    await expireStaleBookings();
    const [trains, stationsById, active] = await Promise.all([
      store.listTrains(),
      stationMap(),
      store.activeBookingsForDate(date),
    ]);
    const weekday = weekdayName(date);
    const results = [];
    for (const train of trains) {
      if (train.offDay && train.offDay === weekday) continue;
      const journey = validateJourney(train, from, to);
      if (!journey) continue;
      const { fromStop, toStop } = journey;
      const segmentKm = toStop.km - fromStop.km;
      const occupied = occupancyMap(active, train.id);
      const classes = [];
      for (const cls of train.classes) {
        if (classFilter && cls.name !== classFilter) continue;
        let total = 0;
        let taken = 0;
        for (const coach of cls.coaches) {
          for (const label of seatLabels(coach.seatCount)) {
            total += 1;
            if (
              occupied.has(`${cls.name}|${coach.name}|${label}`) ||
              isPreBooked(train, date, cls.name, coach.name, label)
            )
              taken += 1;
          }
        }
        classes.push({
          name: cls.name,
          fare: classFare(cls, segmentKm),
          available: total - taken,
          total,
        });
      }
      if (classFilter && classes.length === 0) continue;
      results.push({
        id: train.id,
        number: train.number,
        name: train.name,
        from: stopInfo(fromStop, stationsById, fromStop.departure),
        to: stopInfo(toStop, stationsById, toStop.arrival),
        durationMins: durationMins(fromStop.departure, toStop.arrival),
        classes,
        _depMins: timeToMins(fromStop.departure),
      });
    }
    results.sort((a, b) => a._depMins - b._depMins);
    for (const r of results) delete r._depMins;
    return res.json({ trains: results });
  }),
);

app.get(
  "/api/trains/:id/availability",
  ah(async (req, res) => {
    const { date, from, to } = req.query;
    if (!date || !from || !to)
      return fail(res, 400, "তারিখ, কোথা থেকে ও কোথায় দিন।");
    if (!isValidDateStr(date))
      return fail(res, 400, "সঠিক তারিখ দিন (YYYY-MM-DD)।");
    if (date < dhakaToday())
      return fail(res, 400, "অতীতের তারিখে আসন দেখা যাবে না।");
    const train = await store.getTrain(req.params.id);
    if (!train) return fail(res, 404, "ট্রেনটি পাওয়া যায়নি।");
    if (train.offDay && train.offDay === weekdayName(date)) {
      return fail(
        res,
        400,
        `এই ট্রেনটি ${weekdayName(date)}বারে চলে না (সাপ্তাহিক ছুটি)।`,
      );
    }
    const journey = validateJourney(train, from, to);
    if (!journey) return fail(res, 400, "এই ট্রেনে নির্বাচিত রুটটি নেই।");

    await expireStaleBookings();
    const [stationsById, active] = await Promise.all([
      stationMap(),
      store.activeBookingsForDate(date),
    ]);
    const occupied = occupancyMap(active, train.id);
    const segmentKm = journey.toStop.km - journey.fromStop.km;
    const classes = train.classes.map((cls) => ({
      name: cls.name,
      fare: classFare(cls, segmentKm),
      coaches: cls.coaches.map((coach) => ({
        name: coach.name,
        seats: seatLabels(coach.seatCount).map((label) => {
          const held = occupied.get(`${cls.name}|${coach.name}|${label}`);
          const status =
            held ||
            (isPreBooked(train, date, cls.name, coach.name, label)
              ? "booked"
              : "available");
          return { label, status };
        }),
      })),
    }));
    return res.json({
      train: { id: train.id, number: train.number, name: train.name },
      date,
      from: stopInfo(
        journey.fromStop,
        stationsById,
        journey.fromStop.departure,
      ),
      to: stopInfo(journey.toStop, stationsById, journey.toStop.arrival),
      classes,
    });
  }),
);

// ---------------------------------------------------------------- bookings
async function generatePnr() {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  for (let attempt = 0; attempt < 30; attempt += 1) {
    let pnr = "";
    for (let i = 0; i < 8; i += 1) pnr += chars[crypto.randomInt(chars.length)];
    if (!(await store.pnrExists(pnr))) return pnr;
  }
  throw new Error("PNR generate করা যায়নি।");
}

app.post(
  "/api/bookings",
  requireAuth,
  ah(async (req, res) => {
    const { trainId, date, from, to, passengerName, passengerPhone, seats } =
      req.body || {};
    if (!trainId || !date || !from || !to)
      return fail(res, 400, "ট্রেন, তারিখ ও রুটের তথ্য দিন।");
    if (!isValidDateStr(date))
      return fail(res, 400, "সঠিক তারিখ দিন (YYYY-MM-DD)।");
    if (date < dhakaToday())
      return fail(res, 400, "অতীতের তারিখে বুকিং করা যাবে না।");
    if (!passengerName || !String(passengerName).trim())
      return fail(res, 400, "যাত্রীর নাম দিন।");
    if (!BD_PHONE_RE.test(String(passengerPhone || ""))) {
      return fail(
        res,
        400,
        "যাত্রীর সঠিক ১১ ডিজিটের মোবাইল নম্বর দিন (01 দিয়ে শুরু)।",
      );
    }
    if (!Array.isArray(seats) || seats.length === 0)
      return fail(res, 400, "কমপক্ষে একটি আসন বেছে নিন।");
    if (seats.length > MAX_SEATS_PER_BOOKING) {
      return fail(
        res,
        400,
        `একবারে সর্বোচ্চ ${MAX_SEATS_PER_BOOKING}টি আসন বুক করা যায়।`,
      );
    }
    const seatKeys = seats.map((s) => `${s.className}|${s.coach}|${s.seat}`);
    if (new Set(seatKeys).size !== seatKeys.length)
      return fail(res, 400, "একই আসন দুইবার বেছে নেওয়া হয়েছে।");

    const train = await store.getTrain(trainId);
    if (!train) return fail(res, 404, "ট্রেনটি পাওয়া যায়নি।");
    if (train.offDay && train.offDay === weekdayName(date)) {
      return fail(
        res,
        400,
        `এই ট্রেনটি ${weekdayName(date)}বারে চলে না (সাপ্তাহিক ছুটি)।`,
      );
    }
    const journey = validateJourney(train, from, to);
    if (!journey) return fail(res, 400, "এই ট্রেনে নির্বাচিত রুটটি নেই।");
    const segmentKm = journey.toStop.km - journey.fromStop.km;

    // Validate seats against the train layout and price them server-side.
    let ticketFare = 0;
    for (const s of seats) {
      const cls = train.classes.find((c) => c.name === s.className);
      if (!cls) return fail(res, 400, `এই ট্রেনে "${s.className}" শ্রেণি নেই।`);
      const coach = cls.coaches.find((c) => c.name === s.coach);
      if (!coach) return fail(res, 400, `এই শ্রেণিতে "${s.coach}" কোচ নেই।`);
      if (!seatLabels(coach.seatCount).includes(s.seat)) {
        return fail(res, 400, `"${s.seat}" আসনটি এই কোচে নেই।`);
      }
      if (isPreBooked(train, date, s.className, s.coach, s.seat)) {
        return fail(
          res,
          409,
          "দুঃখিত, নির্বাচিত আসনটি ইতিমধ্যে বুক হয়ে গেছে। অন্য আসন বেছে নিন।",
        );
      }
      ticketFare += classFare(cls, segmentKm);
    }
    const serviceCharge = SERVICE_CHARGE_PER_SEAT * seats.length;

    await expireStaleBookings();
    const stationsById = await stationMap();
    const booking = {
      id: uid(),
      pnr: await generatePnr(),
      status: "pending_payment",
      userId: req.user.id,
      trainId: train.id,
      trainName: train.name,
      trainNumber: train.number,
      date,
      from: stopInfo(
        journey.fromStop,
        stationsById,
        journey.fromStop.departure,
      ),
      to: stopInfo(journey.toStop, stationsById, journey.toStop.arrival),
      seats: seats.map((s) => ({
        className: s.className,
        coach: s.coach,
        seat: s.seat,
      })),
      passengerName: String(passengerName).trim(),
      passengerPhone: String(passengerPhone),
      fare: { ticketFare, serviceCharge, total: ticketFare + serviceCharge },
      holdExpiresAt: new Date(
        Date.now() + HOLD_MINUTES * 60 * 1000,
      ).toISOString(),
      createdAt: nowIso(),
      paymentMethod: null,
    };
    try {
      await store.reserveBooking(booking);
    } catch (err) {
      if (err && err.code === "SEAT_TAKEN") {
        return fail(
          res,
          409,
          "দুঃখিত, নির্বাচিত আসনটি ইতিমধ্যে বুক হয়ে গেছে। অন্য আসন বেছে নিন।",
        );
      }
      throw err;
    }
    return res.status(201).json({ booking: publicBooking(booking) });
  }),
);

app.get(
  "/api/bookings/my",
  requireAuth,
  ah(async (req, res) => {
    await expireStaleBookings();
    const bookings = await store.listBookingsByUser(req.user.id);
    res.json({ bookings: bookings.map(publicBooking) });
  }),
);

app.get(
  "/api/bookings/:id",
  requireAuth,
  ah(async (req, res) => {
    await expireStaleBookings();
    const booking = await store.getBooking(req.params.id);
    if (!booking) return fail(res, 404, "বুকিংটি পাওয়া যায়নি।");
    const isStaff = req.user.role === "operator" || req.user.role === "admin";
    if (booking.userId !== req.user.id && !isStaff)
      return fail(res, 403, "এই বুকিং দেখার অনুমতি আপনার নেই।");
    return res.json({ booking: publicBooking(booking) });
  }),
);

app.patch(
  "/api/bookings/:id/cancel",
  requireAuth,
  ah(async (req, res) => {
    await expireStaleBookings();
    const booking = await store.getBooking(req.params.id);
    if (!booking) return fail(res, 404, "বুকিংটি পাওয়া যায়নি।");
    const isStaff = req.user.role === "operator" || req.user.role === "admin";
    if (booking.userId !== req.user.id && !isStaff)
      return fail(res, 403, "এই বুকিং বাতিল করার অনুমতি আপনার নেই।");
    if (booking.status === "cancelled")
      return res.json({ booking: publicBooking(booking) });
    if (booking.status === "expired")
      return fail(res, 400, "মেয়াদ শেষ হয়ে যাওয়া বুকিং বাতিল করা যাবে না।");
    const updated = await store.updateBooking(booking.id, {
      status: "cancelled",
    });
    await store.releaseSeats(booking);
    return res.json({ booking: publicBooking(updated) });
  }),
);

// ---------------------------------------------------------------- payments
function sslcommerzConfigured() {
  return Boolean(
    process.env.SSLCOMMERZ_STORE_ID && process.env.SSLCOMMERZ_STORE_PASSWORD,
  );
}
function sslBase() {
  return process.env.SSLCOMMERZ_IS_LIVE === "true"
    ? "https://securepay.sslcommerz.com"
    : "https://sandbox.sslcommerz.com";
}
async function loadOwnedPendingBooking(req, res, bookingId) {
  await expireStaleBookings();
  const booking = bookingId ? await store.getBooking(bookingId) : null;
  if (!booking) {
    fail(res, 404, "বুকিংটি পাওয়া যায়নি।");
    return null;
  }
  if (booking.userId !== req.user.id) {
    fail(res, 403, "এই বুকিংয়ের পেমেন্ট করার অনুমতি আপনার নেই।");
    return null;
  }
  if (booking.status !== "pending_payment") {
    fail(
      res,
      400,
      booking.status === "confirmed"
        ? "এই বুকিংয়ের পেমেন্ট ইতিমধ্যে সম্পন্ন হয়েছে।"
        : "এই বুকিংয়ের পেমেন্ট আর করা যাবে না (মেয়াদ শেষ বা বাতিল)।",
    );
    return null;
  }
  return booking;
}
async function confirmBookingPaid(booking, method) {
  return store.updateBooking(booking.id, {
    status: "confirmed",
    paymentMethod: method,
  });
}

app.post(
  "/api/payments/init",
  requireAuth,
  ah(async (req, res) => {
    const booking = await loadOwnedPendingBooking(
      req,
      res,
      (req.body || {}).bookingId,
    );
    if (!booking) return undefined;

    if (!sslcommerzConfigured()) {
      return res.json({
        mode: "demo",
        redirectUrl: `/payment/demo?bookingId=${booking.id}`,
        booking: publicBooking(booking),
      });
    }

    const tranId = `${booking.pnr}${Date.now()}`;
    const params = new URLSearchParams({
      store_id: process.env.SSLCOMMERZ_STORE_ID,
      store_passwd: process.env.SSLCOMMERZ_STORE_PASSWORD,
      total_amount: String(booking.fare.total),
      currency: "BDT",
      tran_id: tranId,
      success_url: `${SERVER_PUBLIC_URL}/api/payments/ssl/success`,
      fail_url: `${SERVER_PUBLIC_URL}/api/payments/ssl/fail`,
      cancel_url: `${SERVER_PUBLIC_URL}/api/payments/ssl/cancel`,
      ipn_url: `${SERVER_PUBLIC_URL}/api/payments/ssl/ipn`,
      cus_name: booking.passengerName,
      cus_email: req.user.email,
      cus_add1: "Dhaka",
      cus_city: "Dhaka",
      cus_postcode: "1000",
      cus_country: "Bangladesh",
      cus_phone: booking.passengerPhone,
      shipping_method: "NO",
      product_name: `E-Railway Ticket ${booking.pnr}`,
      product_category: "Ticket",
      product_profile: "general",
    });
    let data;
    try {
      const resp = await fetch(`${sslBase()}/gwprocess/v4/api.php`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: params.toString(),
      });
      data = await resp.json();
    } catch {
      return fail(
        res,
        502,
        "পেমেন্ট গেটওয়েতে সংযোগ করা যাচ্ছে না। আবার চেষ্টা করুন।",
      );
    }
    if (!data || data.status !== "SUCCESS" || !data.GatewayPageURL) {
      return fail(res, 502, "পেমেন্ট শুরু করা যায়নি। আবার চেষ্টা করুন।");
    }
    await store.createPayment({
      id: uid(),
      bookingId: booking.id,
      tranId,
      amount: booking.fare.total,
      method: "sslcommerz",
      status: "initiated",
      createdAt: nowIso(),
    });
    return res.json({
      mode: "sslcommerz",
      redirectUrl: data.GatewayPageURL,
      booking: publicBooking(booking),
    });
  }),
);

app.post(
  "/api/payments/demo/confirm",
  requireAuth,
  ah(async (req, res) => {
    const { bookingId, method, result } = req.body || {};
    if (result !== "success" && result !== "fail")
      return fail(res, 400, "পেমেন্টের ফলাফল সঠিক নয়।");
    if (!method || !String(method).trim())
      return fail(res, 400, "পেমেন্টের মাধ্যম বেছে নিন।");
    const booking = await loadOwnedPendingBooking(req, res, bookingId);
    if (!booking) return undefined;

    await store.createPayment({
      id: uid(),
      bookingId: booking.id,
      tranId: `${booking.pnr}${Date.now()}`,
      amount: booking.fare.total,
      method: String(method),
      status: result === "success" ? "success" : "failed",
      createdAt: nowIso(),
    });
    if (result === "fail") {
      // Booking stays pending_payment so the user can retry within the hold.
      return res.json({ booking: publicBooking(booking) });
    }
    const updated = await confirmBookingPaid(booking, String(method));
    return res.json({ booking: publicBooking(updated) });
  }),
);

// SSLCommerz callbacks. A booking is confirmed ONLY after server-side
// validation with SSLCommerz (val_id + amount + tran_id) — never on the
// browser's word alone.
async function validateSslPayment(body) {
  if (!body || !body.val_id || !body.tran_id) return null;
  const payment = await store.findPaymentByTranId(body.tran_id);
  if (!payment) return null;
  const booking = await store.getBooking(payment.bookingId);
  if (!booking) return null;
  const qs = new URLSearchParams({
    val_id: body.val_id,
    store_id: process.env.SSLCOMMERZ_STORE_ID || "",
    store_passwd: process.env.SSLCOMMERZ_STORE_PASSWORD || "",
    format: "json",
  });
  let data;
  try {
    const resp = await fetch(
      `${sslBase()}/validator/api/validationserverAPI.php?${qs.toString()}`,
    );
    data = await resp.json();
  } catch {
    return null;
  }
  const okStatus =
    data && (data.status === "VALID" || data.status === "VALIDATED");
  const okAmount =
    data && Math.abs(parseFloat(data.amount) - booking.fare.total) < 0.01;
  const okTran = data && data.tran_id === payment.tranId;
  if (!okStatus || !okAmount || !okTran) return null;
  return { payment, booking };
}
async function handleSslSuccess(body) {
  const verified = await validateSslPayment(body);
  if (!verified) return null;
  const { payment, booking } = verified;
  await expireStaleBookings();
  const fresh = await store.getBooking(booking.id);
  if (fresh.status === "confirmed") return fresh; // IPN + browser both arrive
  if (fresh.status !== "pending_payment") return null;
  await store.updatePayment(payment.id, { status: "success" });
  return confirmBookingPaid(fresh, "sslcommerz");
}
function resultRedirect(res, bookingId, status) {
  const qs = new URLSearchParams({ status });
  if (bookingId) qs.set("bookingId", bookingId);
  return res.redirect(`${CLIENT_URL}/payment/result?${qs.toString()}`);
}
app.post(
  "/api/payments/ssl/success",
  ah(async (req, res) => {
    const booking = await handleSslSuccess(req.body || {});
    if (booking) return resultRedirect(res, booking.id, "success");
    const payment =
      req.body && req.body.tran_id
        ? await store.findPaymentByTranId(req.body.tran_id)
        : null;
    return resultRedirect(res, payment ? payment.bookingId : null, "fail");
  }),
);
app.post(
  "/api/payments/ssl/ipn",
  ah(async (req, res) => {
    await handleSslSuccess(req.body || {});
    res.json({ ok: true });
  }),
);
async function handleSslFailCancel(req, res, status) {
  const body = req.body || {};
  const payment = body.tran_id
    ? await store.findPaymentByTranId(body.tran_id)
    : null;
  if (payment && payment.status === "initiated") {
    await store.updatePayment(payment.id, {
      status: status === "cancel" ? "cancelled" : "failed",
    });
  }
  return resultRedirect(res, payment ? payment.bookingId : null, status);
}
app.post(
  "/api/payments/ssl/fail",
  ah((req, res) => handleSslFailCancel(req, res, "fail")),
);
app.post(
  "/api/payments/ssl/cancel",
  ah((req, res) => handleSslFailCancel(req, res, "cancel")),
);

// ---------------------------------------------------------------- admin / staff
app.get(
  "/api/admin/summary",
  requireStaff,
  ah(async (req, res) => {
    await expireStaleBookings();
    const [stats, totalUsers, totalTrains] = await Promise.all([
      store.summaryStats(dhakaTodayStartIso()),
      store.countUsers(),
      store.countTrains(),
    ]);
    res.json({ summary: { ...stats, totalUsers, totalTrains } });
  }),
);

app.get(
  "/api/admin/bookings",
  requireStaff,
  ah(async (req, res) => {
    await expireStaleBookings();
    const page = Math.max(1, Number(req.query.page) || 1);
    const limit = Math.min(100, Math.max(1, Number(req.query.limit) || 10));
    const { bookings, total } = await store.listBookingsAdmin({
      search: req.query.search || "",
      status: req.query.status || "",
      page,
      limit,
    });
    res.json({
      bookings: bookings.map(publicBooking),
      total,
      page,
      pages: Math.max(1, Math.ceil(total / limit)),
    });
  }),
);

app.get(
  "/api/admin/trains",
  requireStaff,
  ah(async (req, res) => {
    res.json({ trains: await store.listTrains() });
  }),
);

function validateTrainPayload(body) {
  if (!body || !body.number || !body.name) return "ট্রেনের নম্বর ও নাম দিন।";
  if (!Array.isArray(body.stops) || body.stops.length < 2)
    return "ট্রেনের কমপক্ষে ২টি স্টপ থাকতে হবে।";
  for (const s of body.stops) {
    if (!s.stationId || typeof s.km !== "number")
      return "প্রতিটি স্টপে stationId ও km থাকতে হবে।";
  }
  if (!Array.isArray(body.classes) || body.classes.length === 0)
    return "কমপক্ষে একটি শ্রেণি (class) থাকতে হবে।";
  for (const c of body.classes) {
    if (
      !c.name ||
      typeof c.ratePerKm !== "number" ||
      typeof c.minFare !== "number" ||
      !Array.isArray(c.coaches) ||
      c.coaches.length === 0
    ) {
      return "প্রতিটি শ্রেণিতে name, ratePerKm, minFare ও coaches থাকতে হবে।";
    }
    for (const coach of c.coaches) {
      if (
        !coach.name ||
        typeof coach.seatCount !== "number" ||
        coach.seatCount < 1
      ) {
        return "প্রতিটি কোচে name ও seatCount থাকতে হবে।";
      }
    }
  }
  if (body.offDay && !WEEKDAYS.includes(body.offDay))
    return "offDay সঠিক বার (weekday) হতে হবে।";
  return null;
}
function trainFromPayload(body, id) {
  return {
    id,
    number: String(body.number),
    name: String(body.name),
    offDay: body.offDay || null,
    stops: body.stops.map((s) => ({
      stationId: s.stationId,
      arrival: s.arrival || null,
      departure: s.departure || null,
      km: s.km,
    })),
    classes: body.classes.map((c) => ({
      name: c.name,
      ratePerKm: c.ratePerKm,
      minFare: c.minFare,
      coaches: c.coaches.map((coach) => ({
        name: coach.name,
        seatCount: coach.seatCount,
      })),
    })),
  };
}

app.post(
  "/api/admin/trains",
  requireStaff,
  ah(async (req, res) => {
    const problem = validateTrainPayload(req.body);
    if (problem) return fail(res, 400, problem);
    let id = `${req.body.name}-${req.body.number}`
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-|-$/g, "");
    if (await store.getTrain(id)) id = `${id}-${uid().slice(0, 8)}`;
    const train = await store.createTrain(trainFromPayload(req.body, id));
    return res.status(201).json({ train });
  }),
);

app.put(
  "/api/admin/trains/:id",
  requireStaff,
  ah(async (req, res) => {
    const problem = validateTrainPayload(req.body);
    if (problem) return fail(res, 400, problem);
    const train = await store.updateTrain(
      req.params.id,
      trainFromPayload(req.body, req.params.id),
    );
    if (!train) return fail(res, 404, "ট্রেনটি পাওয়া যায়নি।");
    return res.json({ train });
  }),
);

app.delete(
  "/api/admin/trains/:id",
  requireStaff,
  ah(async (req, res) => {
    const deleted = await store.deleteTrain(req.params.id);
    if (!deleted) return fail(res, 404, "ট্রেনটি পাওয়া যায়নি।");
    return res.json({ ok: true });
  }),
);

app.get(
  "/api/admin/users",
  requireAdmin,
  ah(async (req, res) => {
    const users = await store.listUsers();
    res.json({
      users: users.map((u) => ({ ...publicUser(u), createdAt: u.createdAt })),
    });
  }),
);

app.patch(
  "/api/admin/users/:id/role",
  requireAdmin,
  ah(async (req, res) => {
    const { role } = req.body || {};
    if (!ROLES.includes(role))
      return fail(res, 400, "সঠিক role দিন (passenger/operator/admin)।");
    const user = await store.updateUserRole(req.params.id, role);
    if (!user) return fail(res, 404, "ব্যবহারকারী পাওয়া যায়নি।");
    return res.json({ user: publicUser(user) });
  }),
);

// ---------------------------------------------------------------- chat (Gemini / FAQ)
const FAQ = [
  {
    keys: [
      "কীভাবে বুক",
      "কিভাবে বুক",
      "টিকিট কাট",
      "বুকিং কর",
      "how to book",
      "book ticket",
      "booking",
    ],
    reply:
      'টিকিট বুক করতে: ১) হোম পেজে কোথা থেকে, কোথায় ও তারিখ বেছে ট্রেন খুঁজুন, ২) পছন্দের ট্রেনে "আসন বেছে নিন" চাপুন, ৩) শ্রেণি ও কোচ থেকে সর্বোচ্চ ৪টি আসন বেছে যাত্রীর নাম ও মোবাইল নম্বর দিন, ৪) ১০ মিনিটের মধ্যে পেমেন্ট সম্পন্ন করুন — পেমেন্ট হলেই বুকিং নিশ্চিত হবে এবং PNR পাবেন।',
  },
  {
    keys: [
      "পেমেন্ট",
      "বিকাশ",
      "নগদ",
      "কার্ড",
      "payment",
      "bkash",
      "nagad",
      "card",
      "pay",
    ],
    reply:
      "পেমেন্ট করা যায় বিকাশ, নগদ ও ব্যাংক কার্ডে (SSLCommerz নিরাপদ গেটওয়ের মাধ্যমে)। বুকিংয়ের পর ১০ মিনিটের মধ্যে পেমেন্ট না করলে আসন ছেড়ে দেওয়া হবে, তখন আবার বুক করতে হবে। প্রতি আসনে ২০ টাকা সার্ভিস চার্জ প্রযোজ্য।",
  },
  {
    keys: ["বাতিল", "ফেরত", "রিফান্ড", "cancel", "refund"],
    reply:
      'বুকিং বাতিল করতে "আমার বুকিং" পেজে গিয়ে বুকিংটির পাশে "বাতিল করুন" চাপুন। নিশ্চিত (পেমেন্ট করা) টিকিট যাত্রার আগে বাতিল করলে ভাড়া থেকে প্রযোজ্য চার্জ কেটে বাকি টাকা মূল পেমেন্ট মাধ্যমেই ফেরত দেওয়া হয়।',
  },
  {
    keys: [
      "শ্রেণি",
      "ক্লাস",
      "শোভন",
      "স্নিগ্ধা",
      "এসি",
      "class",
      "shovon",
      "snigdha",
      "ac seat",
      "ac berth",
    ],
    reply:
      "আমাদের ট্রেনে সাধারণত এই শ্রেণিগুলো থাকে: শোভন চেয়ার (সবচেয়ে সাশ্রয়ী), স্নিগ্ধা (আরামদায়ক এসি চেয়ার), এসি সিট এবং এসি বার্থ (শোয়ার ব্যবস্থা, রাতের ট্রেনে)। ভাড়া দূরত্ব অনুযায়ী হিসাব হয় — ট্রেন খুঁজলেই প্রতিটি শ্রেণির ভাড়া দেখতে পাবেন।",
  },
  {
    keys: ["আসন", "সিট", "seat", "coach", "কোচ"],
    reply:
      "ট্রেন বেছে নেওয়ার পর শ্রেণি ও কোচ অনুযায়ী আসনের ম্যাপ দেখতে পাবেন। সবুজ আসন খালি, লাল আসন বুক হয়ে গেছে। একবারে সর্বোচ্চ ৪টি আসন বেছে নেওয়া যায়। আসন বেছে বুক করলে ১০ মিনিটের জন্য আসনটি আপনার জন্য রাখা হবে — এর মধ্যে পেমেন্ট শেষ করুন।",
  },
  {
    keys: [
      "অ্যাকাউন্ট",
      "রেজিস্টার",
      "লগইন",
      "পাসওয়ার্ড",
      "account",
      "register",
      "login",
      "sign up",
    ],
    reply:
      'অ্যাকাউন্ট খুলতে নাম, ১১ ডিজিটের মোবাইল নম্বর, ইমেইল ও পাসওয়ার্ড দিয়ে রেজিস্টার করুন। এরপর ইমেইল ও পাসওয়ার্ড দিয়ে লগইন করে টিকিট বুক করতে পারবেন এবং "আমার বুকিং" পেজে সব বুকিং দেখতে পাবেন।',
  },
  {
    keys: ["ভাড়া", "দাম", "কত টাকা", "fare", "price", "cost"],
    reply:
      "ভাড়া নির্ভর করে দূরত্ব ও শ্রেণির ওপর। হোম পেজে রুট ও তারিখ দিয়ে ট্রেন খুঁজলেই প্রতিটি শ্রেণির সঠিক ভাড়া দেখতে পাবেন। প্রতি আসনে অতিরিক্ত ২০ টাকা সার্ভিস চার্জ যোগ হয়।",
  },
  {
    keys: ["pnr", "পিএনআর"],
    reply:
      'PNR হলো আপনার বুকিংয়ের ৮ অক্ষরের রেফারেন্স নম্বর, পেমেন্ট সম্পন্ন হলে বুকিংয়ের বিবরণে ও "আমার বুকিং" পেজে এটি দেখতে পাবেন। যাত্রার সময় PNR ও মোবাইল নম্বর সঙ্গে রাখুন।',
  },
];
function faqReply(message) {
  const text = String(message).toLowerCase();
  for (const item of FAQ) {
    if (item.keys.some((k) => text.includes(k))) return item.reply;
  }
  return 'ধন্যবাদ! আমি E-Railway-এর সহায়ক। টিকিট বুকিং, পেমেন্ট (বিকাশ/নগদ/কার্ড), আসন বাছাই, শ্রেণি ও ভাড়া, বুকিং বাতিল/রিফান্ড বা অ্যাকাউন্ট নিয়ে প্রশ্ন করুন — আমি সাহায্য করছি। যেমন: "কীভাবে টিকিট বুক করব?"';
}

app.post(
  "/api/chat",
  ah(async (req, res) => {
    const { message } = req.body || {};
    if (!message || !String(message).trim())
      return fail(res, 400, "আপনার প্রশ্নটি লিখুন।");
    if (process.env.GEMINI_API_KEY) {
      try {
        const { GoogleGenAI } = await import("@google/genai");
        const ai = new GoogleGenAI({ apiKey: process.env.GEMINI_API_KEY });
        const response = await ai.models.generateContent({
          model: process.env.GEMINI_AI_MODEL || "gemini-2.5-flash",
          contents: String(message),
          config: {
            systemInstruction: [
              "তুমি E-Railway-এর কাস্টমার সাপোর্ট সহায়ক — বাংলাদেশ রেলওয়ের অনলাইন টিকিট বুকিং ওয়েবসাইট।",
              "সবসময় বাংলায়, সংক্ষেপে ও বন্ধুসুলভভাবে উত্তর দাও।",
              "তুমি শুধু তথ্য ও নির্দেশনা দিতে পারো: টিকিট বুকিংয়ের ধাপ, পেমেন্ট (বিকাশ/নগদ/কার্ড, SSLCommerz),",
              "আসন বাছাই (সর্বোচ্চ ৪টি, ১০ মিনিটের হোল্ড), শ্রেণি (শোভন চেয়ার, স্নিগ্ধা, এসি সিট, এসি বার্থ),",
              "ভাড়া, বুকিং বাতিল/রিফান্ড ও অ্যাকাউন্ট সংক্রান্ত সাহায্য।",
              "তুমি নিজে কোনো বুকিং তৈরি, পরিবর্তন বা বাতিল করতে পারো না — প্রয়োজনে ব্যবহারকারীকে ওয়েবসাইটের",
              "সংশ্লিষ্ট পেজে (ট্রেন খোঁজা, আমার বুকিং) যেতে বলো। নির্দিষ্ট ট্রেনের সময় বা ভাড়া নিশ্চিতভাবে না জানলে",
              "বানিয়ে বলো না; ওয়েবসাইটে খুঁজে দেখতে বলো।",
            ].join(" "),
          },
        });
        const reply = (
          response && response.text ? String(response.text) : ""
        ).trim();
        if (reply) return res.json({ reply, source: "gemini" });
      } catch (err) {
        console.error(
          "[E-Railway] Gemini chat failed, using FAQ fallback:",
          err.message,
        );
      }
    }
    return res.json({ reply: faqReply(message), source: "faq" });
  }),
);

// ---------------------------------------------------------------- errors & start
app.use("/api", (req, res) =>
  fail(res, 404, "এই ঠিকানায় কিছু পাওয়া যায়নি।"),
);
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  console.error("[E-Railway] Error:", err);
  if (err && err.type === "entity.parse.failed")
    return fail(res, 400, "ভুল তথ্য পাঠানো হয়েছে।");
  return fail(res, 500, "সার্ভারে সমস্যা হয়েছে। আবার চেষ্টা করুন।");
});

async function start() {
  if (process.env.MONGODB_URI) {
    store = new MongoStore(process.env.MONGODB_URI);
    await store.init();
    console.log("[E-Railway] Connected to MongoDB.");
  } else {
    store = new MemoryStore();
    console.log(
      "[E-Railway] Demo mode (in-memory) — MONGODB_URI is not set, data will reset on restart.",
    );
  }
  const timer = setInterval(() => {
    expireStaleBookings().catch((err) =>
      console.error("[E-Railway] Expiry sweep failed:", err.message),
    );
  }, 60 * 1000);
  timer.unref();
  app.listen(PORT, () => {
    console.log(
      `[E-Railway] Server running on http://localhost:${PORT} (mode: ${store.mode})`,
    );
  });
}
start().catch((err) => {
  console.error("[E-Railway] Failed to start:", err.message);
  process.exit(1);
});
