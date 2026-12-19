// SkyMonitor — GitHub Actions notification runner
// Reads subscribers from Cloudflare D1 via REST API, sends Web Push notifications
// for NWS, Environment Canada, MeteoAlarm, and a broad international fallback.
// Runs every minute via cron-job.org; WPC MPDs are checked on every Actions run
// and SkyMonitor Custom Alerts are checked once every five Actions runs.
//
// Only one notification run happens at a time: this script and the Cloudflare
// Worker's every-minute job share a lock in D1 (table notification_run_lock,
// created automatically), so their runs can never overlap.
//
// Required GitHub Actions secrets:
//   CF_API_TOKEN       — Cloudflare API token with D1:Edit permission
//   CF_ACCOUNT_ID      — Cloudflare account ID (dash.cloudflare.com → right sidebar)
//   CF_D1_DATABASE_ID  — D1 database ID (Workers & Pages → D1 → your DB → copy ID)
//   VAPID_PUBLIC_KEY
//   VAPID_PRIVATE_KEY
//   VAPID_EMAIL        — e.g. mailto:you@example.com

import { webcrypto } from "crypto";
const { subtle } = webcrypto;

const CF_API_TOKEN      = process.env.CF_API_TOKEN;
const CF_ACCOUNT_ID     = process.env.CF_ACCOUNT_ID;
const CF_D1_DATABASE_ID = process.env.CF_D1_DATABASE_ID;
const VAPID_PUB         = process.env.VAPID_PUBLIC_KEY;
const VAPID_PRIV        = process.env.VAPID_PRIVATE_KEY;
const VAPID_EMAIL       = process.env.VAPID_EMAIL || "mailto:admin@skymonitor.app";

for (const [k, v] of Object.entries({ CF_API_TOKEN, CF_ACCOUNT_ID, CF_D1_DATABASE_ID, VAPID_PUBLIC_KEY: VAPID_PUB, VAPID_PRIVATE_KEY: VAPID_PRIV })) {
  if (!v) { console.error(`[SkyMonitor] Missing required secret: ${k}`); process.exit(1); }
}

// ── Cloudflare D1 REST API ────────────────────────────────────
// Uses the same ?-style positional parameters as D1 in Workers.

const D1_URL = `https://api.cloudflare.com/client/v4/accounts/${CF_ACCOUNT_ID}/d1/database/${CF_D1_DATABASE_ID}/query`;
// GitHub Actions must use the direct Worker hostname. The custom API domain
// is protected by Cloudflare Bot Fight Mode and can challenge server requests.
const SKYMONITOR_WORKER_URL = "https://skymonitor-apis.skymonitor-account.workers.dev";
const WPC_MPD_INDEX_URL = "https://www.wpc.ncep.noaa.gov/metwatch/metwatch_mpd.php";
const WPC_MPD_BASE_URL  = "https://www.wpc.ncep.noaa.gov/metwatch";
const WPC_USER_AGENT    = "SkyMonitor-GitHubActions/1.1 (+https://skymonitor.app)";
const RUN_CUSTOM_ALERTS = new Date().getUTCMinutes() % 5 === 0;

// The MPD catalog is shared by all subscribers during this Actions run.
// This avoids repeating the same WPC index/page requests once per subscriber.
let wpcMpdCatalogPromise = null;
// The active custom-alert feed is shared by all subscribers during the
// five-minute Actions run. Use the workers.dev hostname because GitHub
// Actions can be challenged on the api.skymonitor.app custom domain.
let customAlertsPromise = null;

async function d1Query(sql, params = []) {
  const res = await fetch(D1_URL, {
    method: "POST",
    headers: {
      "Authorization": `Bearer ${CF_API_TOKEN}`,
      "Content-Type":  "application/json",
    },
    body: JSON.stringify({ sql, params }),
  });
  const data = await res.json();
  if (!data.success) {
    throw new Error("D1 query failed: " + JSON.stringify(data.errors));
  }
  return data.result[0]; // { results: [...], success: true, meta: { changes, ... } }
}

// ── Shared notification memory ────────────────────────────────
// This block is kept word-for-word identical in worker.js and notify.mjs so
// the Cloudflare job and the GitHub job read and write the same records.

const KNOWN_ALERT_FALLBACK_SECONDS = 86400 * 7;
const KNOWN_ALERT_LIMIT = 500;
const DISCUSSION_MEMORY_SECONDS = 86400;
const DISCUSSION_REFRESH_SECONDS = 3600;
const NWS_ALERT_ID_PREFIX = /^https?:\/\/api\.weather\.gov\/alerts\//i;
const NOTIFICATION_LOCK_NAME = "push-notifications";
const NOTIFICATION_LOCK_TABLE_SQL =
  "CREATE TABLE IF NOT EXISTS notification_run_lock (" +
  "name TEXT PRIMARY KEY, holder TEXT NOT NULL, expires_at INTEGER NOT NULL)";
// Takes the lock only when nobody holds it or the holder's time has run out.
const NOTIFICATION_LOCK_ACQUIRE_SQL =
  "INSERT INTO notification_run_lock (name, holder, expires_at) VALUES (?1, ?2, ?3) " +
  "ON CONFLICT(name) DO UPDATE SET holder = excluded.holder, expires_at = excluded.expires_at " +
  "WHERE notification_run_lock.expires_at <= ?4";
const NOTIFICATION_LOCK_RELEASE_SQL =
  "DELETE FROM notification_run_lock WHERE name = ?1 AND holder = ?2";

// The NWS feed names an alert by URL in `id` but by bare identifier in
// `references`. Compare both in the bare form.
function normalizeNwsAlertId(value) {
  return String(value ?? "").trim().replace(NWS_ALERT_ID_PREFIX, "");
}

// Every name an NWS alert can be remembered under: its own ID and the IDs of
// the earlier messages it updates or replaces.
function nwsAlertKeys(alert) {
  const properties = alert?.properties || {};
  const keys = [alert?.id, properties.id];
  for (const reference of properties.references || []) {
    keys.push(reference?.["@id"], reference?.identifier);
  }
  return [...new Set(keys.filter(Boolean).map(normalizeNwsAlertId).filter(Boolean))];
}

function knownAlertIdIsCustom(id) {
  return String(id).startsWith("ca:");
}

// known_alert_ids entries are "ID|EXPIRY_UNIX", or a bare "ID".
//   • SkyMonitor custom alerts ("ca:") are remembered permanently under their
//     parent alert, so a new revision can never notify again.
//   • Everything else is remembered until it expires. Old bare entries get
//     the fallback lifetime so they clean themselves up.
function parseKnownAlertEntries(rawList, nowSec) {
  const byId = new Map();
  for (const raw of Array.isArray(rawList) ? rawList : []) {
    const text = String(raw ?? "");
    if (!text) continue;
    const pipe = text.lastIndexOf("|");
    const hasExpiry = pipe > 0 && /^\d+$/.test(text.slice(pipe + 1));
    let id = hasExpiry ? text.slice(0, pipe) : text;
    let exp;
    if (knownAlertIdIsCustom(id)) {
      id = id.replace(/-R\d+$/i, "");
      exp = Infinity;
    } else {
      exp = hasExpiry
        ? parseInt(text.slice(pipe + 1), 10)
        : nowSec + KNOWN_ALERT_FALLBACK_SECONDS;
      if (!(exp > nowSec)) continue;
    }
    const existing = byId.get(id);
    if (existing) existing.exp = Math.max(existing.exp, exp);
    else byId.set(id, { id, exp });
  }
  return [...byId.values()];
}

function serializeKnownAlertEntries(entries) {
  const byId = new Map();
  for (const entry of entries) {
    const existing = byId.get(entry.id);
    if (existing) existing.exp = Math.max(existing.exp, entry.exp);
    else byId.set(entry.id, { id: entry.id, exp: entry.exp });
  }
  const all = [...byId.values()];
  return [
    ...all.filter(entry => !knownAlertIdIsCustom(entry.id))
      .slice(-KNOWN_ALERT_LIMIT)
      .map(entry => `${entry.id}|${entry.exp}`),
    ...all.filter(entry => knownAlertIdIsCustom(entry.id)).map(entry => entry.id),
  ];
}

function knownAlertExpiry(expires, nowSec) {
  const ms = expires ? new Date(expires).getTime() : NaN;
  const sec = Math.floor(ms / 1000);
  return Number.isFinite(sec) && sec > nowSec
    ? sec
    : nowSec + KNOWN_ALERT_FALLBACK_SECONDS;
}

// last_spc_md / last_wpc_mpd hold "NUMBER:LAST_SEEN_UNIX,…". A discussion
// number is remembered for a day after it was last seen, so one that drops
// out of the feed for a moment, or shares the area with another discussion,
// cannot notify twice. Old bare numbers are read as seen just now.
function parseDiscussionMemory(value, nowSec) {
  const memory = new Map();
  for (const part of String(value ?? "").split(",")) {
    const [rawNumber, rawSeen] = part.trim().split(":");
    const number = String(rawNumber || "").replace(/[^0-9]/g, "");
    if (!number) continue;
    const seen = parseInt(rawSeen, 10) || nowSec;
    if (nowSec - seen >= DISCUSSION_MEMORY_SECONDS) continue;
    memory.set(number, Math.max(seen, memory.get(number) || 0));
  }
  return memory;
}

function serializeDiscussionMemory(memory) {
  return memory.size > 0
    ? [...memory].map(([number, seen]) => `${number}:${seen}`).join(",")
    : null;
}

// Returns the discussion numbers that have not been notified yet. Numbers
// already remembered have their last-seen time moved forward (at most once
// an hour, to avoid a database write on every run).
function newDiscussionNumbers(memory, currentNumbers, nowSec) {
  const fresh = [];
  for (const number of new Set(currentNumbers)) {
    if (!memory.has(number)) fresh.push(number);
    else if (nowSec - memory.get(number) >= DISCUSSION_REFRESH_SECONDS) memory.set(number, nowSec);
  }
  return fresh;
}

function discussionNumber(value) {
  return String(value ?? "").replace(/[^0-9]/g, "");
}

// Environment Canada re-uses one feature_id per forecast area, so the area
// alone cannot identify an alert: a second, different alert for the same
// area needs its own ID. The bulletin ID changes on every update, so it is
// not used either.
function environmentCanadaPushIds(feature, index) {
  const p = feature?.properties || {};
  const clean = value => String(value ?? "").trim().replace(/[^a-zA-Z0-9_-]/g, "_");
  const area = clean(p.feature_id || feature?.id || `environment-canada-${index}`);
  const kind = [p.alert_code, p.alert_type].map(clean).filter(Boolean).join("_") ||
    clean(p.alert_name_en || p.alert_short_name_en || p.event_type_en || "");
  return {
    id: kind ? `ec:${area}:${kind}` : `ec:${area}`,
    legacyId: `ec:${area}`,
  };
}
// ── End of shared notification memory ─────────────────────────

// ── Run lock ──────────────────────────────────────────────────
// Longer than the workflow's 4-minute timeout, so a run that is killed
// cannot hold the lock for long, and a run that is alive never loses it.
const RUN_LOCK_SECONDS = 300;
const RUN_LOCK_HOLDER = `github:${process.env.GITHUB_RUN_ID || "local"}:${webcrypto.randomUUID()}`;

async function acquireRunLock() {
  const nowSec = Math.floor(Date.now() / 1000);
  await d1Query(NOTIFICATION_LOCK_TABLE_SQL);
  const result = await d1Query(
    NOTIFICATION_LOCK_ACQUIRE_SQL,
    [NOTIFICATION_LOCK_NAME, RUN_LOCK_HOLDER, nowSec + RUN_LOCK_SECONDS, nowSec],
  );
  return (result?.meta?.changes || 0) > 0;
}

async function releaseRunLock() {
  try {
    await d1Query(NOTIFICATION_LOCK_RELEASE_SQL, [NOTIFICATION_LOCK_NAME, RUN_LOCK_HOLDER]);
  } catch (err) {
    console.warn(`[SkyMonitor] Could not release the run lock: ${err.message}`);
  }
}

// ── Web Push crypto helpers (RFC 8291 / aes128gcm) ─────────────
// Node.js port of the original Cloudflare Worker crypto.

function b64UrlToBytes(s) {
  const clean   = (s || "").trim().replace(/\s+/g, "");
  const padding = "=".repeat((4 - (clean.length % 4)) % 4);
  const b64     = (clean + padding).replace(/-/g, "+").replace(/_/g, "/");
  // new Uint8Array(...) copies bytes into its own ArrayBuffer so .buffer is pool-safe in Node.js
  return new Uint8Array(Buffer.from(b64, "base64"));
}

function bytesToB64Url(bytes) {
  return Buffer.from(bytes).toString("base64")
    .replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

// Return a correctly-sliced ArrayBuffer from any Buffer/Uint8Array (Node.js pool-safe)
function toAB(buf) {
  return buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
}

async function hkdf(salt, ikm, info, length) {
  const key  = await subtle.importKey("raw", toAB(ikm), "HKDF", false, ["deriveBits"]);
  const bits = await subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: toAB(salt), info: toAB(info) }, key, length * 8
  );
  return Buffer.from(bits);
}

async function importVapidKeys(publicKeyB64, privateKeyB64) {
  const pubBytes = b64UrlToBytes(publicKeyB64);
  // Normalise to strict base64url (no padding, - and _ not + and /)
  const dNorm = (privateKeyB64 || "").trim().replace(/\s+/g, "").replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
  console.log(`[SkyMonitor] VAPID private key length after normalise: ${dNorm.length} chars (expect 43)`);
  // Derive x/y directly from the public key bytes (uncompressed point: 0x04 || x || y)
  const x = bytesToB64Url(pubBytes.slice(1, 33));
  const y = bytesToB64Url(pubBytes.slice(33, 65));
  // Import as ECDSA signing key — identical to the Cloudflare Worker approach.
  // Node.js validates d ↔ (x,y) during import; a mismatch throws DataError here.
  const privateKey = await subtle.importKey(
    "jwk",
    { kty: "EC", crv: "P-256", d: dNorm, x, y },
    { name: "ECDSA", namedCurve: "P-256" },
    false, ["sign"]
  );
  return { privateKey, publicKeyBytes: pubBytes };
}

async function buildPushRequest(subscription, payload, vapid, contactEmail) {
  const enc        = new TextEncoder();
  const uaPublic   = b64UrlToBytes(subscription.keys.p256dh);
  const authSecret = b64UrlToBytes(subscription.keys.auth);
  const salt       = Buffer.from(webcrypto.getRandomValues(new Uint8Array(16)));

  const ephemKP  = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const asPublic = Buffer.from(await subtle.exportKey("raw", ephemKP.publicKey));

  const uaKey      = await subtle.importKey("raw", toAB(uaPublic), { name: "ECDH", namedCurve: "P-256" }, false, []);
  const ecdhShared = Buffer.from(await subtle.deriveBits({ name: "ECDH", public: uaKey }, ephemKP.privateKey, 256));

  const keyInfo = Buffer.concat([Buffer.from(enc.encode("WebPush: info\x00")), uaPublic, asPublic]);
  const ikm     = await hkdf(authSecret, ecdhShared, new Uint8Array(keyInfo), 32);
  const cek     = await hkdf(salt, ikm, new Uint8Array(enc.encode("Content-Encoding: aes128gcm\x00")), 16);
  const nonce   = await hkdf(salt, ikm, new Uint8Array(enc.encode("Content-Encoding: nonce\x00")), 12);

  const cekKey    = await subtle.importKey("raw", toAB(cek), "AES-GCM", false, ["encrypt"]);
  const plaintext = new Uint8Array([...enc.encode(payload), 0x02]);
  const encrypted = Buffer.from(await subtle.encrypt(
    { name: "AES-GCM", iv: toAB(nonce), tagLength: 128 }, cekKey, toAB(plaintext)
  ));

  const record = Buffer.alloc(16 + 4 + 1 + 65 + encrypted.length);
  salt.copy(record, 0);
  record.writeUInt32BE(4096, 16);
  record[20] = 65;
  asPublic.copy(record, 21);
  encrypted.copy(record, 86);

  const audience = new URL(subscription.endpoint).origin;
  const exp      = Math.floor(Date.now() / 1000) + 86400;
  const jwtHead  = bytesToB64Url(Buffer.from(enc.encode(JSON.stringify({ typ: "JWT", alg: "ES256" }))));
  const jwtBody  = bytesToB64Url(Buffer.from(enc.encode(JSON.stringify({ aud: audience, exp, sub: contactEmail }))));
  // Sign with webcrypto subtle — identical to the Cloudflare Worker which is known to work.
  const sig = Buffer.from(await subtle.sign(
    { name: "ECDSA", hash: "SHA-256" }, vapid.privateKey,
    enc.encode(`${jwtHead}.${jwtBody}`)
  ));
  console.log(`[SkyMonitor] jwt sig bytes: ${sig.length} (expect 64)`);
  const jwt      = `${jwtHead}.${jwtBody}.${bytesToB64Url(sig)}`;
  const vapidPub = bytesToB64Url(vapid.publicKeyBytes);

  // Decode the JWT body (base64url → JSON) — these are NOT secrets, just plain JSON
  try {
    const pad = s => s + "=".repeat((4 - s.length % 4) % 4);
    const claims = JSON.parse(Buffer.from(pad(jwtBody), "base64").toString());
    const subOk  = (claims.sub || "").startsWith("mailto:") || (claims.sub || "").startsWith("https://");
    const expSec = claims.exp - Math.floor(Date.now() / 1000);
    console.log(`[SkyMonitor] JWT claims — aud="${claims.aud}" sub_valid=${subOk} sub_prefix="${(claims.sub||"").slice(0,8)}" exp_in=${expSec}s`);
  } catch (e) { console.warn("[SkyMonitor] JWT claims decode failed:", e.message); }

  // Log first byte of public key (must be 0x04 for uncompressed P-256) and byte length
  const pkByte0 = vapid.publicKeyBytes[0];
  console.log(`[SkyMonitor] pubkey byte[0]=0x${pkByte0.toString(16).padStart(2,"0")} (expect 0x04), length=${vapid.publicKeyBytes.length} bytes (expect 65)`);
  console.log(`[SkyMonitor] push aud="${audience}" k="${vapidPub}" (full key, ${vapidPub.length} chars)`);

  return {
    url:  subscription.endpoint,
    init: {
      method:  "POST",
      headers: {
        "Content-Type":     "application/octet-stream",
        "Content-Encoding": "aes128gcm",
        "Authorization":    `vapid t=${jwt},k=${vapidPub}`,
        "TTL":              "86400",
        "Urgency":          "high",
      },
      body:   record,
      signal: AbortSignal.timeout(20000),
    },
  };
}

// ── Dead-subscription detector ────────────────────────────────
// A push response can end a subscription in two different ways:
//   • gone         — 410 / 404: the browser unsubscribed or the endpoint no
//                    longer exists. Always safe to delete.
//   • key mismatch — 403 BadJwtToken / ExpiredJwtToken / InvalidJwt, or
//                    400 VapidPkHashMismatch: the push service rejected the
//                    VAPID key. That is the subscription's fault ONLY if the
//                    key itself is good; if the key is wrong, every single
//                    subscriber answers this way. So these are deleted only
//                    after the same push service accepted a push signed with
//                    the current key during this run.

function isGoneSubscription(status) {
  return status === 410 || status === 404;
}

function isKeyMismatch(status, bodyText) {
  const lc = (bodyText || "").toLowerCase();
  if (status === 400) return lc.includes("vapidpkhashmismatch");
  if (status === 403) {
    return lc.includes("badjwttoken") || lc.includes("expiredjwttoken") || lc.includes("invalidjwt");
  }
  return false;
}

function pushServiceOf(endpoint) {
  try { return new URL(endpoint).origin; } catch { return "unknown"; }
}

const provenPushServices = new Set();          // services that accepted the current key this run
const keyMismatchSubscriptions = new Map();    // endpoint → { service, label }

// Sends one push. Returns:
//   "sent"     — accepted by the push service
//   "gone"     — subscription deleted (410 / 404)
//   "mismatch" — key rejected; kept for now, see removeProvenKeyMismatches()
//   "failed"   — anything else; the caller retries on the next run
async function sendPush(row, subscription, payload, label) {
  const service = pushServiceOf(row.endpoint);
  try {
    const req     = await buildPushRequest(subscription, payload, vapid, VAPID_EMAIL);
    const res     = await fetch(req.url, req.init);
    const rawBody = res.ok ? "" : await res.text().catch(() => "");
    console.log(`[SkyMonitor] push "${label}" → HTTP ${res.status}${rawBody ? ` — ${rawBody.slice(0, 300)}` : ""}`);
    if (res.ok || res.status === 201) {
      provenPushServices.add(service);
      return "sent";
    }
    if (isGoneSubscription(res.status)) {
      await d1Query("DELETE FROM push_subscriptions WHERE endpoint = ?", [row.endpoint]);
      return "gone";
    }
    if (isKeyMismatch(res.status, rawBody)) {
      keyMismatchSubscriptions.set(row.endpoint, { service, label: `Subscriber #${row.id}` });
      console.warn(`[SkyMonitor] ⚠️  ${service} rejected the VAPID key for Subscriber #${row.id}. Not deleting unless the key is proven good with ${service} in this run.`);
      return "mismatch";
    }
  } catch (err) {
    console.warn(`[SkyMonitor] push error: ${err.message}`);
  }
  return "failed";
}

// Called once at the end of the run.
async function removeProvenKeyMismatches() {
  for (const [endpoint, { service, label }] of keyMismatchSubscriptions) {
    if (provenPushServices.has(service)) {
      console.warn(`[SkyMonitor] ${label}: registered with a different VAPID key (the current key works with ${service}). Deleting; the user must re-subscribe.`);
      try {
        await d1Query("DELETE FROM push_subscriptions WHERE endpoint = ?", [endpoint]);
      } catch (err) {
        console.warn(`[SkyMonitor] Could not delete ${label}: ${err.message}`);
      }
    } else {
      console.warn(`[SkyMonitor] ${label}: key rejected by ${service}, but no push to ${service} succeeded in this run, so the key itself may be wrong. Subscription kept.`);
    }
  }
}

const METEOALARM_NOTIFICATION_COUNTRIES = new Set([
  "AL", "AD", "AT", "BA", "BE", "BG", "CH", "CY", "CZ", "DE", "DK",
  "EE", "ES", "FI", "FR", "GB", "GR", "HR", "HU", "IE", "IS", "IT",
  "LI", "LT", "LU", "LV", "MC", "MD", "ME", "MK", "MT", "NL", "NO",
  "PL", "PT", "RO", "RS", "SE", "SI", "SK", "SM", "TR", "UA", "VA", "XK",
]);

const IMPORTANT_ALERT_TYPES = [
  "tornado warning", "tornado watch",
  "severe thunderstorm warning", "severe thunderstorm watch",
  "flash flood warning", "flash flood emergency", "flash flood watch",
  "extreme wind", "hurricane warning", "storm surge warning",
  "blizzard warning", "snow squall warning", "ice storm warning",
  "winter storm warning", "tsunami warning", "dust storm warning",
];

function parsePushPreferences(value) {
  if (!value) return {};
  if (typeof value === "object") return value;
  try { return JSON.parse(value) || {}; } catch { return {}; }
}

function pushGpsCoordinates(prefs) {
  const lat = Number(prefs.gpsLat), lon = Number(prefs.gpsLon);
  return Number.isFinite(lat) && Number.isFinite(lon) ? { lat, lon } : null;
}

function gpsIsOutsideUS(prefs) {
  const country = String(prefs.gpsCountryCode || "").trim().toUpperCase();
  if (country) return country !== "US";
  const gps = pushGpsCoordinates(prefs);
  if (!gps) return false;
  const alaska = gps.lat >= 51.2 && gps.lat <= 71.6 &&
    gps.lon >= -170.5 && gps.lon <= -129.5;
  const hawaii = gps.lat >= 18.7 && gps.lat <= 22.4 &&
    gps.lon >= -160.5 && gps.lon <= -154.5;
  if (alaska || hawaii) return false;
  return gps.lat < 24.3 || gps.lat > 49.5 ||
    gps.lon < -125 || gps.lon > -66.5;
}

function gpsCoversMeteoAlarm(prefs) {
  const country = String(prefs.gpsCountryCode || "").trim().toUpperCase();
  if (METEOALARM_NOTIFICATION_COUNTRIES.has(country)) return true;
  const gps = pushGpsCoordinates(prefs);
  return !!gps && gps.lat >= 34 && gps.lat <= 72 &&
    gps.lon >= -25 && gps.lon <= 45;
}

function pushProductCoordinates(row, prefs) {
  const gps = pushGpsCoordinates(prefs);
  return gps && !gpsIsOutsideUS(prefs) ? gps : { lat: row.lat, lon: row.lon };
}

function pushPointInRing(lon, lat, ring) {
  let inside = false;
  for (let i = 0, j = ring.length - 1; i < ring.length; j = i++) {
    const xi = Number(ring[i]?.[0]), yi = Number(ring[i]?.[1]);
    const xj = Number(ring[j]?.[0]), yj = Number(ring[j]?.[1]);
    if (![xi, yi, xj, yj].every(Number.isFinite)) continue;
    if (((yi > lat) !== (yj > lat)) &&
        lon < ((xj - xi) * (lat - yi)) / ((yj - yi) || 1e-12) + xi) {
      inside = !inside;
    }
  }
  return inside;
}

function pushPointInGeoJson(lon, lat, geometry) {
  if (!geometry) return false;
  if (geometry.type === "Feature") return pushPointInGeoJson(lon, lat, geometry.geometry);
  if (geometry.type === "Polygon") {
    const rings = geometry.coordinates || [];
    return rings.length > 0 &&
      pushPointInRing(lon, lat, rings[0]) &&
      rings.slice(1).every(ring => !pushPointInRing(lon, lat, ring));
  }
  if (geometry.type === "MultiPolygon") {
    return (geometry.coordinates || []).some(polygon =>
      pushPointInGeoJson(lon, lat, { type: "Polygon", coordinates: polygon }));
  }
  if (geometry.type === "GeometryCollection") {
    return (geometry.geometries || []).some(item =>
      pushPointInGeoJson(lon, lat, item));
  }
  return false;
}

async function fetchEnvironmentCanadaPushAlerts(lat, lon) {
  const pad = 0.35;
  const bbox = [lon - pad, lat - pad, lon + pad, lat + pad].join(",");
  const url = `https://api.weather.gc.ca/collections/weather-alerts/items?f=json&lang=en-CA&limit=100&bbox=${encodeURIComponent(bbox)}`;
  try {
    const res = await fetch(url, {
      headers: { Accept: "application/geo+json, application/json" },
      signal: AbortSignal.timeout(12000),
    });
    if (!res.ok) return [];
    const payload = await res.json();
    const now = Date.now();
    return (payload.features || []).filter(feature => {
      const p = feature?.properties || {};
      const status = String(p.status_en || "").toLowerCase();
      const expires = Date.parse(p.event_end_datetime || p.expiration_datetime || "");
      return (!status || ["issued", "updated", "continued"].includes(status)) &&
        (!expires || expires > now) &&
        pushPointInGeoJson(lon, lat, feature.geometry);
    }).map((feature, index) => {
      const p = feature.properties || {};
      const rawEvent = p.alert_name_en || p.alert_short_name_en ||
        p.event_type_en || p.event_type || p.alert_event_en ||
        p.alert_event || "Weather alert";
      const event = String(rawEvent)
        .replace(/\s*\(\s*(warning|watch|advisory|statement|alert)\s*\)\s*$/i, " $1")
        .replace(/\s+/g, " ").trim();
      const { id, legacyId } = environmentCanadaPushIds(feature, index);
      return {
        provider: "environment-canada",
        id,
        legacyId,
        properties: {
          event,
          headline: p.alert_name_en || p.alert_short_name_en || event,
          description: p.alert_text_en || p.alert_text || "",
          expires: p.event_end_datetime || p.expiration_datetime || "",
          messageType: "Alert",
          status: "Actual",
        },
      };
    });
  } catch {
    return [];
  }
}

async function fetchMeteoAlarmPushAlerts(lat, lon) {
  const url = `${SKYMONITOR_WORKER_URL}/api/weather/meteoalarm?lat=${encodeURIComponent(lat)}&lon=${encodeURIComponent(lon)}`;
  try {
    const res = await fetch(url, {
      headers: {
        Accept: "application/json",
        "User-Agent": "SkyMonitor-GitHubActions/1.1",
      },
      signal: AbortSignal.timeout(20000),
    });
    if (!res.ok) return [];
    const payload = await res.json();
    return (payload.alerts || []).map((alert, index) => ({
      provider: "meteoalarm",
      id: `ma:${String(alert.id || `meteoalarm-${index}`).replace(/[^a-zA-Z0-9_-]/g, "_")}`,
      properties: {
        event: alert.event || alert.title || "European weather alert",
        headline: alert.title || alert.event || "European weather alert",
        description: alert.description || "",
        instruction: alert.instruction || "",
        expires: alert.expires || "",
        severity: alert.severity || alert.awarenessLevel || "",
        awarenessLevel: alert.awarenessLevel || "",
        messageType: "Alert",
        status: "Actual",
      },
    }));
  } catch {
    return [];
  }
}

async function fetchPiratePushAlerts(lat, lon) {
  const url = `${SKYMONITOR_WORKER_URL}/api/weather/pirate-alerts?lat=${encodeURIComponent(lat)}&lon=${encodeURIComponent(lon)}`;
  try {
    const res = await fetch(url, {
      headers: {
        Accept: "application/json",
        "User-Agent": "SkyMonitor-GitHubActions/1.1",
      },
      signal: AbortSignal.timeout(12000),
    });
    if (!res.ok) return [];
    const payload = await res.json();
    return (payload.alerts || []).map((alert, index) => ({
      provider: "pirate",
      id: `pw:${String(alert.id || `pirate-${index}`).replace(/[^a-zA-Z0-9_-]/g, "_")}`,
      properties: {
        event: alert.event || alert.title || "Weather alert",
        headline: alert.title || alert.event || "Weather alert",
        description: alert.description || alert.headline || "",
        expires: Number.isFinite(Number(alert.expires))
          ? new Date(Number(alert.expires) * 1000).toISOString()
          : String(alert.expires || ""),
        messageType: "Alert",
        status: "Actual",
      },
    }));
  } catch {
    return [];
  }
}

function customAlertValue(properties, keys, fallback = "") {
  for (const key of keys) {
    const value = properties?.[key];
    if (value !== null && value !== undefined && String(value).trim() !== "") {
      return String(value).trim();
    }
  }
  return fallback;
}

function customAlertId(feature) {
  const properties = feature?.properties || {};
  // Revisions are deliberately ignored. The parent alert_id is the
  // notification identity, so R1/R2/R3 of one alert can never notify again.
  const parentId = customAlertValue(properties, [
    "alert_id", "alertId", "alertID", "parent_alert_id", "parentAlertId",
  ]);
  const revisionId = customAlertValue(properties, [
    "revision_id", "revisionId", "revisionID",
  ]);
  const raw = parentId || revisionId || feature?.id;
  if (!raw) return null;
  const stableId = String(raw).replace(/-R\d+$/i, "");
  return `ca:${stableId.replace(/[^a-zA-Z0-9_-]/g, "_")}`;
}

function customAlertIsActive(feature, now = Date.now()) {
  const properties = feature?.properties || {};
  const active = customAlertValue(properties, ["active", "is_active", "isActive"]).toLowerCase();
  if (["0", "false", "no", "inactive"].includes(active)) return false;

  const status = customAlertValue(properties, ["status", "state"]).toLowerCase();
  if (["expired", "inactive", "closed", "ended", "cancelled", "canceled", "superseded"].includes(status)) {
    return false;
  }

  const expires = customAlertValue(properties, [
    "expires", "expiresAt", "expires_at", "expiration", "expirationTime",
    "ends", "end_time", "endTime",
  ]);
  if (expires) {
    const expiresAt = new Date(expires).getTime();
    if (Number.isFinite(expiresAt) && expiresAt <= now) return false;
  }
  return true;
}

async function fetchCustomPushAlerts() {
  if (!customAlertsPromise) {
    customAlertsPromise = (async () => {
      try {
        const res = await fetch(`${SKYMONITOR_WORKER_URL}/api/active-alerts`, {
          headers: {
            Accept: "application/geo+json, application/json",
            "User-Agent": "SkyMonitor-GitHubActions/1.1",
          },
          signal: AbortSignal.timeout(20000),
        });
        if (!res.ok) {
          console.warn(`[SkyMonitor] Custom alert API → HTTP ${res.status}`);
          return { ok: false, alerts: [] };
        }
        const payload = await res.json();
        const alerts = (payload.features || [])
          .filter(feature => feature?.geometry && customAlertIsActive(feature))
          .map(feature => {
            const properties = feature.properties || {};
            const headline = customAlertValue(
              properties,
              ["headline", "title", "name", "message"],
              "SkyMonitor Custom Alert",
            );
            return {
              provider: "custom-skymonitor",
              id: customAlertId(feature),
              geometry: feature.geometry,
              properties: {
                ...properties,
                event: customAlertValue(
                  properties,
                  ["alertClass", "alert_class", "severity", "alertType", "alert_type", "type"],
                  headline,
                ),
                headline,
                description: customAlertValue(properties, ["description", "details", "body"]),
                summary: customAlertValue(
                  properties,
                  ["summary", "shortSummary", "short_summary", "shortDescription", "short_description"],
                ),
                instructions: customAlertValue(
                  properties,
                  ["instructions", "recommendedAction", "recommended_action", "monitoring_guidance"],
                ),
                expires: customAlertValue(
                  properties,
                  ["expires", "expiresAt", "expires_at", "expiration", "expirationTime", "ends", "endTime"],
                ),
              },
            };
          })
          .filter(alert => alert.id);
        console.log(`[SkyMonitor] Custom alert API → ${alerts.length} active alert(s)`);
        return { ok: true, alerts };
      } catch (err) {
        console.warn(`[SkyMonitor] Custom alert API failed: ${err.message}`);
        return { ok: false, alerts: [] };
      }
    })();
  }
  return customAlertsPromise;
}

function customAlertIsImportant(alert) {
  const properties = alert.properties || {};
  const classText = [
    customAlertValue(properties, [
      "alertClass", "alert_class", "alertClassCode", "alert_class_code",
      "class", "severity", "alertType", "alert_type", "event", "type",
    ]),
    customAlertValue(properties, ["qualifiers", "qualifier", "alertQualifiers", "alert_qualifiers", "tags"]),
  ].join(" ").toUpperCase().replace(/[\/_-]+/g, " ");

  return /\b(?:TOR|TORNADO|TOW|TORNADO WATCH|SVR|SVW|SEVERE THUNDERSTORM|FFW|FLASH FLOOD|FLW|FLOOD WATCH)\b/.test(classText);
}

function buildCustomAlertNotification(properties) {
  const headline = customAlertValue(
    properties,
    ["headline", "title", "name", "message"],
    "SkyMonitor Custom Alert",
  );
  const detail = customAlertValue(
    properties,
    ["summary", "shortSummary", "short_summary", "description", "details", "body"],
    "Review the alert in SkyMonitor.",
  );
  const instructions = customAlertValue(
    properties,
    ["instructions", "recommendedAction", "recommended_action", "monitoring_guidance"],
  );
  const body = [detail, instructions].filter(Boolean).join(" ").slice(0, 500);
  return {
    title: `⚠️ Custom Alert: ${headline}`,
    body: body || "A SkyMonitor custom alert has been issued for your area.",
  };
}

function pushMeteoAlarmSeverity(value) {
  const raw = String(value || "").toLowerCase();
  if (raw.includes("red") || raw.includes("extreme") || raw === "4") return "extreme";
  if (raw.includes("orange") || raw.includes("severe") || raw === "3") return "severe";
  if (raw.includes("yellow") || raw.includes("moderate") || raw === "2") return "moderate";
  if (raw.includes("green") || raw.includes("minor") || raw === "1") return "minor";
  return "moderate";
}

function pushAlertIsImportant(alert, prefs) {
  if (alert.provider === "meteoalarm" && gpsCoversMeteoAlarm(prefs)) {
    return ["severe", "extreme"].includes(
      pushMeteoAlarmSeverity(alert.properties?.severity || alert.properties?.awarenessLevel));
  }
  const text = [
    alert.properties?.event,
    alert.properties?.headline,
    alert.properties?.description,
  ].join(" ").toLowerCase();
  return IMPORTANT_ALERT_TYPES.some(type => text.includes(type));
}

// ── Notification builders ─────────────────────────────────────

function buildAlertNotification(properties) {
  const event = properties.event || "Weather Alert";
  const e     = event.toLowerCase();
  const searchText = [properties.description || "", properties.headline || "", event].join(" ").toLowerCase();

  if (e.includes("tornado") && searchText.includes("tornado emergency"))
    return { title: "🌪️ TORNADO EMERGENCY 🌪️", body: "A TORNADO EMERGENCY HAS BEEN ISSUED FOR YOUR AREA! THIS IS AN EXTREMELY DANGEROUS SITUATION! TAKE COVER NOW!" };
  if (e.includes("tornado warning") && searchText.includes("particularly dangerous situation"))
    return { title: "🌪️ PDS Tornado Warning", body: "A Tornado Warning has been issued for your area! THIS IS A PARTICULARLY DANGEROUS SITUATION! TAKE COVER NOW!" };
  if (e.includes("tornado warning"))
    return { title: "🌪️ Tornado Warning", body: "A Tornado Warning has been issued for your area! TAKE COVER NOW!" };
  if (e.includes("tornado watch"))
    return { title: "🌪️ Tornado Watch", body: "A Tornado Watch has been issued for your area. Conditions are favorable for tornadoes. Be ready to take cover immediately." };
  if (e.includes("severe thunderstorm warning") && searchText.includes("destructive"))
    return { title: "⛈️ DESTRUCTIVE Severe Thunderstorm Warning", body: "A Severe Thunderstorm Warning has been issued for your area! It is causing DESTRUCTIVE damage! TAKE COVER NOW!" };
  if (e.includes("severe thunderstorm warning"))
    return { title: "⛈️ Severe Thunderstorm Warning", body: "A Severe Thunderstorm Warning has been issued for your area! MOVE TO AN INTERIOR ROOM!" };
  if (e.includes("severe thunderstorm watch"))
    return { title: "⛈️ Severe Thunderstorm Watch", body: "A Severe Thunderstorm Watch has been issued for your area. Severe thunderstorms are possible. Stay alert." };
  if (e.includes("flash flood") && searchText.includes("flash flood emergency"))
    return { title: "🌊 FLASH FLOOD EMERGENCY 🌊", body: "A FLASH FLOOD EMERGENCY HAS BEEN ISSUED FOR YOUR AREA! THIS IS AN EXTREMELY DANGEROUS SITUATION! SEEK HIGHER GROUND NOW!" };
  if (e.includes("flash flood warning"))
    return { title: "🌊 Flash Flood Warning", body: "A Flash Flood Warning has been issued for your area! TURN AROUND, DON'T DROWN!" };
  if (e.includes("flash flood watch"))
    return { title: "🌊 Flash Flood Watch", body: "A Flash Flood Watch has been issued for your area. Flash flooding is possible. Move to higher ground if flooding develops." };
  if (e.includes("flood warning"))
    return { title: "🌊 Flood Warning", body: "A Flood Warning has been issued for your area! Avoid flooded roads and low-lying areas. TURN AROUND, DON'T DROWN!" };
  if (e.includes("flood"))
    return { title: "🌊 " + event, body: `A ${event} has been issued for your area. Avoid flood-prone areas and any flooded roads.` };
  if (e.includes("hurricane warning") || e.includes("tropical storm warning"))
    return { title: "🌀 " + event, body: `A ${event} has been issued for your area! EVACUATE IMMEDIATELY if ordered. Do not wait — conditions will deteriorate rapidly!` };
  if (e.includes("hurricane") || e.includes("tropical"))
    return { title: "🌀 " + event, body: `A ${event} has been issued for your area. Monitor official guidance and be prepared to evacuate if ordered.` };
  if (e.includes("blizzard warning"))
    return { title: "❄️ Blizzard Warning", body: "A Blizzard Warning has been issued for your area! AVOID ALL TRAVEL. Dangerous whiteout conditions and life-threatening cold expected." };
  if (e.includes("ice storm warning"))
    return { title: "🧊 Ice Storm Warning", body: "An Ice Storm Warning has been issued for your area! Dangerous ice accumulation expected. Avoid travel." };
  if (e.includes("winter storm warning"))
    return { title: "❄️ Winter Storm Warning", body: "A Winter Storm Warning has been issued for your area. Significant snow and ice are expected. Limit travel." };
  if (e.includes("snow squall warning"))
    return { title: "❄️ Snow Squall Warning", body: "A Snow Squall Warning has been issued for your area. Sudden drops in visibility to near zero are imminent. DO NOT TRAVEL!" };
  if (e.includes("winter storm watch"))
    return { title: "❄️ Winter Storm Watch", body: "A Winter Storm Watch has been issued for your area. Hazardous winter conditions are possible. Make preparations now." };
  if (e.includes("winter") || e.includes("blizzard") || e.includes("snow"))
    return { title: "❄️ " + event, body: `A ${event} has been issued for your area. Prepare for wintry conditions and potential travel impacts.` };
  if (e.includes("red flag warning") || e.includes("fire weather watch"))
    return { title: "🔥 " + event, body: `A ${event} is in effect. Extreme fire danger — hot, dry, and windy conditions. Avoid any activities that could spark a fire.` };
  if (e.includes("fire warning"))
    return { title: "🔥 " + event, body: `A ${event} has been issued for your area. A dangerous wildfire is occurring. Follow local guidance.` };
  if (e.includes("fire"))
    return { title: "🔥 " + event, body: `A ${event} has been issued for your area. Dangerous fire conditions exist. Follow all evacuation orders immediately.` };
  if (e.includes("dust storm warning") || e.includes("dust storm"))
    return { title: "🌫️ Dust Storm Warning", body: "A Dust Storm Warning has been issued for your area! PULL ASIDE, STAY ALIVE! Exit roads if visibility drops." };
  if (e.includes("blowing dust advisory"))
    return { title: "🌫️ Blowing Dust Advisory", body: "A Blowing Dust Advisory has been issued for your area. Reduced visibility possible. Use caution while driving." };
  if (e.includes("extreme heat warning"))
    return { title: "🌡️ Extreme Heat Warning", body: "An Extreme Heat Warning has been issued for your area! Dangerously hot conditions. Stay hydrated, stay indoors, and check on vulnerable neighbors." };
  if (e.includes("heat advisory") || e.includes("heat warning") || e.includes("extreme heat watch"))
    return { title: "🌡️ " + event, body: `A ${event} has been issued for your area. Take precautions in the heat — stay hydrated and limit outdoor activity.` };
  if (e.includes("dense fog advisory"))
    return { title: "🌫️ Dense Fog Advisory", body: "A Dense Fog Advisory has been issued for your area. Near-zero visibility possible. Slow down and use low-beam headlights." };
  if (e.includes("high wind warning"))
    return { title: "💨 High Wind Warning", body: "A High Wind Warning has been issued for your area! Dangerous wind gusts expected. Secure outdoor objects and avoid driving high-profile vehicles." };
  if (e.includes("wind advisory") || e.includes("wind warning") || e.includes("high wind watch"))
    return { title: "💨 " + event, body: `A ${event} has been issued for your area. Strong winds are expected. Secure loose outdoor items.` };
  if (e.includes("tsunami warning"))
    return { title: "🌊 TSUNAMI WARNING 🌊", body: "A TSUNAMI WARNING HAS BEEN ISSUED FOR YOUR AREA! MOVE IMMEDIATELY TO HIGH GROUND OR INLAND!" };
  if (e.includes("tsunami watch") || e.includes("tsunami advisory"))
    return { title: "🌊 " + event, body: `A ${event} is in effect. Be ready to move to high ground immediately if ordered.` };
  return { title: `⚠️ ${event}`, body: `A ${event} has been issued for your area.` };
}

function normalizeSPCLabel(raw) {
  if (!raw) return null;
  const s = String(raw).trim().toUpperCase();
  if (s === "TSTM" || s === "GENERAL THUNDERSTORMS" || s === "1") return null;
  if (s === "MRGL" || s === "2" || s.startsWith("MARG")) return "MRGL";
  if (s === "SLGT" || s === "3" || s.startsWith("SLIGH") || s.startsWith("SLIG")) return "SLGT";
  if (s === "ENH"  || s === "4" || s.startsWith("ENHAN")) return "ENH";
  if (s === "MDT"  || s === "5" || s.startsWith("MOD"))   return "MDT";
  if (s === "HIGH" || s === "6" || s.startsWith("HIGH"))  return "HIGH";
  return null;
}

function normalizeWPCLabel(raw) {
  if (!raw) return null;
  const s = String(raw).trim().toUpperCase();
  if (s === "0" || s === "NONE") return null;
  if (s === "MRGL" || s.startsWith("MARG"))                              return "MRGL";
  if (s === "SLGT" || s.startsWith("SLIGH") || s.startsWith("SLI"))     return "SLGT";
  if (s === "MDT"  || s.startsWith("MOD"))                               return "MDT";
  if (s === "HIGH" || s.startsWith("HIGH"))                              return "HIGH";
  return null;
}

function parseSPCStored(val) {
  if (!val) return { label: null, notifiedAt: 0 };
  const s = String(val), colon = s.lastIndexOf(":");
  if (colon < 0) return { label: normalizeSPCLabel(s), notifiedAt: 0 };
  return { label: normalizeSPCLabel(s.slice(0, colon)), notifiedAt: parseInt(s.slice(colon + 1)) || 0 };
}

function parseWPCStored(val) {
  if (!val) return { label: null, notifiedAt: 0 };
  const s = String(val), colon = s.lastIndexOf(":");
  if (colon < 0) return { label: normalizeWPCLabel(s), notifiedAt: 0 };
  return { label: normalizeWPCLabel(s.slice(0, colon)), notifiedAt: parseInt(s.slice(colon + 1)) || 0 };
}

const SPC_RISK_ORDER = ["TSTM", "MRGL", "SLGT", "ENH", "MDT", "HIGH"];
const ERO_RISK_ORDER = ["MRGL", "SLGT", "MDT", "HIGH"];

function buildSPCOutlookNotif(label) {
  switch (label) {
    case "MRGL": return { title: "🟢 SPC Marginal Risk",    body: "A Marginal Risk of severe thunderstorms has been issued for your area. Isolated severe storms are possible, but coverage and intensity are expected to be low. Stay weather-aware." };
    case "SLGT": return { title: "🟡 SPC Slight Risk",      body: "A Slight Risk of severe thunderstorms has been issued for your area. Scattered severe storms are possible, with damaging wind gusts, large hail, and a tornado possible. Monitor conditions throughout the day." };
    case "ENH":  return { title: "🟠 SPC Enhanced Risk",    body: "An Enhanced Risk of severe thunderstorms has been issued for your area. Several severe storms are likely, with damaging winds, large hail, and tornadoes possible. Have a shelter plan ready and know where to go." };
    case "MDT":  return { title: "🔴 SPC Moderate Risk",    body: "A Moderate Risk of severe thunderstorms has been issued for your area. Significant severe weather is expected — strong tornadoes, very large hail, and widespread destructive winds are all likely. Know your shelter NOW and stay alert all day." };
    case "HIGH": return { title: "🟣 SPC HIGH RISK ⚠️",    body: "A HIGH RISK of severe thunderstorms has been issued for your area. This is a RARE, LIFE-THREATENING situation. Violent long-track tornadoes, extremely large hail, and widespread destructive winds are expected. HAVE YOUR SHELTER PLAN READY AND STAY ALERT ALL DAY." };
    default:     return { title: `⛈️ SPC ${label} Risk`,   body: `The SPC has issued a ${label} risk of severe thunderstorms for your area. Monitor conditions closely.` };
  }
}

function buildSPCMDNotif(mdNum) {
  return { title: `⚡ SPC Mesoscale Discussion #${mdNum}`, body: `SPC Mesoscale Discussion #${mdNum} is now active for your area. Forecasters are watching for potential severe weather development — conditions may evolve quickly.` };
}

function buildWPCOutlookNotif(label) {
  switch (label) {
    case "MRGL": return { title: "🟢 WPC Marginal Rainfall Risk", body: "A Marginal Risk for excessive rainfall has been issued for your area. Localized flash flooding is possible, mainly in low-lying areas and near small streams. Monitor any flood advisories that may be issued." };
    case "SLGT": return { title: "🟡 WPC Slight Rainfall Risk",   body: "A Slight Risk for excessive rainfall has been issued for your area. Scattered flash flooding is possible, particularly in flood-prone and low-lying areas. Avoid crossing flooded roads and stay alert." };
    case "MDT":  return { title: "🟠 WPC Moderate Rainfall Risk", body: "A Moderate Risk for excessive rainfall has been issued for your area. Flash flooding is likely in numerous locations. Avoid low-lying areas and flooded roads — turn around, don't drown. Be ready to move to higher ground quickly." };
    case "HIGH": return { title: "🔴 WPC HIGH Rainfall Risk ⚠️", body: "A HIGH RISK for excessive rainfall has been issued for your area. Widespread, life-threatening flash flooding is expected. This is a RARE and EXTREMELY DANGEROUS situation. Move to higher ground NOW and stay off all roads." };
    default:     return { title: `💧 WPC Excessive Rainfall: ${label} Risk`, body: `The WPC has issued a ${label} risk for excessive rainfall in your area. Flash flooding is possible — monitor conditions and any flood alerts closely.` };
  }
}

function buildWPCMPDNotif(mpdNum) {
  return { title: `💧 WPC Precipitation Discussion #${mpdNum}`, body: `WPC Mesoscale Precipitation Discussion #${mpdNum} is now active for your area. Heavy rainfall and potential flooding are being closely monitored by forecasters.` };
}

// ── ArcGIS helper ─────────────────────────────────────────────
// Returns:
//   object   — fetch succeeded, feature found (attributes)
//   null     — fetch succeeded, no features in area
//   undefined — fetch failed (network error, timeout, non-OK status)

async function fetchArcGIS(url) {
  try {
    const res  = await fetch(url, { signal: AbortSignal.timeout(6000) });
    if (!res.ok) return undefined;
    const data = await res.json();
    if (data?.features?.length > 0) return data.features[0].attributes;
    return null;
  } catch {}
  return undefined;
}

// ── Direct WPC MPD lookup ──────────────────────────────────────
// This intentionally bypasses the Cloudflare Worker. GitHub Actions runs
// server-side, so browser CORS rules do not apply here.

async function fetchWpcText(url) {
  try {
    const res = await fetch(url, {
      headers: {
        Accept: "text/html, text/plain;q=0.9, */*;q=0.8",
        "User-Agent": WPC_USER_AGENT,
      },
      signal: AbortSignal.timeout(6000),
    });
    if (!res.ok) {
      console.warn(`[SkyMonitor] WPC fetch → HTTP ${res.status} for ${url}`);
      return null;
    }
    const text = await res.text();
    return text || null;
  } catch (e) {
    console.warn(`[SkyMonitor] WPC fetch error for ${url}: ${e.message}`);
    return null;
  }
}

function parseWpcMpdPolygon(html) {
  const match = html.match(/LAT\.\.\.LON\s+([\d\s\n]+)/);
  if (!match) return null;

  const raw = match[1]
    .replace(/\n/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .split(" ")
    .filter(value => /^\d{8}$/.test(value));

  const polygon = [];
  for (const point of raw) {
    const pointLat = parseInt(point.substring(0, 4), 10) / 100;
    const rawLon   = parseInt(point.substring(4, 8), 10) / 100;
    // WPC drops the leading "1" from longitudes >= 100W.
    const pointLon = -(rawLon < 60 ? rawLon + 100 : rawLon);
    polygon.push([pointLon, pointLat]);
  }
  return polygon.length >= 3 ? polygon : null;
}

function pointInWpcPolygon(point, vertices) {
  const [x, y] = point;
  let inside = false;
  for (let i = 0, j = vertices.length - 1; i < vertices.length; j = i++) {
    const [xi, yi] = vertices[i];
    const [xj, yj] = vertices[j];
    const intersects =
      ((yi > y) !== (yj > y)) &&
      (x < (xj - xi) * (y - yi) / (yj - yi + 0.0000001) + xi);
    if (intersects) inside = !inside;
  }
  return inside;
}

async function loadWpcMpdCatalog() {
  const indexText = await fetchWpcText(WPC_MPD_INDEX_URL);
  if (!indexText) return null;

  const mpdIds = [...new Set(
    [...indexText.matchAll(/MPD\s+#(\d{4})/g)].map(match => match[1]),
  )];
  const catalog = [];

  for (const id of mpdIds) {
    const url = `${WPC_MPD_BASE_URL}/mcd${id}.html`;
    const html = await fetchWpcText(url);
    if (!html) continue;
    const polygon = parseWpcMpdPolygon(html);
    if (polygon) catalog.push({ id, url, polygon });
  }

  return catalog;
}

async function fetchDirectWpcMpds(lat, lon) {
  if (!wpcMpdCatalogPromise) {
    wpcMpdCatalogPromise = loadWpcMpdCatalog();
  }

  try {
    const catalog = await wpcMpdCatalogPromise;
    if (!catalog) return { ok: false, mpds: [] };

    return {
      ok: true,
      mpds: catalog
        .filter(item => pointInWpcPolygon([lon, lat], item.polygon))
        .map(item => ({
          id: item.id,
          url: item.url,
          polygon: [...item.polygon, item.polygon[0]],
        })),
    };
  } catch (e) {
    console.warn(`[SkyMonitor] Direct WPC MPD lookup failed: ${e.message}`);
    return { ok: false, mpds: [] };
  }
}

// Every matching feature, not just the first one, so overlapping discussions
// are all counted. Returns undefined when the lookup itself failed.
async function fetchArcGISAll(url) {
  try {
    const res = await fetch(url, { signal: AbortSignal.timeout(6000) });
    if (!res.ok) return undefined;
    const data = await res.json();
    if (!Array.isArray(data?.features)) return undefined;
    return data.features.map(feature => feature?.attributes || {});
  } catch {}
  return undefined;
}

// ── SPC/WPC check ─────────────────────────────────────────────

async function checkSPCAndWPC(row, vapid) {
  const prefs = parsePushPreferences(row.prefs);
  if (gpsIsOutsideUS(prefs)) {
    console.log("[SkyMonitor] SPC/WPC: skipped (GPS outside the U.S.)");
    return;
  }
  if (!prefs.spcOutlookEnabled && !prefs.spcMdEnabled && !prefs.wpcOutlookEnabled && !prefs.wpcMpdEnabled) {
    console.log("[SkyMonitor] SPC/WPC: skipped (all disabled in subscriber prefs)"); return;
  }

  const subscription = JSON.parse(row.subscription);
  const productCoords = pushProductCoordinates(row, prefs);
  const geo  = `geometry=${productCoords.lon},${productCoords.lat}&geometryType=esriGeometryPoint&inSR=4326&spatialRel=esriSpatialRelIntersects&outFields=*&returnGeometry=false&f=json`;
  const BASE = "https://mapservices.weather.noaa.gov/vector/rest/services";

  const notifs  = [];
  const updates = {};

  if (prefs.spcOutlookEnabled) {
    const attrs = await fetchArcGIS(`${BASE}/outlooks/SPC_wx_outlks/MapServer/1/query?${geo}`);
    if (attrs === undefined) {
      console.log("[SkyMonitor] SPC outlook: ArcGIS fetch failed — skipping, preserving dedup state");
    } else {
      const current  = normalizeSPCLabel(attrs ? (attrs.LABEL || attrs.label || attrs.dn) : null);
      const stored   = parseSPCStored(row.last_spc_outlook);
      const nowTs    = Math.floor(Date.now() / 1000);
      const hoursSince = (nowTs - stored.notifiedAt) / 3600;
      const currentIdx = current ? SPC_RISK_ORDER.indexOf(current) : -1;
      const lastIdx    = stored.label ? SPC_RISK_ORDER.indexOf(stored.label) : -1;
      const effectiveLastIdx = (stored.notifiedAt > 0 && hoursSince > 20) ? -1 : lastIdx;
      const shouldNotify = current && currentIdx > effectiveLastIdx;
      console.log(`[SkyMonitor] SPC outlook: current=${current ?? "none"}, stored=${stored.label ?? "none"}, notify=${shouldNotify}`);

      if (shouldNotify) {
        notifs.push({ ...buildSPCOutlookNotif(current), tag: `spc-outlook-${current}` });
        updates.last_spc_outlook = `${current}:${nowTs}`;
      } else if (current !== null) {
        updates.last_spc_outlook = stored.notifiedAt > 0 ? `${current}:${stored.notifiedAt}` : current;
      }
    }
  }

  // Discussions: every one covering the point is counted (not only the first
  // the map service lists), and each number is remembered for a day.
  const nowSecDisc = Math.floor(Date.now() / 1000);
  let mdMemory = null;
  if (prefs.spcMdEnabled) {
    mdMemory = parseDiscussionMemory(row.last_spc_md, nowSecDisc);
    const mdList = await fetchArcGISAll(`${BASE}/outlooks/spc_mesoscale_discussion/MapServer/0/query?${geo}`);
    if (mdList === undefined) {
      console.log("[SkyMonitor] SPC MD: ArcGIS fetch failed — skipping, preserving dedup state");
    } else {
      const mdNums = [...new Set(mdList
        .map(attrs => discussionNumber(attrs.Name || attrs.name || attrs.MD_NUM))
        .filter(Boolean))];
      console.log(`[SkyMonitor] SPC MD: current=[${mdNums.join(",")}], remembered=[${[...mdMemory.keys()].join(",")}]`);
      for (const mdNum of newDiscussionNumbers(mdMemory, mdNums, nowSecDisc)) {
        notifs.push({ ...buildSPCMDNotif(mdNum), tag: `spc-md-${mdNum}`, _updateKey: "_md", _updateVal: mdNum });
      }
    }
  }

  if (prefs.wpcOutlookEnabled) {
    const attrs = await fetchArcGIS(`${BASE}/hazards/wpc_precip_hazards/MapServer/0/query?${geo}`);
    if (attrs === undefined) {
      console.log("[SkyMonitor] WPC outlook: ArcGIS fetch failed — skipping, preserving dedup state");
    } else {
      const eroLabel = normalizeWPCLabel(attrs ? (attrs.outlook || attrs.label || attrs.LABEL || attrs.risk || attrs.RISK || null) : null);
      const stored   = parseWPCStored(row.last_wpc_outlook);
      const nowTs    = Math.floor(Date.now() / 1000);
      const hoursW   = (nowTs - stored.notifiedAt) / 3600;
      const currentIdx = eroLabel ? ERO_RISK_ORDER.indexOf(eroLabel) : -1;
      const lastIdx    = stored.label ? ERO_RISK_ORDER.indexOf(stored.label) : -1;
      const effectiveLastIdx = (stored.notifiedAt > 0 && hoursW > 20) ? -1 : lastIdx;
      const shouldNotify = eroLabel && currentIdx > effectiveLastIdx;
      console.log(`[SkyMonitor] WPC outlook: current=${eroLabel ?? "none"}, stored=${stored.label ?? "none"}, notify=${shouldNotify}`);

      if (shouldNotify) {
        notifs.push({ ...buildWPCOutlookNotif(eroLabel), tag: `wpc-ero-${eroLabel}` });
        updates.last_wpc_outlook = `${eroLabel}:${nowTs}`;
      } else if (eroLabel !== null) {
        updates.last_wpc_outlook = stored.notifiedAt > 0 ? `${eroLabel}:${stored.notifiedAt}` : eroLabel;
      }
    }
  }

  let mpdMemory = null;
  if (prefs.wpcMpdEnabled) {
    mpdMemory = parseDiscussionMemory(row.last_wpc_mpd, nowSecDisc);
    const mpdResult = await fetchDirectWpcMpds(productCoords.lat, productCoords.lon);
    if (!mpdResult.ok) {
      console.log("[SkyMonitor] WPC MPD: fetch failed — skipping, preserving dedup state");
    } else {
      const currentMpdNums = [...new Set(mpdResult.mpds
        .map(m => discussionNumber(m.id))
        .filter(Boolean))];
      console.log(`[SkyMonitor] WPC MPD: current=[${currentMpdNums.join(",")}], remembered=[${[...mpdMemory.keys()].join(",")}]`);
      for (const mpdNum of newDiscussionNumbers(mpdMemory, currentMpdNums, nowSecDisc)) {
        notifs.push({ ...buildWPCMPDNotif(mpdNum), tag: `wpc-mpd-${mpdNum}`, _updateKey: "_mpd", _updateVal: mpdNum });
      }
    }
  }

  const confirmedUpdates = {};

  for (const notif of notifs) {
    const payload = JSON.stringify({
      title: notif.title, body: notif.body,
      icon: "https://cdn-icons-png.flaticon.com/512/1779/1779927.png",
      badge: "https://cdn-icons-png.flaticon.com/512/1779/1779927.png",
      tag: notif.tag, url: "/sky-monitor/",
    });
    const outcome = await sendPush(row, subscription, payload, notif.title);
    if (outcome === "gone" || outcome === "mismatch") return;
    if (outcome === "sent") {
      // A discussion number is remembered only once its push went through,
      // so a failed send is retried on the next run.
      if (notif._updateKey === "_md")       mdMemory.set(notif._updateVal, nowSecDisc);
      else if (notif._updateKey === "_mpd") mpdMemory.set(notif._updateVal, nowSecDisc);
      else if (notif._updateKey)            confirmedUpdates[notif._updateKey] = notif._updateVal;
    }
    await new Promise(r => setTimeout(r, 50));
  }

  // Write the discussion memory back only when it changed.
  if (mdMemory) {
    const stored = serializeDiscussionMemory(mdMemory);
    if (stored !== (row.last_spc_md || null)) confirmedUpdates.last_spc_md = stored;
  }
  if (mpdMemory) {
    const stored = serializeDiscussionMemory(mpdMemory);
    if (stored !== (row.last_wpc_mpd || null)) confirmedUpdates.last_wpc_mpd = stored;
  }

  const allUpdates = { ...updates, ...confirmedUpdates };
  const keys = Object.keys(allUpdates);
  if (keys.length > 0) {
    const setClauses = keys.map((k, i) => `${k} = ?${i + 1}`).join(", ");
    const vals       = Object.values(allUpdates);
    await d1Query(
      `UPDATE push_subscriptions SET ${setClauses} WHERE endpoint = ?${vals.length + 1}`,
      [...vals, row.endpoint]
    );
  }
}

// ── Main ──────────────────────────────────────────────────────

console.log(`[SkyMonitor] Starting — ${new Date().toISOString()}`);
console.log(`[SkyMonitor] Custom alerts: ${RUN_CUSTOM_ALERTS ? "enabled for this run" : "skipped (runs every 5 minutes)"}`);

// ── Cross-check: Worker-served key vs GitHub secret ───────────
// The subscription is registered with whatever key the Worker serves at
// /api/push/vapid-public-key.  If that key differs from VAPID_PUBLIC_KEY
// here, Apple will reject every push with BadJwtToken.
{
  // Use the direct Worker hostname for the key check. The custom API domain
  // is protected by Cloudflare Bot Fight Mode, which challenges GitHub Actions.
  try {
    const res = await fetch(`${SKYMONITOR_WORKER_URL}/api/push/vapid-public-key`, {
      signal: AbortSignal.timeout(8000),
      headers: {
        Accept: "application/json",
        "User-Agent": "SkyMonitor-GitHubActions/1.1",
      },
    });
    if (!res.ok) {
      const responseBody = await res.text().catch(() => "");
      const rayId = res.headers.get("cf-ray") || "not provided";
      throw new Error(
        `Worker returned HTTP ${res.status} ` +
        `(Cloudflare Ray ID: ${rayId})` +
        (responseBody ? ` — ${responseBody.slice(0, 300)}` : "")
      );
    }
    const contentType = res.headers.get("content-type") || "";
    if (!contentType.toLowerCase().includes("application/json")) {
      throw new Error(`Worker returned ${contentType || "an unknown content type"} instead of JSON`);
    }
    const data = await res.json();
    const workerKey = (data.publicKey || "").trim();
    if (!workerKey) {
      throw new Error("Worker response did not contain publicKey");
    }
    const githubKey = (VAPID_PUB || "").trim();
    const match = workerKey === githubKey;
    console.log(`[SkyMonitor] Worker key : ${workerKey}`);
    console.log(`[SkyMonitor] GitHub key : ${githubKey}`);
    console.log(`[SkyMonitor] Keys match : ${match ? "✅ YES — push should work" : "❌ NO — THIS IS THE ROOT CAUSE of BadJwtToken. Update one to match the other, then re-subscribe."}`);
    if (!match) {
      console.error("[SkyMonitor] Aborting — fix the key mismatch before sending any pushes.");
      process.exit(1);
    }
  } catch (e) {
    console.error(`[SkyMonitor] Could not verify Worker VAPID key: ${e.message}`);
    console.error("[SkyMonitor] Aborting before sending pushes. Resolve the Worker endpoint or VAPID configuration first.");
    process.exit(1);
  }
}

const vapid = await importVapidKeys(VAPID_PUB, VAPID_PRIV);

// Verify the private key matches the public key by importing as ECDH (extractable)
// and comparing the derived public point against VAPID_PUBLIC_KEY.
{
  const pubBytes = b64UrlToBytes(VAPID_PUB);
  const dNorm    = VAPID_PRIV.trim().replace(/\s+/g, "").replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
  const x = bytesToB64Url(pubBytes.slice(1, 33));
  const y = bytesToB64Url(pubBytes.slice(33, 65));
  // Import d+x+y as ECDH (extractable) — Node.js validates d↔(x,y) here too
  const ecdhKey  = await subtle.importKey(
    "jwk",
    { kty: "EC", crv: "P-256", d: dNorm, x, y },
    { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]
  );
  // Export and reconstruct uncompressed public point (0x04 || x || y)
  const jwk        = await subtle.exportKey("jwk", ecdhKey);
  const derivedPub = new Uint8Array([0x04, ...b64UrlToBytes(jwk.x), ...b64UrlToBytes(jwk.y)]);
  const match = derivedPub.length === pubBytes.length && derivedPub.every((b, i) => b === pubBytes[i]);
  console.log(`[SkyMonitor] VAPID key-pair match: ${match ? "✅ YES" : "❌ NO — private key does not match VAPID_PUBLIC_KEY"}`);
  if (!match) {
    console.error("[SkyMonitor] Aborting — fix your VAPID keys before continuing.");
    process.exit(1);
  }
}

// ── One run at a time (shared with the Cloudflare Worker job) ──
if (!(await acquireRunLock())) {
  console.log("[SkyMonitor] Another notification run is still in progress — skipping this run.");
  process.exit(0);
}

const ALERT_ICON = "https://cdn-icons-png.flaticon.com/512/1779/1779927.png";

async function processSubscriber(row) {
  const subscriberLabel = `Subscriber #${row.id}`;
  const prefs = parsePushPreferences(row.prefs);
  const subscription = JSON.parse(row.subscription);

  // Diagnostic: show subscription fingerprint so we can verify a re-subscribe landed
  {
    const p256 = (subscription?.keys?.p256dh || "").slice(-12);
    const auth = (subscription?.keys?.auth   || "").slice(-8);
    console.log(`[SkyMonitor] ${subscriberLabel} endpoint=...${row.endpoint.slice(-30)}  p256dh=...${p256}  auth=...${auth}`);
  }

  // Alerts this subscriber was already notified about. Regular alerts are
  // remembered until they expire; SkyMonitor custom alerts are remembered
  // permanently under their parent alert. NWS, international and custom
  // alerts all share this one list, read once and written once.
  const nowSec = Math.floor(Date.now() / 1000);
  let rawKnown = [];
  try { rawKnown = JSON.parse(row.known_alert_ids || "[]"); } catch { /* treat as empty */ }
  if (!Array.isArray(rawKnown)) rawKnown = [];
  const known = parseKnownAlertEntries(rawKnown, nowSec);
  const knownKeys = new Set(known.map(entry => normalizeNwsAlertId(entry.id)));
  const rememberAlert = (id, expires) => {
    known.push({ id, exp: knownAlertExpiry(expires, nowSec) });
    knownKeys.add(normalizeNwsAlertId(id));
  };

  let stopped = false;   // no more pushes to this subscriber in this run
  let gone = false;      // subscription row was deleted

  // Sends the alerts in order and remembers each one only after a confirmed
  // send, so a failed push is retried on the next run.
  const sendAlerts = async (alerts, buildNotification, url) => {
    for (const alert of alerts) {
      if (knownKeys.has(normalizeNwsAlertId(alert.id))) continue; // listed twice in this run
      const { title, body } = buildNotification(alert.properties);
      const payload = JSON.stringify({
        title, body, icon: ALERT_ICON, badge: ALERT_ICON, tag: alert.id, url,
      });
      const outcome = await sendPush(row, subscription, payload, alert.properties?.event || title);
      if (outcome === "sent") rememberAlert(alert.id, alert.properties?.expires);
      if (outcome === "gone") gone = true;
      if (outcome === "gone" || outcome === "mismatch") { stopped = true; return; }
      await new Promise(r => setTimeout(r, 50));
    }
  };

  if (prefs.alertEnabled !== false) {
    // ── NWS alerts ──────────────────────────────────────────
    let alerts = [];
    // True only when the NWS itself says the point is outside its coverage.
    // A timeout or server error is NOT that, and must not switch a U.S.
    // subscriber over to the international fallback.
    let nwsOutOfBounds = false;
    try {
      const nwsRes = await fetch(
        `https://api.weather.gov/alerts/active?point=${row.lat},${row.lon}`,
        { headers: { "User-Agent": "SkyMonitor/1.1" }, signal: AbortSignal.timeout(8000) }
      );
      console.log(`[SkyMonitor] NWS API → HTTP ${nwsRes.status} for ${subscriberLabel}`);
      if (nwsRes.ok) {
        alerts = (await nwsRes.json()).features ?? [];
        console.log(`[SkyMonitor] ${alerts.length} active alert(s): ${alerts.map(a => a.properties?.event).join(", ") || "none"}`);
      } else if (nwsRes.status === 400) {
        const problem = await nwsRes.text().catch(() => "");
        nwsOutOfBounds = /out of bounds/i.test(problem);
      }
    } catch (err) {
      console.warn(`[SkyMonitor] NWS fetch error: ${err.message}`);
    }

    console.log(`[SkyMonitor] remembered alerts: ${known.length}, current NWS alerts: ${alerts.length}`);
    // New = not already notified, and not an update/replacement of an
    // already-notified alert. nwsAlertKeys() puts the alert's own ID and its
    // `references` into one format, so the two can match.
    const newAlerts = alerts.filter(a => {
      const p = a.properties ?? {}, evt = (p.event || "").toLowerCase();
      if (nwsAlertKeys(a).some(key => knownKeys.has(key))) return false;
      return p.messageType === "Alert" && p.status === "Actual" && !evt.includes("expir");
    });
    const importantTypes = [
      "tornado warning","tornado watch","severe thunderstorm warning","severe thunderstorm watch",
      "flash flood warning","flash flood emergency","flash flood watch","extreme wind",
      "hurricane warning","storm surge warning","blizzard warning","snow squall warning",
      "ice storm warning","tsunami warning","dust storm warning",
    ];
    const filteredAlerts = (prefs.alertType === "important")
      ? newAlerts.filter(a => importantTypes.some(t => (a.properties?.event || "").toLowerCase().includes(t)))
      : newAlerts;
    console.log(`[SkyMonitor] new alerts: ${newAlerts.length}, after filter: ${filteredAlerts.length}`);

    await sendAlerts(filteredAlerts, buildAlertNotification, "/sky-monitor/");

    // ── Environment Canada / MeteoAlarm / broad international fallback ──
    if (!stopped) {
      const [canadaResult, meteoResult] = await Promise.allSettled([
        fetchEnvironmentCanadaPushAlerts(row.lat, row.lon),
        fetchMeteoAlarmPushAlerts(row.lat, row.lon),
      ]);
      let providerAlerts = [
        ...(canadaResult.status === "fulfilled" ? canadaResult.value : []),
        ...(meteoResult.status === "fulfilled" ? meteoResult.value : []),
      ];
      if (nwsOutOfBounds && providerAlerts.length === 0) {
        providerAlerts = await fetchPiratePushAlerts(row.lat, row.lon);
      }

      const newProviderAlerts = providerAlerts.filter(alert => {
        if (knownKeys.has(alert.id)) return false;
        // Entries written before Canadian alerts had their own IDs.
        if (alert.legacyId && knownKeys.has(alert.legacyId)) return false;
        if (knownKeys.has(String(alert.id).replace(/^(?:ec|ma|pw):/, ""))) return false;
        return alert.properties?.messageType === "Alert" &&
          alert.properties?.status === "Actual" &&
          !String(alert.properties?.event || "").toLowerCase().includes("expir");
      });
      const filteredProviderAlerts = prefs.alertType === "important"
        ? newProviderAlerts.filter(alert => pushAlertIsImportant(alert, prefs))
        : newProviderAlerts;

      await sendAlerts(filteredProviderAlerts, buildAlertNotification, "/sky-monitor/");
    }
  }

  // ── SkyMonitor Custom Alerts ────────────────────────────────
  // Custom alerts are intentionally checked only once every five Actions
  // runs. This keeps the custom-alert API within the Cloudflare free request
  // budget while preserving the same Important Only / All preference used by
  // regular weather alerts. One notification per parent alert, permanently:
  // a later revision of the same alert never notifies again.
  if (!stopped && RUN_CUSTOM_ALERTS && prefs.customAlertsEnabled === true) {
    const customResult = await fetchCustomPushAlerts();
    if (customResult.ok) {
      const coveredAlerts = customResult.alerts.filter(alert =>
        pushPointInGeoJson(row.lon, row.lat, alert.geometry)
      );
      const newAlerts = coveredAlerts.filter(alert => !knownKeys.has(alert.id));
      const filteredAlerts = prefs.alertType === "important"
        ? newAlerts.filter(customAlertIsImportant)
        : newAlerts;
      console.log(
        `[SkyMonitor] Custom alerts: covered=${coveredAlerts.length}, ` +
        `new=${newAlerts.length}, after filter=${filteredAlerts.length}`,
      );
      await sendAlerts(filteredAlerts, buildCustomAlertNotification, "/sky-monitor/#reporting");
    }
  }

  // One write per subscriber, and only when something changed.
  if (!gone) {
    const newKnown = serializeKnownAlertEntries(known);
    if (JSON.stringify(newKnown) !== JSON.stringify(rawKnown)) {
      await d1Query(
        "UPDATE push_subscriptions SET known_alert_ids = ?, updated_at = datetime('now') WHERE endpoint = ?",
        [JSON.stringify(newKnown), row.endpoint],
      );
    }
  }

  // Skip the remaining checks if this subscriber can't be reached right now
  // (no point attempting more pushes that will fail the same way).
  if (stopped) return;

  // ── SPC/WPC nerd-mode ─────────────────────────────────────
  try { await checkSPCAndWPC(row, vapid); }
  catch (e) { console.warn(`[SkyMonitor] SPC/WPC check error: ${e.message}`); }
}

try {
  const { results: rows } = await d1Query("SELECT * FROM push_subscriptions");
  console.log(`[SkyMonitor] ${rows.length} subscriber(s)`);

  for (const row of rows) {
    // A failure for one subscriber must not stop the ones after it.
    try { await processSubscriber(row); }
    catch (err) { console.warn(`[SkyMonitor] Subscriber #${row.id} check failed: ${err.message}`); }
  }

  await removeProvenKeyMismatches();
} finally {
  await releaseRunLock();
}

console.log("[SkyMonitor] Done.");
