/**
 * Secret Santa — Google Apps Script backend.
 *
 * Flow (all assignment logic is server-side):
 *   1. Browser derives an X25519 keypair from the user's password (scrypt) and sends ONLY the
 *      public key + name to register().
 *   2. generateAssignments() shuffles into a single cycle, encrypts each receiver's name to the
 *      santa's public key (NaCl box, fresh ephemeral key per message), and stores ONLY the
 *      ciphertexts. The plaintext mapping exists in memory for the duration of the call and is
 *      never stored, logged or returned — so nobody (including the script owner) can read it
 *      without the santa's password.
 *   3. The browser decrypts locally with the password-derived secret key.
 *
 * Padding: every plaintext is padded to a fixed PAD_LEN bytes before encryption, so all
 * ciphertexts have identical length and name length leaks nothing.
 *
 * Security is only as good as the passwords: a weak password can be brute-forced offline from
 * the public key by anyone. Tell people to use a strong one.
 *
 * Files: Code.gs (this), Nacl.gs (vendored tweetnacl), Index.html (UI).
 * Storage: Script Properties, chunked (a single property is capped at ~9 KB).
 */

const PROPS = PropertiesService.getScriptProperties();

const PAD_LEN = 64;                 // plaintext block: [1 byte length][name utf-8][zero padding]
const MAX_NAME_BYTES = PAD_LEN - 1; // so the name always fits behind the length byte
const CHUNK = 8000;                 // chars per property chunk (JSON is escaped to pure ASCII)

function doGet() {
  return HtmlService.createHtmlOutputFromFile('Index')
    .setTitle('Secret Santa')
    .addMetaTag('viewport', 'width=device-width, initial-scale=1')
    // Required so Google Sites (or any page) can embed this in an iframe.
    .setXFrameOptionsMode(HtmlService.XFrameOptionsMode.ALLOWALL);
}

// ---------- storage helpers (trailing _ = not callable from the client) ----------

function load_(key) {
  const n = Number(PROPS.getProperty(key + '#n') || 0);
  if (!n) return [];
  let json = '';
  for (let i = 0; i < n; i++) json += PROPS.getProperty(key + '#' + i);
  return JSON.parse(json);
}

function save_(key, value) {
  // Escape everything non-ASCII so chunks can be cut anywhere (no split surrogate pairs).
  const json = JSON.stringify(value).replace(/[\u007f-￿]/g, function (c) {
    return '\\u' + ('0000' + c.charCodeAt(0).toString(16)).slice(-4);
  });
  const oldCount = Number(PROPS.getProperty(key + '#n') || 0);
  const props = {};
  let count = 0;
  for (let i = 0; i < json.length; i += CHUNK) props[key + '#' + count++] = json.slice(i, i + CHUNK);
  props[key + '#n'] = String(count);
  PROPS.setProperties(props, false);
  for (let i = count; i < oldCount; i++) PROPS.deleteProperty(key + '#' + i);
}

function withLock_(fn) {
  const lock = LockService.getScriptLock();
  lock.waitLock(10000);
  try {
    return fn();
  } finally {
    lock.releaseLock();
  }
}

// ---------- byte / random helpers ----------

function toU8_(signed) {          // Apps Script byte[] (signed) -> Uint8Array
  return Uint8Array.from(signed, function (b) { return b & 255; });
}

function fromU8_(u8) {            // Uint8Array -> Apps Script byte[] (signed)
  return Array.from(u8, function (b) { return b > 127 ? b - 256 : b; });
}

function utf8_(str) {
  return toU8_(Utilities.newBlob(str).getBytes());
}

/**
 * Apps Script has no crypto.getRandomValues. Utilities.getUuid() is a v4 UUID backed by Java's
 * SecureRandom; we drop the fixed version/variant nibbles and use the remaining 120 random bits
 * (15 bytes) of each UUID.
 */
function randomBytes_(n) {
  const out = new Uint8Array(n);
  let have = 0;
  while (have < n) {
    const h = Utilities.getUuid().replace(/-/g, '');
    const r = h.slice(0, 12) + h.slice(13, 16) + h.slice(17); // 30 hex digits, all random
    for (let i = 0; i + 1 < r.length && have < n; i += 2) out[have++] = parseInt(r.substr(i, 2), 16);
  }
  return out;
}

function randomInt_(n) {          // uniform in [0, n), rejection sampling (no modulo bias)
  const range = 4294967296;
  const limit = range - (range % n);
  let x;
  do {
    const b = randomBytes_(4);
    x = b[0] * 16777216 + (b[1] << 16) + (b[2] << 8) + b[3];
  } while (x >= limit);
  return x % n;
}

function shuffle_(arr) {
  const a = arr.slice();
  for (let i = a.length - 1; i > 0; i--) {
    const j = randomInt_(i + 1);
    const t = a[i]; a[i] = a[j]; a[j] = t;
  }
  return a;
}

// ---------- crypto ----------

function isPublicKey_(b64) {
  try {
    return typeof b64 === 'string' && Utilities.base64Decode(b64).length === 32;
  } catch (e) {
    return false;
  }
}

/**
 * Seals `name` to an X25519 public key. Output (base64) = ephemeralPk(32) || box(padded, 80).
 * The nonce is all zeros: safe because every message uses a brand-new ephemeral key, so each
 * (key, nonce) pair is used exactly once. The client must use the same zero nonce.
 */
function seal_(name, recipientPk) {
  const nameBytes = utf8_(name);
  if (nameBytes.length > MAX_NAME_BYTES) throw new Error('Name too long.');
  const msg = new Uint8Array(PAD_LEN);          // zero-filled = padding
  msg[0] = nameBytes.length;
  msg.set(nameBytes, 1);

  const esk = randomBytes_(32);
  const epk = nacl.scalarMult.base(esk);
  const ct = nacl.box(msg, new Uint8Array(24), recipientPk, esk);

  const out = new Uint8Array(epk.length + ct.length);
  out.set(epk, 0);
  out.set(ct, epk.length);
  return Utilities.base64Encode(fromU8_(out));
}

// ---------- client-callable API (via google.script.run) ----------

function getState() {
  return { registry: load_('registry'), assignments: load_('assignments') };
}

function register(name, publicKeyB64) {
  name = String(name || '').trim();
  if (!name || name.length > 60) throw new Error('Please enter a name (max 60 characters).');
  if (utf8_(name).length > MAX_NAME_BYTES) throw new Error('That name is too long.');
  if (!isPublicKey_(publicKeyB64)) throw new Error('Invalid public key.');

  return withLock_(function () {
    if (load_('assignments').length) throw new Error('Assignments already generated; registration is closed.');
    const registry = load_('registry');
    if (registry.some(function (e) { return e.name.toLowerCase() === name.toLowerCase(); })) {
      throw new Error('"' + name + '" is already registered.');
    }
    registry.push({ name: name, public_key_b64: publicKeyB64 });
    save_('registry', registry);
    return getState();
  });
}

/**
 * Builds the draw on the server and stores only ciphertexts. Returns the public state; the
 * mapping itself is never returned, stored or logged. Do not add Logger/console output here.
 */
function generateAssignments() {
  return withLock_(function () {
    if (load_('assignments').length) throw new Error('Assignments already generated.');
    const registry = load_('registry');
    if (registry.length < 3) throw new Error('At least 3 participants are required.');

    // Random single cycle: order[0] -> order[1] -> ... -> order[n-1] -> order[0]
    const order = shuffle_(registry.map(function (_, i) { return i; }));
    const receiverOf = [];
    order.forEach(function (idx, i) { receiverOf[idx] = order[(i + 1) % order.length]; });

    // Stored in registry order (NOT cycle order) so the list order leaks nothing.
    const assignments = registry.map(function (e, idx) {
      return {
        santa: e.name,
        encrypted_receiver_b64: seal_(registry[receiverOf[idx]].name, toU8_(Utilities.base64Decode(e.public_key_b64)))
      };
    });
    save_('assignments', assignments);
    return getState();
  });
}

/**
 * Reset everything. Run this from the Apps Script editor (Run ▶ clearAll).
 * Visitors calling it through the web app are rejected.
 * Also wipes data written by the older client-side version of this app.
 */
function clearAll() {
  const active = Session.getActiveUser().getEmail();
  const owner = Session.getEffectiveUser().getEmail();
  if (!active || active !== owner) throw new Error('Only the owner can clear data.');
  PROPS.deleteAllProperties();
}
