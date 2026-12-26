// secp256k1 ECDSA signature checking, as used by OP_CHECKSIG in Bitcoin 0.1.0.
// Plain JavaScript with BigInt, no dependencies. Verification only.

const P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const G = {
  x: 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n,
  y: 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n,
};

function mod(a, m) { const r = a % m; return r >= 0n ? r : r + m; }

function inv(a, m) {
  let [old_r, r] = [mod(a, m), m];
  let [old_s, s] = [1n, 0n];
  while (r !== 0n) {
    const q = old_r / r;
    [old_r, r] = [r, old_r - q * r];
    [old_s, s] = [s, old_s - q * s];
  }
  if (old_r !== 1n) throw new Error('not invertible');
  return mod(old_s, m);
}

function add(p, q) {
  if (p === null) return q;
  if (q === null) return p;
  if (p.x === q.x && mod(p.y + q.y, P) === 0n) return null;
  let l;
  if (p.x === q.x && p.y === q.y) l = mod(3n * p.x * p.x * inv(2n * p.y, P), P);
  else l = mod((q.y - p.y) * inv(q.x - p.x, P), P);
  const x = mod(l * l - p.x - q.x, P);
  return { x, y: mod(l * (p.x - x) - p.y, P) };
}

function mul(k, p) {
  let r = null;
  let a = p;
  while (k > 0n) {
    if (k & 1n) r = add(r, a);
    a = add(a, a);
    k >>= 1n;
  }
  return r;
}

function bytesToBig(b) {
  let n = 0n;
  for (const x of b) n = (n << 8n) | BigInt(x);
  return n;
}

function onCurve(p) {
  return mod(p.y * p.y - (p.x * p.x * p.x + 7n), P) === 0n;
}

// Public key: 65-byte uncompressed (04 x y) or 33-byte compressed (02/03 x).
export function parsePubKey(b) {
  if (b.length === 65 && b[0] === 0x04) {
    const p = { x: bytesToBig(b.slice(1, 33)), y: bytesToBig(b.slice(33, 65)) };
    if (p.x >= P || p.y >= P || !onCurve(p)) return null;
    return p;
  }
  if (b.length === 33 && (b[0] === 0x02 || b[0] === 0x03)) {
    const x = bytesToBig(b.slice(1));
    if (x >= P) return null;
    const y2 = mod(x * x * x + 7n, P);
    let y = powMod(y2, (P + 1n) / 4n, P);
    if (mod(y * y, P) !== y2) return null;
    if ((y & 1n) !== BigInt(b[0] & 1)) y = P - y;
    return { x, y };
  }
  return null;
}

function powMod(b, e, m) {
  let r = 1n;
  b = mod(b, m);
  while (e > 0n) {
    if (e & 1n) r = (r * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return r;
}

// Strict DER check, as OpenSSL's ECDSA_verify reads it.
export function parseDer(sig) {
  let i = 0;
  if (sig.length < 8 || sig[i++] !== 0x30) return null;
  const len = sig[i++];
  if (len & 0x80) return null;
  if (len !== sig.length - i) return null;
  const readInt = () => {
    if (sig[i++] !== 0x02) return null;
    const l = sig[i++];
    if (l === 0 || l & 0x80 || i + l > sig.length) return null;
    const b = sig.slice(i, i + l);
    i += l;
    if (b[0] & 0x80) return null; // negative
    if (l > 1 && b[0] === 0 && !(b[1] & 0x80)) return null; // extra padding
    return bytesToBig(b);
  };
  const r = readInt();
  if (r === null) return null;
  const s = readInt();
  if (s === null) return null;
  if (i !== sig.length) return null;
  return { r, s };
}

// hashBytes: 32-byte message hash in internal byte order.
export function verifyEcdsa(hashBytes, sigDer, pubBytes) {
  const Q = parsePubKey(pubBytes);
  if (!Q) return false;
  const rs = parseDer(sigDer);
  if (!rs) return false;
  const { r, s } = rs;
  if (r <= 0n || r >= N || s <= 0n || s >= N) return false;
  const z = bytesToBig(hashBytes);
  const w = inv(s, N);
  const u1 = mod(z * w, N);
  const u2 = mod(r * w, N);
  const R = add(mul(u1, G), mul(u2, Q));
  if (R === null) return false;
  return mod(R.x, N) === r;
}
