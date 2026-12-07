/**
 * Post-quantum keys and signatures for Hive (PROTOTYPE, matches hived's hive/protocol/pq_signatures.hpp).
 *
 * - Signing keys are ML-DSA-44 (FIPS 204), memo keys ML-KEM-768 (FIPS 203). A private key is a 32-byte seed,
 *   written as `PQMLDSA44_<hex>` or `PQMLKEM768_<hex>` (the form cli_wallet prints and imports).
 * - On chain a key is named by a 33-byte commitment in an ordinary public key slot: tag || sha256(tag || public key),
 *   tag 0x10 for a signing key, 0x20 for a memo key. As text it looks like any other key ("STM...").
 * - The 1312-byte public key goes on chain once, in a key registration of the first transaction the key signs
 *   (a memo key in the transaction that makes it the memo key); later signatures name it by commitment only.
 * - Every use has its own FIPS 204 context string, so a signature made for one purpose never passes for another.
 *
 * Everything here is deterministic and byte-for-byte compatible with hived and cli_wallet.
 */
import createHash from 'create-hash';
import PrivateKey from '../ecc/src/key_private';
import PublicKey from '../ecc/src/key_public';

const noble = require('./vendor/noble-pq');

export const TAG_MLDSA44 = 0x10;
export const TAG_MLKEM768 = 0x20;
export const PRIVATE_KEY_PREFIX = 'PQMLDSA44_';
export const MEMO_PRIVATE_KEY_PREFIX = 'PQMLKEM768_';
export const MLDSA44_PUBLIC_KEY_SIZE = 1312;
export const MLDSA44_SIGNATURE_SIZE = 2420;
export const MLKEM768_PUBLIC_KEY_SIZE = 1184;
export const MLKEM768_CIPHERTEXT_SIZE = 1088;

export const CONTEXT = {
  transaction: 'hive-transaction-v1',
  message: 'hive-message-v1',
  block: 'hive-block-v1',
};

const toBuffer = (data) => {
  if (Buffer.isBuffer(data)) return data;
  if (data instanceof Uint8Array) return Buffer.from(data.buffer, data.byteOffset, data.byteLength);
  if (typeof data === 'string') return Buffer.from(data, 'utf8');
  throw new TypeError('expected a Buffer, Uint8Array or string');
};

export function sha256(...parts) {
  const h = createHash('sha256');
  parts.forEach(p => h.update(toBuffer(p)));
  return h.digest();
}

export function sha512(...parts) {
  const h = createHash('sha512');
  parts.forEach(p => h.update(toBuffer(p)));
  return h.digest();
}

const contextBytes = name => new Uint8Array(Buffer.from(CONTEXT[name], 'utf8'));

/** 33-byte commitment: tag || sha256(tag || key) */
export function commitment(tag, key) {
  const t = Buffer.from([tag]);
  return Buffer.concat([t, sha256(t, key)]);
}

/** true if key (PublicKey, 33-byte Buffer or "STM..." string) is a post-quantum signing key commitment */
export function isPqKeyCommitment(key) {
  return tagOf(key) === TAG_MLDSA44;
}

/** true if key is a post-quantum memo key commitment */
export function isPqMemoKeyCommitment(key) {
  return tagOf(key) === TAG_MLKEM768;
}

function tagOf(key) {
  try {
    const buf = keyBuffer(key);
    return buf[0];
  } catch (e) {
    return undefined;
  }
}

/** 33-byte buffer of a public key or commitment given as PublicKey, Buffer or string */
export function keyBuffer(key) {
  if (Buffer.isBuffer(key)) return key;
  if (key instanceof PublicKey) return key.toBuffer();
  if (typeof key === 'string') return PublicKey.fromStringOrThrow(key).toBuffer();
  throw new TypeError('expected a public key');
}

/** a commitment as PublicKey (its string form is what authorities and memo keys show) */
export function commitmentToPublicKey(buf) {
  return PublicKey.fromBuffer(buf);
}

function seedFrom(text, prefix) {
  if (typeof text !== 'string' || text.indexOf(prefix) !== 0 || text.length !== prefix.length + 64 ||
      !/^[0-9a-fA-F]{64}$/.test(text.slice(prefix.length)))
    throw new Error(`Invalid post-quantum private key, expected ${prefix} followed by 64 hex digits`);
  return Buffer.from(text.slice(prefix.length), 'hex');
}

function ecSecret(key) {
  const k = typeof key === 'string' ? PrivateKey.fromWif(key) : key;
  return k.toBuffer();
}

/** ML-DSA-44 signing key (the 32-byte FIPS 204 key generation seed) */
export class PqPrivateKey {
  constructor(seed) {
    seed = toBuffer(seed);
    if (seed.length !== 32) throw new Error('A post-quantum private key is a 32-byte seed');
    this.seed = Buffer.from(seed);
  }

  static isPqPrivateKey(o) {
    return o instanceof PqPrivateKey || (typeof o === 'string' && o.indexOf(PRIVATE_KEY_PREFIX) === 0);
  }

  static fromString(text) {
    return new PqPrivateKey(seedFrom(text, PRIVATE_KEY_PREFIX));
  }

  static from(o) {
    return o instanceof PqPrivateKey ? o : PqPrivateKey.fromString(o);
  }

  /** like the role keys (account + role + password), in a separate domain: the secp256k1 key reveals nothing */
  static fromLogin(account, password, role = 'posting') {
    return new PqPrivateKey(sha256('hive-pq-mldsa44-password-v1', account + role + password));
  }

  /** "post-quantum twin" of a secp256k1 key: only safe to register while secp256k1 is unbroken */
  static fromTwin(ecPrivateKey) {
    return new PqPrivateKey(sha256('hive-pq-mldsa44-twin-v1', ecSecret(ecPrivateKey)));
  }

  toString() {
    return PRIVATE_KEY_PREFIX + this.seed.toString('hex');
  }

  _keys() {
    return noble.ml_dsa44.keygen(new Uint8Array(this.seed));
  }

  /** 1312-byte ML-DSA-44 public key */
  get publicKey() {
    if (!this._publicKey) this._publicKey = Buffer.from(this._keys().publicKey);
    return this._publicKey;
  }

  /** 33-byte commitment (what authorities list) */
  get commitment() {
    return commitment(TAG_MLDSA44, this.publicKey);
  }

  /** the commitment as PublicKey (toString() gives "STM...") */
  toPublicKey() {
    return commitmentToPublicKey(this.commitment);
  }

  /** deterministic FIPS 204 signature of bytes under the named context ('transaction', 'message', 'block') */
  sign(bytes, context) {
    const { secretKey } = this._keys();
    try {
      return Buffer.from(noble.ml_dsa44.sign(new Uint8Array(toBuffer(bytes)), secretKey,
        { context: contextBytes(context), extraEntropy: false }));
    } finally {
      secretKey.fill(0);
    }
  }
}

/** true if signature is a valid ML-DSA-44 signature of bytes by publicKey under the named context */
export function verify(publicKey, bytes, signature, context) {
  try {
    return noble.ml_dsa44.verify(new Uint8Array(toBuffer(signature)), new Uint8Array(toBuffer(bytes)),
      new Uint8Array(toBuffer(publicKey)), { context: contextBytes(context) });
  } catch (e) {
    return false;
  }
}

/** ML-KEM-768 memo key (a 32-byte seed; FIPS 203 key generation takes sha512("hive-pq-mlkem768-keygen-v1" || seed)) */
export class PqMemoPrivateKey {
  constructor(seed) {
    seed = toBuffer(seed);
    if (seed.length !== 32) throw new Error('A post-quantum memo key is a 32-byte seed');
    this.seed = Buffer.from(seed);
  }

  static isPqMemoPrivateKey(o) {
    return o instanceof PqMemoPrivateKey || (typeof o === 'string' && o.indexOf(MEMO_PRIVATE_KEY_PREFIX) === 0);
  }

  static fromString(text) {
    return new PqMemoPrivateKey(seedFrom(text, MEMO_PRIVATE_KEY_PREFIX));
  }

  static from(o) {
    return o instanceof PqMemoPrivateKey ? o : PqMemoPrivateKey.fromString(o);
  }

  static fromLogin(account, password) {
    return new PqMemoPrivateKey(sha256('hive-pq-mlkem768-password-v1', account + 'memo' + password));
  }

  static fromTwin(ecPrivateKey) {
    return new PqMemoPrivateKey(sha256('hive-pq-mlkem768-twin-v1', ecSecret(ecPrivateKey)));
  }

  toString() {
    return MEMO_PRIVATE_KEY_PREFIX + this.seed.toString('hex');
  }

  _keys() {
    return noble.ml_kem768.keygen(new Uint8Array(sha512('hive-pq-mlkem768-keygen-v1', this.seed)));
  }

  /** 1184-byte ML-KEM-768 public (encapsulation) key */
  get publicKey() {
    if (!this._publicKey) this._publicKey = Buffer.from(this._keys().publicKey);
    return this._publicKey;
  }

  get commitment() {
    return commitment(TAG_MLKEM768, this.publicKey);
  }

  toPublicKey() {
    return commitmentToPublicKey(this.commitment);
  }

  decapsulate(ciphertext) {
    const { secretKey } = this._keys();
    try {
      return Buffer.from(noble.ml_kem768.decapsulate(new Uint8Array(toBuffer(ciphertext)), secretKey));
    } finally {
      secretKey.fill(0);
    }
  }

  /** secp256k1 key for writing classic memos to accounts that have no post-quantum memo key */
  companionKey() {
    return PrivateKey.fromBuffer(sha256('hive-pq-mlkem768-companion-v1', this.seed));
  }
}

/** FIPS 203 encapsulation to a memo public key with the given 32 random bytes: { cipherText, sharedSecret } */
export function encapsulate(memoPublicKey, randomness) {
  const r = noble.ml_kem768.encapsulate(new Uint8Array(toBuffer(memoPublicKey)), new Uint8Array(toBuffer(randomness)));
  return { cipherText: Buffer.from(r.cipherText), sharedSecret: Buffer.from(r.sharedSecret) };
}

// --- binary helpers ------------------------------------------------------------------------------------------------

export function writeVarint(n) {
  const out = [];
  do {
    let b = n & 0x7f;
    n = Math.floor(n / 128);
    if (n > 0) b |= 0x80;
    out.push(b);
  } while (n > 0);
  return Buffer.from(out);
}

export function readVarint(buf, pos) {
  let n = 0, shift = 0, b;
  do {
    if (pos.offset >= buf.length) throw new Error('Unexpected end of data');
    b = buf[pos.offset++];
    n += (b & 0x7f) * Math.pow(2, shift);
    shift += 7;
  } while (b & 0x80);
  return n;
}

function readBytes(buf, pos, n) {
  if (pos.offset + n > buf.length) throw new Error('Unexpected end of data');
  const r = buf.slice(pos.offset, pos.offset + n);
  pos.offset += n;
  return r;
}

// --- message signatures ("log in with Hive", proofs of account ownership) -------------------------------------------

/**
 * Signs a 32-byte digest (usually sha256 of the message) with a post-quantum key: hex of hived's pq_message_signature
 * (signer commitment, optional public key, ML-DSA-44 signature under context "hive-message-v1").
 */
export function signMessageDigest(digest, key, includePublicKey = true) {
  key = PqPrivateKey.from(key);
  digest = toBuffer(digest);
  if (digest.length !== 32) throw new Error('digest must be 32 bytes');
  const parts = [key.commitment];
  if (includePublicKey) parts.push(Buffer.from([1]), writeVarint(0), key.publicKey);
  else parts.push(Buffer.from([0]));
  parts.push(writeVarint(0), key.sign(digest, 'message'));
  return Buffer.concat(parts).toString('hex');
}

/** parses a message signature: { signer: Buffer(33), publicKey: Buffer|null, signature: Buffer } */
export function parseMessageSignature(hex) {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex))
    throw new Error('Not a post-quantum message signature');
  const buf = Buffer.from(hex, 'hex');
  const pos = { offset: 0 };
  const signer = readBytes(buf, pos, 33);
  const hasKey = readBytes(buf, pos, 1)[0];
  let publicKey = null;
  if (hasKey) {
    if (readVarint(buf, pos) !== 0) throw new Error('Unknown post-quantum key scheme');
    publicKey = readBytes(buf, pos, MLDSA44_PUBLIC_KEY_SIZE);
  }
  if (readVarint(buf, pos) !== 0) throw new Error('Unknown post-quantum signature scheme');
  const signature = readBytes(buf, pos, MLDSA44_SIGNATURE_SIZE);
  if (pos.offset !== buf.length) throw new Error('Trailing bytes after the post-quantum message signature');
  return { signer, publicKey, signature };
}

/**
 * Verifies a message signature over a 32-byte digest and returns the signer commitment as PublicKey, or throws.
 * publicKey (1312 bytes) is needed when the signature does not carry it (look it up with find_pq_public_keys).
 */
export function verifyMessageDigest(digest, hex, publicKey = null) {
  const sig = parseMessageSignature(hex);
  if (sig.signer[0] !== TAG_MLDSA44) throw new Error('Message signer is not a post-quantum signing key commitment');
  const key = sig.publicKey || (publicKey && toBuffer(publicKey));
  if (!key) throw new Error('Unknown post-quantum key: the message signature has to include its public key');
  if (!commitment(TAG_MLDSA44, key).equals(sig.signer))
    throw new Error('Public key in the message signature does not match its signer');
  if (!verify(key, digest, sig.signature, 'message')) throw new Error('Invalid post-quantum message signature');
  return commitmentToPublicKey(sig.signer);
}

// --- transaction extensions (hived's transaction_extension static_variant) -----------------------------------------

export const EXTENSION_TAGS = {
  void_t: 0,
  pq_signatures_extension: 1,
  pq_key_registration_extension: 2,
  pq_signers_extension: 3,
};
const EXTENSION_NAMES = Object.keys(EXTENSION_TAGS);
const KEY_TYPES = ['mldsa44_public_key', 'mlkem768_public_key'];
const KEY_SIZES = [MLDSA44_PUBLIC_KEY_SIZE, MLKEM768_PUBLIC_KEY_SIZE];

const hexOf = v => (Buffer.isBuffer(v) || v instanceof Uint8Array) ? toBuffer(v).toString('hex') : v;

function variantTag(type, names) {
  const tag = typeof type === 'number' ? type : names.indexOf(type);
  if (tag < 0 || tag >= names.length) throw new Error(`Unknown variant type ${type}`);
  return tag;
}

/** extension in the node's JSON form: { type: name, value: {...} } (an array [name, value] is accepted too) */
export function normalizeExtension(e) {
  if (Array.isArray(e)) e = { type: e[0], value: e[1] };
  const tag = variantTag(e.type, EXTENSION_NAMES);
  return { type: EXTENSION_NAMES[tag], value: e.value || {} };
}

function extensionTag(e) {
  return EXTENSION_TAGS[normalizeExtension(e).type];
}

/** packed extension (variant tag and value) */
export function packExtension(e) {
  e = normalizeExtension(e);
  const tag = EXTENSION_TAGS[e.type];
  const parts = [writeVarint(tag)];
  if (e.type === 'pq_signatures_extension') {
    const sigs = e.value.signatures || [];
    parts.push(writeVarint(sigs.length));
    sigs.forEach(s => {
      const n = Array.isArray(s) ? { type: s[0], value: s[1] } : s;
      if (variantTag(n.type, ['mldsa44_signature']) !== 0) throw new Error('Unknown post-quantum signature scheme');
      const bytes = Buffer.from(hexOf(n.value.signature), 'hex');
      if (bytes.length !== MLDSA44_SIGNATURE_SIZE) throw new Error('Malformed ML-DSA-44 signature');
      parts.push(writeVarint(0), bytes);
    });
  } else if (e.type === 'pq_key_registration_extension') {
    const keys = e.value.keys || [];
    parts.push(writeVarint(keys.length));
    keys.forEach(k => {
      const n = Array.isArray(k) ? { type: k[0], value: k[1] } : k;
      const kt = variantTag(n.type, KEY_TYPES);
      const bytes = Buffer.from(hexOf(n.value.key), 'hex');
      if (bytes.length !== KEY_SIZES[kt]) throw new Error(`Malformed ${KEY_TYPES[kt]}`);
      parts.push(writeVarint(kt), bytes);
    });
  } else if (e.type === 'pq_signers_extension') {
    const keys = e.value.keys || [];
    parts.push(writeVarint(keys.length));
    keys.forEach(k => parts.push(keyBuffer(k)));
  }
  return Buffer.concat(parts);
}

/** reads one extension (variant tag and value) at pos */
export function unpackExtension(buf, pos) {
  const tag = readVarint(buf, pos);
  const type = EXTENSION_NAMES[tag];
  if (!type) throw new Error(`Unknown transaction extension ${tag}`);
  if (type === 'void_t') return { type, value: {} };
  const n = readVarint(buf, pos);
  const items = [];
  for (let i = 0; i < n; ++i) {
    if (type === 'pq_signatures_extension') {
      if (readVarint(buf, pos) !== 0) throw new Error('Unknown post-quantum signature scheme');
      items.push({ type: 'mldsa44_signature', value: { signature: readBytes(buf, pos, MLDSA44_SIGNATURE_SIZE).toString('hex') } });
    } else if (type === 'pq_key_registration_extension') {
      const kt = readVarint(buf, pos);
      if (!KEY_TYPES[kt]) throw new Error('Unknown post-quantum key scheme');
      items.push({ type: KEY_TYPES[kt], value: { key: readBytes(buf, pos, KEY_SIZES[kt]).toString('hex') } });
    } else {
      items.push(commitmentToPublicKey(readBytes(buf, pos, 33)).toString());
    }
  }
  return { type, value: type === 'pq_signatures_extension' ? { signatures: items } : { keys: items } };
}

/** extensions sorted like hived's flat_set (by variant tag; at most one of each) */
export function sortExtensions(extensions) {
  const sorted = (extensions || []).map(normalizeExtension).sort((a, b) => extensionTag(a) - extensionTag(b));
  for (let i = 1; i < sorted.length; ++i)
    if (sorted[i].type === sorted[i - 1].type) throw new Error(`Duplicate transaction extension ${sorted[i].type}`);
  return sorted;
}

/** serializer type for the `extensions` field of a transaction (same interface as the other serializer types) */
export const transactionExtensionsType = {
  fromByteBuffer(b) {
    const count = b.readVarint32();
    const result = [];
    for (let i = 0; i < count; ++i) {
      // the extension's length is not stored: decode from the remaining bytes and advance by what was read
      const rest = Buffer.from(b.copy(b.offset, b.limit).toBinary(), 'binary');
      const pos = { offset: 0 };
      result.push(unpackExtension(rest, pos));
      b.skip(pos.offset);
    }
    return result;
  },
  appendByteBuffer(b, object) {
    const sorted = sortExtensions(object);
    b.writeVarint32(sorted.length);
    sorted.forEach(e => b.append(packExtension(e).toString('binary'), 'binary'));
  },
  fromObject(object) {
    return sortExtensions(object);
  },
  toObject(object, debug = {}) {
    if (debug.use_default && object === undefined) return [];
    return sortExtensions(object).map(e => {
      // round trip through the binary form, so every field comes out in the node's JSON form
      const pos = { offset: 0 };
      return unpackExtension(packExtension(e), pos);
    });
  },
};

const findExtension = (extensions, type) => (extensions || []).map(normalizeExtension).find(e => e.type === type);

/** the extensions without signer list and signatures: what transaction id and signature digest are computed from */
export function extensionsWithoutSigningData(extensions) {
  return (extensions || []).map(normalizeExtension)
    .filter(e => e.type !== 'pq_signatures_extension' && e.type !== 'pq_signers_extension');
}

/** registered-in-this-transaction keys plus key (signing or memo key), as a new extensions array */
export function addKeyRegistration(extensions, key) {
  const exts = (extensions || []).map(normalizeExtension);
  let reg = exts.find(e => e.type === 'pq_key_registration_extension');
  if (!reg) {
    reg = { type: 'pq_key_registration_extension', value: { keys: [] } };
    exts.push(reg);
  }
  const entry = key instanceof PqMemoPrivateKey || PqMemoPrivateKey.isPqMemoPrivateKey(key)
    ? { type: 'mlkem768_public_key', value: { key: PqMemoPrivateKey.from(key).publicKey.toString('hex') } }
    : (key && key.length === MLKEM768_PUBLIC_KEY_SIZE)
      ? { type: 'mlkem768_public_key', value: { key: toBuffer(key).toString('hex') } }
      : { type: 'mldsa44_public_key', value: { key: PqPrivateKey.from(key).publicKey.toString('hex') } };
  reg.value = { keys: (reg.value.keys || []).concat([entry]) };
  return sortExtensions(exts);
}

/**
 * Adds a signature by key over sigDigest (sha256(chain id || transaction without signer list and signatures)):
 * the commitment goes to the end of the signer list, the signature to the end of the signatures.
 */
export function addSignature(extensions, sigDigest, key) {
  key = PqPrivateKey.from(key);
  const exts = (extensions || []).map(normalizeExtension);
  const signers = findExtension(exts, 'pq_signers_extension');
  const sigs = findExtension(exts, 'pq_signatures_extension');
  const others = exts.filter(e => e.type !== 'pq_signers_extension' && e.type !== 'pq_signatures_extension');
  const keys = (signers ? signers.value.keys : []).concat([key.toPublicKey().toString()]);
  const signatures = (sigs ? sigs.value.signatures : []).concat([
    { type: 'mldsa44_signature', value: { signature: key.sign(sigDigest, 'transaction').toString('hex') } }]);
  return sortExtensions(others.concat([
    { type: 'pq_signers_extension', value: { keys } },
    { type: 'pq_signatures_extension', value: { signatures } },
  ]));
}

/** commitments (strings) of the post-quantum keys a transaction registers itself */
export function registeredKeys(extensions) {
  const reg = findExtension(extensions, 'pq_key_registration_extension');
  if (!reg) return [];
  return reg.value.keys.map(k => {
    const n = Array.isArray(k) ? { type: k[0], value: k[1] } : k;
    const kt = variantTag(n.type, KEY_TYPES);
    return commitmentToPublicKey(commitment(kt === 0 ? TAG_MLDSA44 : TAG_MLKEM768, Buffer.from(hexOf(n.value.key), 'hex'))).toString();
  });
}
