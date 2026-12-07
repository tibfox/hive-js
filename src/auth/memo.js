
import ByteBuffer from 'bytebuffer'
import assert from 'assert'
import base58 from 'bs58'
import secureRandom from 'secure-random'
import crypto from 'browserify-aes'
import {Aes, PrivateKey, PublicKey} from './ecc'
import {ops} from './serializer'
import * as pq from './pq'

const encMemo = ops.encrypted_memo
const Long = ByteBuffer.Long

/**
    Some fields are only required if the memo is marked for decryption (starts with a hash).
    @arg {string|PrivateKey} private_key - WIF or PrivateKey object
    @arg {string} memo - plain text is returned, hash prefix base58 is decrypted
    @return {string} - utf8 decoded string (hash prefix)
*/
export function decode(private_key, memo) {
    assert(memo, 'memo is required')
    assert.equal(typeof memo, 'string', 'memo')
    if(!/^#/.test(memo)) return memo
    if(isPqMemo(memo)) return decodePq(private_key, memo)
    memo = memo.substring(1)

    assert(private_key, 'private_key is required')
    checkEncryption()

    // a post-quantum memo key reads classic memos with its companion secp256k1 key
    if(pq.PqMemoPrivateKey.isPqMemoPrivateKey(private_key))
        private_key = pq.PqMemoPrivateKey.from(private_key).companionKey()
    private_key = toPrivateObj(private_key)

    memo = base58.decode(memo)
    memo = encMemo.fromBuffer(new Buffer(memo, 'binary'))

    const {from, to, nonce, check, encrypted} = memo
    const pubkey = private_key.toPublicKey().toString()
    const otherpub = pubkey === from.toString() ? to.toString() : from.toString()
    memo = Aes.decrypt(private_key, otherpub, nonce, encrypted, check)

    // remove varint length prefix
    const mbuf = ByteBuffer.fromBinary(memo.toString('binary'), ByteBuffer.DEFAULT_CAPACITY, ByteBuffer.LITTLE_ENDIAN)
    try {
        mbuf.mark()
        return '#' + mbuf.readVString()
    } catch(e) {
        mbuf.reset()
        // Sender did not length-prefix the memo
        memo = new Buffer(mbuf.toString('binary'), 'binary').toString('utf-8')
        return '#' + memo
    }
}

/**
    Some fields are only required if the memo is marked for encryption (starts with a hash).
    @arg {string|PrivateKey} private_key - WIF or PrivateKey object
    @arg {string|PublicKey} public_key - Recipient
    @arg {string} memo - plain text is returned, hash prefix text is encrypted
    @arg {string} [testNonce = undefined] - just for testing
    @return {string} - base64 decoded string (or plain text)
*/
export function encode(private_key, public_key, memo, testNonce) {
    assert(memo, 'memo is required')
    assert.equal(typeof memo, 'string', 'memo')
    if(!/^#/.test(memo)) return memo
    assert(public_key, 'public_key is required')
    if(pq.isPqMemoKeyCommitment(public_key.toString()))
        throw new Error('The recipient has a post-quantum memo key: use encodePq with its public key, or encodeForAccount')
    memo = memo.substring(1)

    assert(private_key, 'private_key is required')
    checkEncryption()

    // a post-quantum memo key writes classic memos with its companion secp256k1 key
    if(pq.PqMemoPrivateKey.isPqMemoPrivateKey(private_key))
        private_key = pq.PqMemoPrivateKey.from(private_key).companionKey()
    private_key = toPrivateObj(private_key)
    public_key = toPublicObj(public_key)

    const mbuf = new ByteBuffer(ByteBuffer.DEFAULT_CAPACITY, ByteBuffer.LITTLE_ENDIAN)
    mbuf.writeVString(memo)
    memo = new Buffer(mbuf.copy(0, mbuf.offset).toBinary(), 'binary')

    const {nonce, message, checksum} = Aes.encrypt(private_key, public_key, memo, testNonce)
    memo = encMemo.fromObject({
        from: private_key.toPublicKey(),
        to: public_key,
        nonce,
        check: checksum,
        encrypted: message
    })
    // serialize
    memo = encMemo.toBuffer(memo)
    return '#' + base58.encode(new Buffer(memo, 'binary'))
}

/** Get public keys of both sender and receiver */
export function getPubKeys(memo) {
  assert(memo, 'memo is required')
  assert.equal(typeof memo, 'string', 'memo')
  if(!/^#/.test(memo)) return []
  memo = memo.substring(1)

  checkEncryption()

  memo = base58.decode(memo)
  memo = encMemo.fromBuffer(new Buffer(memo, 'binary'))

  const {from, to} = memo

  return [from.toString(), to.toString()]
}

// --- post-quantum memos (matches hived's hive::protocol::crypto_memo::encrypt_pq / decrypt_pq) ----------------------
//
// Same text form and field layout as other memos ("#" + base58 of from, to, nonce, check, encrypted), with `to` the
// recipient's ML-KEM-768 memo key commitment and `encrypted` = ML-KEM ciphertext (1088) || sender copy (32) || AES.

const PQ_MEMO_HEADER = pq.MLKEM768_CIPHERTEXT_SIZE + 32

/** true if memo (starting with #) is a post-quantum memo */
export function isPqMemo(memo) {
    if(typeof memo !== 'string' || !/^#/.test(memo)) return false
    try {
        const m = encMemo.fromBuffer(new Buffer(base58.decode(memo.substring(1)), 'binary'))
        return pq.isPqMemoKeyCommitment(m.to.toBuffer()) && m.encrypted.length > PQ_MEMO_HEADER
    } catch(e) {
        return false
    }
}

function nonceBuffer(nonce) {
    const b = new ByteBuffer(8, ByteBuffer.LITTLE_ENDIAN)
    b.writeUint64(Long.isLong(nonce) ? nonce : Long.fromString(String(nonce), true))
    return new Buffer(b.copy(0, 8).toBinary(), 'binary')
}

function pqMemoKeys(ss, ct, from, to, nonce) {
    const shared = pq.sha512('hive-memo-mlkem768-v1', ss, ct, from, to)
    const encryption_key = pq.sha512(nonceBuffer(nonce), shared)
    const check = pq.sha256(encryption_key).readUInt32LE(0)
    return { key: encryption_key.slice(0, 32), iv: encryption_key.slice(32, 48), check }
}

function senderMask(secret, nonce, ct) {
    return pq.sha256('hive-memo-mlkem768-sender-v1', secret, nonceBuffer(nonce), ct)
}

const xor32 = (a, b) => { const r = new Buffer(32); for(let i = 0; i < 32; ++i) r[i] = a[i] ^ b[i]; return r }

/** the memo key a private key stands for (as `from`) and the 32-byte secret behind it */
function senderOf(private_key) {
    if(pq.PqMemoPrivateKey.isPqMemoPrivateKey(private_key)) {
        const k = pq.PqMemoPrivateKey.from(private_key)
        return { publicKey: k.commitment, secret: k.seed }
    }
    const k = toPrivateObj(private_key)
    return { publicKey: k.toPublicKey().toBuffer(), secret: k.toBuffer() }
}

function newNonce() {
    const r = secureRandom.randomUint8Array(2)
    return Long.fromNumber(Date.now(), true).shiftLeft(16).or(Long.fromNumber(r[0] << 8 | r[1], true)).toString()
}

/**
    Encrypts memo (starting with #) to a post-quantum memo key.
    @arg {string|PrivateKey} private_key - the sender's memo key: WIF (secp256k1) or PQMLKEM768_... (post-quantum)
    @arg {Buffer|string} recipient_key - the recipient's ML-KEM-768 public key (1184 bytes, or hex), from
         database_api.find_pq_public_keys with include_public_keys (see encodeForAccount)
    @arg {object} [test] - { nonce, randomness } for reproducible tests only
*/
export function encodePq(private_key, recipient_key, memo, test = {}) {
    assert(memo, 'memo is required')
    assert.equal(typeof memo, 'string', 'memo')
    if(!/^#/.test(memo)) return memo
    const recipient = typeof recipient_key === 'string' ? new Buffer(recipient_key, 'hex') : new Buffer(recipient_key)
    assert.equal(recipient.length, pq.MLKEM768_PUBLIC_KEY_SIZE, 'recipient_key must be an ML-KEM-768 public key')
    const from = senderOf(private_key)
    const to = pq.commitment(pq.TAG_MLKEM768, recipient)
    const nonce = test.nonce !== undefined ? String(test.nonce) : newNonce()
    const randomness = test.randomness ? new Buffer(test.randomness) : new Buffer(secureRandom.randomUint8Array(32))

    const { cipherText, sharedSecret } = pq.encapsulate(recipient, randomness)
    const { key, iv, check } = pqMemoKeys(sharedSecret, cipherText, from.publicKey, to, nonce)
    const senderCopy = xor32(sharedSecret, senderMask(from.secret, nonce, cipherText))

    const mbuf = new ByteBuffer(ByteBuffer.DEFAULT_CAPACITY, ByteBuffer.LITTLE_ENDIAN)
    mbuf.writeVString(memo.substring(1))
    const plain = new Buffer(mbuf.copy(0, mbuf.offset).toBinary(), 'binary')
    const cipher = crypto.createCipheriv('aes-256-cbc', key, iv)
    const body = Buffer.concat([cipher.update(plain), cipher.final()])

    const packed = encMemo.toBuffer(encMemo.fromObject({
        from: PublicKey.fromBuffer(from.publicKey),
        to: PublicKey.fromBuffer(to),
        nonce,
        check,
        encrypted: Buffer.concat([cipherText, senderCopy, body])
    }))
    return '#' + base58.encode(new Buffer(packed, 'binary'))
}

/** Decrypts a post-quantum memo with the recipient's PQMLKEM768_ key or the sender's memo key; throws if neither fits */
export function decodePq(private_key, memo) {
    assert(private_key, 'private_key is required')
    const m = encMemo.fromBuffer(new Buffer(base58.decode(memo.substring(1)), 'binary'))
    const from = m.from.toBuffer(), to = m.to.toBuffer()
    const encrypted = new Buffer(m.encrypted, 'binary')
    const ct = encrypted.slice(0, pq.MLKEM768_CIPHERTEXT_SIZE)
    const copy = encrypted.slice(pq.MLKEM768_CIPHERTEXT_SIZE, PQ_MEMO_HEADER)
    const body = encrypted.slice(PQ_MEMO_HEADER)
    const nonce = m.nonce.toString()

    let ss
    if(pq.PqMemoPrivateKey.isPqMemoPrivateKey(private_key) && pq.PqMemoPrivateKey.from(private_key).commitment.equals(to)) {
        ss = pq.PqMemoPrivateKey.from(private_key).decapsulate(ct)
    } else {
        const sender = senderOf(private_key)
        if(!sender.publicKey.equals(from)) throw new Error('This key can not read the memo')
        ss = xor32(copy, senderMask(sender.secret, nonce, ct))
    }
    const { key, iv, check } = pqMemoKeys(ss, ct, from, to, nonce)
    if(check !== m.check) throw new Error('Invalid key')
    const decipher = crypto.createDecipheriv('aes-256-cbc', key, iv)
    const plain = Buffer.concat([decipher.update(body), decipher.final()])
    const mbuf = ByteBuffer.fromBinary(plain.toString('binary'), ByteBuffer.DEFAULT_CAPACITY, ByteBuffer.LITTLE_ENDIAN)
    return '#' + mbuf.readVString()
}

/**
    Encrypts memo to an account whatever kind of memo key either side has: looks the recipient's memo key up and, for a
    post-quantum memo key, its ML-KEM public key (database_api.find_pq_public_keys). Returns a Promise of the memo.
    @arg {object} api - hive.api
*/
export function encodeForAccount(api, private_key, account, memo) {
    if(!/^#/.test(memo)) return Promise.resolve(memo)
    return api.getAccountsAsync([account]).then(accounts => {
        assert(accounts && accounts.length === 1, `unknown account ${account}`)
        const memo_key = accounts[0].memo_key
        if(!pq.isPqMemoKeyCommitment(memo_key))
            return encode(private_key, memo_key, memo)
        return api.findPqPublicKeysAsync([memo_key], true).then(found => {
            const k = found && found.keys && found.keys.find(x => x.commitment === memo_key)
            if(!k || !k.public_key) throw new Error(`The post-quantum memo key of ${account} is not registered yet`)
            const key = new Buffer(k.public_key, 'hex')
            if(!pq.commitment(pq.TAG_MLKEM768, key).equals(PublicKey.fromStringOrThrow(memo_key).toBuffer()))
                throw new Error('Memo key from the node does not match its commitment')
            return encodePq(private_key, key, memo)
        })
    })
}

let encodeTest = undefined

/**
  Memo encryption has failed in the browser before.  An Error will be thrown
  if a memo can't be encrypted and decrypted.
*/
function checkEncryption() {
  if(encodeTest === undefined) {
    let plaintext;
    encodeTest = true // prevent infinate looping
    try {
      const wif = '5JdeC9P7Pbd1uGdFVEsJ41EkEnADbbHGq6p1BwFxm6txNBsQnsw'
      const pubkey = 'STM8m5UgaFAAYQRuaNejYdS8FVLVp9Ss3K1qAVk5de6F8s3HnVbvA'
      const cyphertext = encode(wif, pubkey, '#memo爱')
      plaintext = decode(wif, cyphertext)
    } catch(e) {
      console.error(e);
    } finally {
      encodeTest = plaintext === '#memo爱'
    }
  }
  if(encodeTest === false)
    throw new Error('This environment does not support encryption.')
}

const toPrivateObj = o => (o ? o.d ? o : PrivateKey.fromWif(o) : o/*null or undefined*/)
const toPublicObj = o => (o ? (o.Q || o.commitment) ? o : PublicKey.fromString(o) : o/*null or undefined*/)
