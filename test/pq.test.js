import assert from 'assert';
import hive from '../src';
import { PrivateKey, PublicKey, Signature, hash } from '../src/auth/ecc';
import * as pq from '../src/auth/pq';
import { encode, decode, encodePq, isPqMemo } from '../src/auth/memo';
import { transaction, signed_transaction } from '../src/auth/serializer/src/operations';

const noble = require('../src/auth/pq/vendor/noble-pq');

describe('hive.auth: post-quantum keys (PROTOTYPE)', () => {
  const hex16 = b => Buffer.from(b).slice(0, 16).toString('hex');

  it('ML-DSA-44 and ML-KEM-768 give the same bytes as the C implementation in hived (mldsa-native, mlkem-native)', () => {
    // known answers computed with hived's vendored C code (fc/vendor/mldsa-native, fc/vendor/mlkem-native)
    const key = new pq.PqPrivateKey(Buffer.alloc(32, 7));
    assert.equal(hex16(key.publicKey), '224c619220720e1a170540ab01a770a4');
    assert.equal(hex16(key.sign(Buffer.from([1, 2, 3]), 'transaction')), '836365af17f83f63f638c759c9498959');
    const kem = noble.ml_kem768.keygen(new Uint8Array(64).fill(9));
    assert.equal(hex16(kem.publicKey), '7f79b2950554702cc684d95a6d692fea');
    const e = pq.encapsulate(kem.publicKey, Buffer.alloc(32, 3));
    assert.equal(hex16(e.cipherText), '8d64188fd833506574ce8c142f5d86b4');
    assert.equal(hex16(e.sharedSecret), '972522ce4ae6b0b8b78c33cac9b937a8');
  });

  it('keys: text form, commitments, derivations', () => {
    const key = pq.PqPrivateKey.fromLogin('alice', 'pw', 'posting');
    assert.equal(key.toString().indexOf('PQMLDSA44_'), 0);
    assert.equal(pq.PqPrivateKey.fromString(key.toString()).seed.toString('hex'), key.seed.toString('hex'));
    assert.equal(key.commitment.length, 33);
    assert.equal(key.commitment[0], 0x10);
    const text = key.toPublicKey().toString();
    assert.equal(text.indexOf('STM'), 0);
    const parsed = PublicKey.fromStringOrThrow(text);
    assert(parsed.isPq());
    assert(parsed.toBuffer().equals(key.commitment));
    assert(pq.isPqKeyCommitment(text) && !pq.isPqMemoKeyCommitment(text));
    // role and password matter, and the secp256k1 role key is unrelated
    assert.notEqual(pq.PqPrivateKey.fromLogin('alice', 'pw', 'active').toString(), key.toString());
    const wif = hive.auth.toWif('alice', 'pw', 'posting');
    assert.notEqual(PrivateKey.fromWif(wif).toBuffer().toString('hex'), key.seed.toString('hex'));
    // twins are deterministic
    assert.equal(pq.PqPrivateKey.fromTwin(wif).toString(), pq.PqPrivateKey.fromTwin(PrivateKey.fromWif(wif)).toString());

    const memo = pq.PqMemoPrivateKey.fromLogin('alice', 'pw');
    assert.equal(memo.toString().indexOf('PQMLKEM768_'), 0);
    assert.equal(memo.publicKey.length, 1184);
    assert.equal(memo.commitment[0], 0x20);
    assert(pq.isPqMemoKeyCommitment(memo.toPublicKey().toString()));
    const keys = hive.auth.getPqPrivateKeys('alice', 'pw', ['posting', 'memo']);
    assert.equal(keys.posting, key.toString());
    assert.equal(keys.postingPubkey, text);
    assert.equal(keys.memo, memo.toString());
    assert.throws(() => pq.PqPrivateKey.fromString('PQMLDSA44_12'), /64 hex digits/);
  });

  it('transaction extensions: binary and JSON form as hived has them', () => {
    const key = new pq.PqPrivateKey(Buffer.alloc(32, 1));
    const memoKey = new pq.PqMemoPrivateKey(Buffer.alloc(32, 2));
    let exts = pq.addKeyRegistration([], key);
    exts = pq.addKeyRegistration(exts, memoKey);
    exts = pq.addSignature(exts, Buffer.alloc(32, 5), key);
    // flat_set order: by variant tag (signatures 1, registration 2, signers 3)
    assert.deepEqual(exts.map(e => e.type), ['pq_signatures_extension', 'pq_key_registration_extension', 'pq_signers_extension']);
    const trx = { ref_block_num: 1, ref_block_prefix: 2, expiration: '2026-12-06T00:00:00', operations: [], extensions: exts };
    const buf = transaction.toBuffer(trx);
    // 2+4+4+1 (header, no operations), 1 (3 extensions), then the extensions
    const expected = 11 + 1 + (1 + 1 + 1 + 2420) + (1 + 1 + 1 + 1312 + 1 + 1184) + (1 + 1 + 33);
    assert.equal(buf.length, expected);
    const back = transaction.toObject(transaction.fromBuffer(buf));
    assert.deepEqual(back.extensions, transaction.toObject(trx).extensions);
    const json = back.extensions;
    assert.equal(json[0].value.signatures[0].type, 'mldsa44_signature');
    assert.equal(json[0].value.signatures[0].value.signature.length, 2 * 2420);
    assert.equal(json[1].value.keys[1].type, 'mlkem768_public_key');
    assert.equal(json[2].value.keys[0], key.toPublicKey().toString());
    assert.deepEqual(pq.registeredKeys(exts), [key.toPublicKey().toString(), memoKey.toPublicKey().toString()]);
    // a transaction without extensions serializes exactly as before
    const plain = { ref_block_num: 1, ref_block_prefix: 2, expiration: '2026-12-06T00:00:00', operations: [], extensions: [] };
    // ref_block_num 1, ref_block_prefix 2, expiration 0x6b14a580 (2026-12-06), 0 operations, 0 extensions
    assert.equal(transaction.toBuffer(plain).toString('hex'), '0100020000008' + '0a5146b' + '00' + '00');
  });

  describe('signTransaction', () => {
    const trx = () => ({
      ref_block_num: 1, ref_block_prefix: 2, expiration: '2026-12-06T00:00:00',
      operations: [['vote', { voter: 'alice', author: 'bob', permlink: 'p', weight: 10000 }]],
      extensions: [],
    });
    const wif = hive.auth.toWif('alice', 'pw', 'posting');
    const pqKey = pq.PqPrivateKey.fromLogin('alice', 'pw', 'posting');

    it('signs as before with secp256k1 keys only', () => {
      const t = trx();
      const cid = new Buffer(hive.config.get('chain_id'), 'hex');
      const before = Signature.signBuffer(Buffer.concat([cid, transaction.toBuffer(t)]), wif).toHex();
      const signed = hive.auth.signTransaction(t, { posting: wif });
      assert.equal(signed.signatures.length, 1);
      assert.equal(signed.signatures[0], before);
      assert.deepEqual(signed.extensions, []);
    });

    it('signs with post-quantum keys into signer list and signatures, hybrid with secp256k1', () => {
      const t = hive.auth.registerPqKeys(trx(), [pqKey]);
      const digest = hive.auth.transactionSigDigest(t);
      const signed = hive.auth.signTransaction(t, { posting: wif, pq: pqKey.toString() });
      const signers = signed.extensions.find(e => e.type === 'pq_signers_extension');
      const sigs = signed.extensions.find(e => e.type === 'pq_signatures_extension');
      assert.deepEqual(signers.value.keys, [pqKey.toPublicKey().toString()]);
      assert(pq.verify(pqKey.publicKey, digest, Buffer.from(sigs.value.signatures[0].value.signature, 'hex'), 'transaction'));
      // the secp256k1 signature is over the same digest (signer list and signatures are left out of it)
      const recovered = Signature.fromHex(signed.signatures[0]).recoverPublicKey(digest).toString();
      assert.equal(recovered, PrivateKey.fromWif(wif).toPublic().toString());
      // signing more does not change the digest
      assert(hive.auth.transactionSigDigest(signed).equals(digest));
      // and the whole thing survives the binary form
      const buf = signed_transaction.toBuffer(signed);
      assert.deepEqual(signed_transaction.toObject(signed_transaction.fromBuffer(buf)).extensions, signed.extensions);
    });
  });

  describe('messages', () => {
    const wif = hive.auth.toWif('alice', 'pw', 'posting');
    const pqKey = pq.PqPrivateKey.fromLogin('alice', 'pw', 'posting');
    const msg = 'log in to example.com, nonce 42';

    it('secp256k1 messages work as before', () => {
      const sig = hive.auth.signMessage(msg, wif);
      assert.equal(sig.length, 130);
      assert(hive.auth.verifyMessage(msg, sig, hive.auth.wifToPublic(wif)));
      assert(!hive.auth.verifyMessage(msg + '!', sig, hive.auth.wifToPublic(wif)));
    });

    it('post-quantum message signatures carry their key and only verify for the signed message and signer', () => {
      const sig = hive.auth.signMessage(msg, pqKey.toString());
      const parsed = pq.parseMessageSignature(sig);
      assert(parsed.signer.equals(pqKey.commitment));
      assert(parsed.publicKey.equals(pqKey.publicKey));
      assert(hive.auth.verifyMessage(msg, sig, pqKey.toPublicKey().toString()));
      assert(!hive.auth.verifyMessage(msg + '!', sig, pqKey.toPublicKey().toString()));
      assert(!hive.auth.verifyMessage(msg, sig, pq.PqPrivateKey.fromLogin('bob', 'pw').toPublicKey().toString()));
      // without the public key it needs the key from the registry
      const short = pq.signMessageDigest(hash.sha256(msg), pqKey, false);
      assert.throws(() => pq.verifyMessageDigest(hash.sha256(msg), short), /has to include its public key/);
      assert.equal(pq.verifyMessageDigest(hash.sha256(msg), short, pqKey.publicKey).toString(), pqKey.toPublicKey().toString());
      // a transaction signature over the same bytes is no message signature (context strings)
      const txSig = pqKey.sign(hash.sha256(msg), 'transaction');
      assert(!pq.verify(pqKey.publicKey, hash.sha256(msg), txSig, 'message'));
    });
  });

  describe('memos', () => {
    const bobWif = hive.auth.toWif('bob', 'pw', 'memo');
    const bobPub = hive.auth.wifToPublic(bobWif);
    const alice = pq.PqMemoPrivateKey.fromLogin('alice', 'pw');
    const carol = pq.PqMemoPrivateKey.fromLogin('carol', 'pw');

    it('classic memos are unchanged', () => {
      const m = encode(bobWif, bobPub, '#hello');
      assert(!isPqMemo(m));
      assert.equal(decode(bobWif, m), '#hello');
    });

    it('to a post-quantum memo key: recipient and sender can read it, nobody else', () => {
      const m = encodePq(bobWif, alice.publicKey, '#hello alice');
      assert(isPqMemo(m));
      assert.equal(decode(alice.toString(), m), '#hello alice');
      assert.equal(decode(bobWif, m), '#hello alice');
      assert.throws(() => decode(carol.toString(), m));
      assert.throws(() => decode(hive.auth.toWif('eve', 'pw', 'memo'), m));
      // from a post-quantum memo key too
      const m2 = encodePq(carol.toString(), alice.publicKey, '#from carol');
      assert.equal(decode(alice.toString(), m2), '#from carol');
      assert.equal(decode(carol.toString(), m2), '#from carol');
      // classic encode refuses a post-quantum recipient instead of producing garbage
      assert.throws(() => encode(bobWif, alice.toPublicKey().toString(), '#x'), /post-quantum memo key/);
    });

    it('from a post-quantum memo key to a classic one: a classic memo with the companion key', () => {
      const m = encode(alice.toString(), bobPub, '#hi bob');
      assert(!isPqMemo(m));
      assert.equal(decode(bobWif, m), '#hi bob');
      assert.equal(decode(alice.toString(), m), '#hi bob');
    });

    it('is deterministic for given nonce and randomness; a changed key exchange does not decrypt', () => {
      const test = { nonce: '1234', randomness: Buffer.alloc(32, 9) };
      const a = encodePq(bobWif, alice.publicKey, '#same', test);
      assert.equal(a, encodePq(bobWif, alice.publicKey, '#same', test));
      // inside the ML-KEM ciphertext: decapsulation gives another secret, the check fails
      const raw = Buffer.from(require('bs58').decode(a.slice(1)));
      raw[33 + 33 + 8 + 4 + 2 + 100] ^= 1;
      assert.throws(() => decode(alice.toString(), '#' + require('bs58').encode(raw)), /Invalid key/);
    });
  });
});
