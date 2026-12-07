var bigi = require('bigi'),
	bs58 = require('bs58'),
	ecurve = require('ecurve'),
	Point = ecurve.Point,
	secp256k1 = ecurve.getCurveByName('secp256k1'),
	config = require('../config'),
	operations = require('./serializer/src/operations'),
	Signature = require('./ecc/src/signature'),
	KeyPrivate = require('./ecc/src/key_private'),
	PublicKey = require('./ecc/src/key_public'),
  hash = require('./ecc/src/hash'),
	pq = require('./pq');

var Auth = {};
var transaction = operations.transaction;
var signed_transaction = operations.signed_transaction;

Auth.verify = function (name, password, auths) {
	var hasKey = false;
	var roles = [];
	for (var role in auths) {
		roles.push(role);
	}
	var pubKeys = this.generateKeys(name, password, roles);
	roles.forEach(function (role) {
		if (auths[role][0][0] === pubKeys[role]) {
			hasKey = true;
		}
	});
	return hasKey;
};

Auth.generateKeys = function (name, password, roles) {
	var pubKeys = {};
	roles.forEach(function (role) {
		var seed = name + role + password;
		var brainKey = seed.trim().split(/[\t\n\v\f\r ]+/).join(' ');
		var hashSha256 = hash.sha256(brainKey);
		var bigInt = bigi.fromBuffer(hashSha256);
		var toPubKey = secp256k1.G.multiply(bigInt);
		var point = new Point(toPubKey.curve, toPubKey.x, toPubKey.y, toPubKey.z);
		var pubBuf = point.getEncoded(toPubKey.compressed);
		var checksum = hash.ripemd160(pubBuf);
		var addy = Buffer.concat([pubBuf, checksum.slice(0, 4)]);
		pubKeys[role] = config.get('address_prefix') + bs58.encode(addy);
	});
	return pubKeys;
};

/**
	@arg {string} name - blockchain account name
	@arg {string} password - very strong password typically no shorter than a private key
	@arg {array} roles - defaults to standard Hive blockchain-level roles
*/
Auth.getPrivateKeys = function (name, password, roles = ['owner', 'active', 'posting', 'memo']) {
	var privKeys = {};
	roles.forEach(function (role) {
		privKeys[role] = this.toWif(name, password, role);
		privKeys[role + 'Pubkey'] = this.wifToPublic(privKeys[role]);
	}.bind(this));
	return privKeys;
};

Auth.isWif = function (privWif) {
	var isWif = false;
	try {
		var bufWif = new Buffer(bs58.decode(privWif));
		var privKey = bufWif.slice(0, -4);
		var checksum = bufWif.slice(-4);
		var newChecksum = hash.sha256(privKey);
		newChecksum = hash.sha256(newChecksum);
		newChecksum = newChecksum.slice(0, 4);
		if (checksum.toString() == newChecksum.toString()) {
			isWif = true;
		}
	} catch (e) { }
	return isWif;
};

Auth.toWif = function (name, password, role) {
	var seed = name + role + password;
	var brainKey = seed.trim().split(/[\t\n\v\f\r ]+/).join(' ');
	var hashSha256 = hash.sha256(brainKey);
	var privKey = Buffer.concat([new Buffer([0x80]), hashSha256]);
	var checksum = hash.sha256(privKey);
	checksum = hash.sha256(checksum);
	checksum = checksum.slice(0, 4);
	var privWif = Buffer.concat([privKey, checksum]);
	return bs58.encode(privWif);
};

Auth.wifIsValid = function (privWif, pubWif) {
	return (this.wifToPublic(privWif) == pubWif);
};

Auth.wifToPublic = function (privWif) {
	var pubWif = KeyPrivate.fromWif(privWif);
	pubWif = pubWif.toPublic().toString();
	return pubWif;
};

Auth.isPubkey = function (pubkey, address_prefix) {
	return PublicKey.fromString(pubkey, address_prefix) != null
};

/**
	Signs sha256(msg) with a key: a secp256k1 WIF gives the usual 65-byte compact signature (hex), a post-quantum
	key (PQMLDSA44_...) a post-quantum message signature with its public key (hex). database_api.verify_signatures
	takes the first in `signatures`, the second in `pq_signatures`.
*/
Auth.signMessage = function (msg, privWif) {
	if (pq.PqPrivateKey.isPqPrivateKey(privWif))
		return pq.signMessageDigest(hash.sha256(msg), privWif, true);
	return Signature.sign(msg, privWif).toHex();
};

/**
	Checks locally that signature (as signMessage makes it) over msg is by publicKey ("STM..."): the key recovered from
	a secp256k1 signature, the signer of a post-quantum one. Whether that key may act for an account is for the node
	to say (database_api.verify_signatures, see hive.api.verifySignatures).
*/
Auth.verifyMessage = function (msg, signature, publicKey) {
	var digest = hash.sha256(msg);
	var expected = PublicKey.fromStringOrThrow(publicKey.toString()).toString();
	if (signature.length === 130) {
		return Signature.fromHex(signature).recoverPublicKey(digest).toString() === expected;
	}
	try {
		return pq.verifyMessageDigest(digest, signature).toString() === expected;
	} catch (e) {
		return false;
	}
};

/** true for a post-quantum private key (signing PQMLDSA44_... or memo PQMLKEM768_...) */
Auth.isPqPrivateKey = function (key) {
	return pq.PqPrivateKey.isPqPrivateKey(key) || pq.PqMemoPrivateKey.isPqMemoPrivateKey(key);
};

/**
	Post-quantum keys for the given roles derived from the master password, like getPrivateKeys: for each role the
	private key (PQMLDSA44_..., for memo PQMLKEM768_...) and `<role>Pubkey`, the commitment to put into the authority
	(or memo_key). They are independent of the secp256k1 role keys.
*/
Auth.getPqPrivateKeys = function (name, password, roles = ['owner', 'active', 'posting', 'memo']) {
	var privKeys = {};
	roles.forEach(function (role) {
		var key = role === 'memo' ? pq.PqMemoPrivateKey.fromLogin(name, password) : pq.PqPrivateKey.fromLogin(name, password, role);
		privKeys[role] = key.toString();
		privKeys[role + 'Pubkey'] = key.toPublicKey().toString();
	});
	return privKeys;
};

/** the commitment ("STM...") of a post-quantum private key, or the public key of a WIF */
Auth.pqToPublic = function (key) {
	if (pq.PqMemoPrivateKey.isPqMemoPrivateKey(key))
		return pq.PqMemoPrivateKey.from(key).toPublicKey().toString();
	return pq.PqPrivateKey.from(key).toPublicKey().toString();
};

/**
	Adds the public keys of the given post-quantum keys (signing or memo) to trx's key registrations. A signing key's
	first transaction has to carry it; hive.broadcast.send does this by itself for keys the chain does not know.
*/
Auth.registerPqKeys = function (trx, keys) {
	var extensions = trx.extensions || [];
	[].concat(keys).forEach(function (k) { extensions = pq.addKeyRegistration(extensions, k); });
	return Object.assign(trx, { extensions: extensions });
};

/** sha256( chain id || transaction without post-quantum signer list and signatures ): what every key signs */
Auth.transactionSigDigest = function (trx) {
	var cid = new Buffer(config.get('chain_id'), 'hex');
	var unsigned = Object.assign({}, trx, { extensions: pq.extensionsWithoutSigningData(trx.extensions) });
	return hash.sha256(Buffer.concat([cid, transaction.toBuffer(unsigned)]));
};

/**
	Signs trx with the given keys: secp256k1 WIFs as before (signatures), post-quantum keys (PQMLDSA44_...) into the
	signer list and signatures extensions. Both sign the same digest, which leaves those two extensions out, so keys
	of either kind can sign in any order and a transaction with only secp256k1 keys is exactly as before.
*/
Auth.signTransaction = function (trx, keys) {
	var signatures = [];
	if (trx.signatures) {
		signatures = [].concat(trx.signatures);
	}

	var cid = new Buffer(config.get('chain_id'), 'hex');
	var unsigned = Object.assign({}, trx, { extensions: pq.extensionsWithoutSigningData(trx.extensions) });
	var buf = transaction.toBuffer(unsigned);
	var digest = hash.sha256(Buffer.concat([cid, buf]));
	var extensions = trx.extensions || [];

	for (var key in keys) {
		if (pq.PqPrivateKey.isPqPrivateKey(keys[key])) {
			extensions = pq.addSignature(extensions, digest, keys[key]);
			continue;
		}
		var sig = Signature.signBuffer(Buffer.concat([cid, buf]), keys[key]);
		signatures.push(sig.toBuffer())
	}

	return signed_transaction.toObject(Object.assign(trx, { signatures: signatures, extensions: extensions }))
};

Auth.pq = pq;

module.exports = Auth;
