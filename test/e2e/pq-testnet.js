/*
 * End to end against a hived testnet node with post-quantum signatures (PROTOTYPE). Not part of `npm test`.
 *
 *   node -r babel-polyfill -r babel-register test/e2e/pq-testnet.js <phase> <state.json>
 *
 * env: HIVE_URL (http://127.0.0.1:18090), INIT_WIF (initminer's key on the testnet).
 * Phases share state through <state.json>, so a shell script can hand values to cli_wallet in between:
 *   a  creates account pqjs with post-quantum keys only, funds it, posts, transfers, signs a message,
 *      writes a memo to pqjs's post-quantum memo key
 *   c  reads what cli_wallet wrote (memo to pqjs, message signature) and checks it
 */
import assert from 'assert';
import fs from 'fs';
import Promise from 'bluebird';
import hive from '../../src';
import { hash } from '../../src/auth/ecc';
import * as memo from '../../src/auth/memo';

const [phase, stateFile] = process.argv.slice(2);
const state = fs.existsSync(stateFile) ? JSON.parse(fs.readFileSync(stateFile, 'utf8')) : {};
const save = () => fs.writeFileSync(stateFile, JSON.stringify(state, null, 2));
const log = (...a) => console.log('  [js]', ...a);
const INIT_WIF = process.env.INIT_WIF;
const ACCOUNT = 'pqjs';
const PASSWORD = 'pq js master password';

hive.api.setOptions({ url: process.env.HIVE_URL || 'http://127.0.0.1:18090', useAppbaseApi: true });

const sendAsync = Promise.promisify(hive.broadcast.send);
const waitBlock = () => Promise.delay(3500);

async function setup() {
  const version = await hive.api.callAsync('database_api.get_version', {});
  hive.config.set('chain_id', version.chain_id);
  const config = await hive.api.callAsync('database_api.get_config', {});
  hive.config.set('address_prefix', config.HIVE_ADDRESS_PREFIX);
}

async function phaseA() {
  const keys = hive.auth.getPqPrivateKeys(ACCOUNT, PASSWORD);
  state.keys = keys;
  log('post-quantum keys of', ACCOUNT, '(commitments):', keys.ownerPubkey, keys.activePubkey, keys.postingPubkey, keys.memoPubkey);

  const props = await hive.api.getChainPropertiesAsync();
  const fee = props.account_creation_fee;
  // account_create with post-quantum owner/active/posting keys and memo key; the memo key's public key is registered
  // in the same transaction (signed by initminer's secp256k1 active key) so others can encrypt memos to it
  let tx = {
    extensions: [],
    operations: [['account_create', {
      fee, creator: 'initminer', new_account_name: ACCOUNT,
      owner: { weight_threshold: 1, account_auths: [], key_auths: [[keys.ownerPubkey, 1]] },
      active: { weight_threshold: 1, account_auths: [], key_auths: [[keys.activePubkey, 1]] },
      posting: { weight_threshold: 1, account_auths: [], key_auths: [[keys.postingPubkey, 1]] },
      memo_key: keys.memoPubkey, json_metadata: '',
    }]],
  };
  hive.auth.registerPqKeys(tx, [keys.memo]);
  const created = await sendAsync(tx, { active: INIT_WIF });
  log('account_create', created.id, 'extensions', created.extensions.map(e => e.type));
  await sendAsync({ extensions: [], operations: [['transfer_to_vesting', { from: 'initminer', to: ACCOUNT, amount: '100000.000 TESTS' }]] }, { active: INIT_WIF });
  await waitBlock();

  const account = (await hive.api.getAccountsAsync([ACCOUNT]))[0];
  assert.equal(account.posting.key_auths[0][0], keys.postingPubkey);
  assert.equal(account.memo_key, keys.memoPubkey);
  const reg = await hive.api.findPqPublicKeysAsync([keys.memoPubkey], true);
  assert.equal(reg.keys.length, 1);
  log('memo key registered in block', reg.keys[0].registered_in_block);

  // initminer (secp256k1 memo key) pays pqjs with a memo encrypted to pqjs's post-quantum memo key
  const toPq = await memo.encodeForAccount(hive.api, INIT_WIF, ACCOUNT, '#hello pqjs, from hive-js');
  assert(memo.isPqMemo(toPq));
  await sendAsync({ extensions: [], operations: [['transfer', { from: 'initminer', to: ACCOUNT, amount: '10.000 TESTS', memo: toPq }]] }, { active: INIT_WIF });
  assert.equal(memo.decode(keys.memo, toPq), '#hello pqjs, from hive-js');
  assert.equal(memo.decode(INIT_WIF, toPq), '#hello pqjs, from hive-js');
  state.memo_js_to_pqjs = toPq;
  log('post-quantum memo to pqjs:', toPq.length, 'characters; decrypted by recipient and by sender');
  await waitBlock();

  // pqjs posts with only its post-quantum posting key: broadcast.send registers it (first use)
  const post = await Promise.promisify(hive.broadcast.comment)(keys.posting, '', 'test', ACCOUNT, 'pq-js-first', 'Post-quantum from hive-js', 'signed with ML-DSA-44 in JavaScript', '{}');
  log('post: ecdsa signatures', post.signatures.length, 'extensions', post.extensions.map(e => e.type));
  assert.equal(post.signatures.length, 0);
  assert.deepEqual(post.extensions.map(e => e.type), ['pq_signatures_extension', 'pq_key_registration_extension', 'pq_signers_extension']);
  await waitBlock();
  const found = await hive.api.callAsync('database_api.find_comments', { comments: [[ACCOUNT, 'pq-js-first']] });
  assert.equal(found.comments.length, 1);
  log('the post exists on chain:', found.comments[0].author + '/' + found.comments[0].permlink);
  const vote = await Promise.promisify(hive.broadcast.vote)(keys.posting, ACCOUNT, ACCOUNT, 'pq-js-first', 10000);
  assert(!vote.extensions.find(e => e.type === 'pq_key_registration_extension'), 'second use names the key by commitment only');
  log('vote: key named by commitment only, no registration');

  // pqjs pays initminer back with its post-quantum active key; memo to initminer's classic memo key (companion key)
  const toClassic = await memo.encodeForAccount(hive.api, keys.memo, 'initminer', '#thanks, from pqjs');
  assert(!memo.isPqMemo(toClassic));
  assert.equal(memo.decode(INIT_WIF, toClassic), '#thanks, from pqjs');
  const transfer = await sendAsync({ extensions: [], operations: [['transfer', { from: ACCOUNT, to: 'initminer', amount: '1.000 TESTS', memo: toClassic }]] }, { active: keys.active });
  log('transfer with post-quantum active key:', transfer.id);
  state.memo_pqjs_to_initminer = toClassic;
  await waitBlock();

  // log in with Hive: a post-quantum message signature, checked by the node against pqjs's posting authority
  const message = 'log in to example.com as pqjs, nonce 1234';
  const signature = hive.auth.signMessage(message, keys.posting);
  const digest = hash.sha256(message).toString('hex');
  const ok = await hive.api.verifySignaturesAsync(digest, [], [signature], [], [], [ACCOUNT], [], []);
  const wrongRole = await hive.api.verifySignaturesAsync(digest, [], [signature], [], [ACCOUNT], [], [], []);
  log('message signature: posting authority', ok.valid, '/ active authority', wrongRole.valid);
  assert(ok.valid && !wrongRole.valid);
  // and the old way still works: secp256k1 signature by initminer
  const classicSig = hive.auth.signMessage(message, INIT_WIF);
  assert((await hive.api.verifySignaturesAsync(digest, [classicSig], [], [], ['initminer'], [], [], [])).valid);
  state.message = message;
  state.message_signature_js = signature;
  save();
  log('phase a done');
}

async function phaseC() {
  const keys = state.keys;
  // cli_wallet (C++) encrypted a memo to pqjs's post-quantum memo key: hive-js reads it
  assert.equal(memo.decode(keys.memo, state.memo_wallet_to_pqjs), '#hello pqjs, from cli_wallet');
  log('memo from cli_wallet decrypted:', memo.decode(keys.memo, state.memo_wallet_to_pqjs));
  // cli_wallet signed the same message with the same key: deterministic ML-DSA, so the very same bytes
  assert.equal(state.message_signature_wallet, state.message_signature_js);
  assert(hive.auth.verifyMessage(state.message, state.message_signature_wallet, keys.postingPubkey));
  log('message signature from cli_wallet is byte for byte the one hive-js made, and verifies');
  log('phase c done');
}

setup()
  .then(() => (phase === 'a' ? phaseA() : phaseC()))
  .then(() => process.exit(0))
  .catch((e) => { console.error('  [js] FAILED:', e && (e.stack || e)); process.exit(1); });
