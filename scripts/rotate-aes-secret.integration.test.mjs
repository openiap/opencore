import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { MongoClient, BSON } from 'mongodb';
import jsondiffpatch from 'jsondiffpatch';

const uri = process.env.TEST_MONGO_URI;
const oldSecret = 'old-secret-012345678901234567890';
const newSecret = 'new-secret-012345678901234567890';
const oldKey = Buffer.from(oldSecret.substring(0, 32));
const newKey = Buffer.from(newSecret.substring(0, 32));
function encrypt(text) {
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv('aes-256-gcm', oldKey, iv);
  const data = Buffer.concat([cipher.update(text), cipher.final()]);
  return `${iv.toString('hex')}:${data.toString('hex')}:${cipher.getAuthTag().toString('hex')}`;
}
function decrypt(text) {
  const [iv, value, tag] = text.split(':').map(x => Buffer.from(x, 'hex'));
  const decipher = crypto.createDecipheriv('aes-256-gcm', newKey, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(value), decipher.final()]).toString();
}
function command(database, ...args) {
  return spawnSync(process.execPath, ['scripts/rotate-aes-secret.mjs', ...args], {
    env: { ...process.env, MONGODB_URL: uri, MONGODB_DB: database, OLD_AES_SECRET: oldSecret, NEW_AES_SECRET: newSecret },
    encoding: 'utf8', timeout: 30000
  });
}

test('dry run, atomic rotation and history refusal against disposable MongoDB', { skip: !uri, timeout: 60000 }, async () => {
  const database = `aes_rotation_test_${crypto.randomBytes(8).toString('hex')}`;
  const client = new MongoClient(uri, { serverSelectionTimeoutMS: 15000 });
  await client.connect();
  try {
    const db = client.db(database);
    const original = encrypt('current');
    const historical = encrypt('historical');
    await db.collection('users').insertOne({ _id: 1, _encrypt: ['secret'], secret: original, label: 'unchanged' });
    await db.collection('users_hist').insertOne({ _id: 2, item: { _encrypt: ['secret'], secret: historical } });
    const missingConfirmation = command(database, '--apply', '--confirm-db', 'wrong-database', '--confirm-offline-and-backup');
    assert.notEqual(missingConfirmation.status, 0);
    assert.equal((await db.collection('users').findOne({ _id: 1 })).secret, original);
    const dryRun = command(database, '--dry-run');
    assert.equal(dryRun.status, 0, dryRun.stderr);
    assert.equal((await db.collection('users').findOne({ _id: 1 })).secret, original);
    await db.collection('users_hist').insertOne({ _id: 3, delta: { secret: ['old', 'new'] } });
    const refused = command(database, '--apply', '--confirm-db', database, '--confirm-offline-and-backup');
    assert.notEqual(refused.status, 0);
    assert.match(refused.stderr, /history/i);
    assert.equal((await db.collection('users').findOne({ _id: 1 })).secret, original);
    await db.collection('users_hist').deleteOne({ _id: 3 });
    const applied = command(database, '--apply', '--confirm-db', database, '--confirm-offline-and-backup');
    assert.equal(applied.status, 0, applied.stderr);
    assert.match(applied.stdout, /Rotation committed: 2 documents, 2 encrypted fields/);
    const current = await db.collection('users').findOne({ _id: 1 });
    const history = await db.collection('users_hist').findOne({ _id: 2 });
    assert.equal(decrypt(current.secret), 'current');
    assert.equal(current.label, 'unchanged');
    assert.equal(decrypt(history.item.secret), 'historical');
    const rerun = command(database, '--apply', '--confirm-db', database, '--confirm-offline-and-backup');
    assert.notEqual(rerun.status, 0);
    assert.equal(decrypt((await db.collection('users').findOne({ _id: 1 })).secret), 'current');

    const failingDatabase = `${database}_rollback`;
    const failingDb = client.db(failingDatabase);
    const first = encrypt('first');
    const second = encrypt('second');
    await failingDb.collection('first').insertOne({ _id: 1, _encrypt: ['secret'], secret: first });
    await failingDb.createCollection('second', { validator: { secret: { $eq: second } } });
    await failingDb.collection('second').insertOne({ _id: 2, _encrypt: ['secret'], secret: second });
    const failed = command(failingDatabase, '--apply', '--confirm-db', failingDatabase, '--confirm-offline-and-backup');
    assert.notEqual(failed.status, 0);
    assert.equal((await failingDb.collection('first').findOne({ _id: 1 })).secret, first);
    assert.equal((await failingDb.collection('second').findOne({ _id: 2 })).secret, second);
  } finally {
    await client.close();
  }
});

test('preserves unrelated BSON types in migrated history deltas', { skip: !uri, timeout: 60000 }, async () => {
  const database = `aes_rotation_bson_${crypto.randomBytes(8).toString('hex')}`;
  const client = new MongoClient(uri, { serverSelectionTimeoutMS: 15000 });
  await client.connect();
  try {
    const db = client.db(database);
    const first = { _id: 'entity', _version: 0, _encrypt: ['secret'], secret: encrypt('first'), amount: new BSON.Double(3) };
    const secondSecret = encrypt('second');
    const delta = { _version: [0, 1], secret: [first.secret, secondSecret], amount: [new BSON.Double(3), new BSON.Double(4)] };
    await db.collection('users_hist').insertMany([
      { _id: 'h0', id: 'entity', _version: 0, item: first },
      { _id: 'h1', id: 'entity', _version: 1, delta }
    ]);
    const applied = command(database, '--apply', '--confirm-db', database, '--confirm-offline-and-backup');
    assert.equal(applied.status, 0, applied.stderr);
    const before = await db.collection('users_hist').findOne({ _id: 'h0' });
    const after = await db.collection('users_hist').findOne({ _id: 'h1' });
    const raw = await db.collection('users_hist').findOne({ _id: 'h1' }, { promoteValues: false });
    assert.equal(raw.delta.amount[0]._bsontype, 'Double');
    assert.equal(raw.delta.amount[1]._bsontype, 'Double');
    const patcher = jsondiffpatch.create({ objectHash: (obj, index) => obj.name || obj.id || obj._id || `$$index:${index}` });
    const reconstructed = patcher.patch(before.item, after.delta);
    assert.equal(decrypt(reconstructed.secret), 'second');
    assert.equal(reconstructed.amount, 4);
  } finally { await client.close(); }
});
