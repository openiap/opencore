import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import jsondiffpatch from 'jsondiffpatch';
import { deriveKey, transformDocument, planDatabase } from './rotate-aes-secret.mjs';

const oldSecret = 'old-secret-012345678901234567890';
const newSecret = 'new-secret-012345678901234567890';
const oldKey = Buffer.from(oldSecret.substring(0, 32));
const newKey = Buffer.from(newSecret.substring(0, 32));
function encrypt(text, key = oldKey) {
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const data = Buffer.concat([cipher.update(text), cipher.final()]);
  return `${iv.toString('hex')}:${data.toString('hex')}:${cipher.getAuthTag().toString('hex')}`;
}
function decrypt(text, key = newKey) {
  const [iv, value, tag] = text.split(':').map(x => Buffer.from(x, 'hex'));
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(value), decipher.final()]).toString();
}

test('validates the actual key byte length and effective key', () => {
  assert.equal(deriveKey(oldSecret).length, 32);
  assert.throws(() => deriveKey('short'), /32 bytes/);
  assert.throws(() => deriveKey('é'.repeat(32)), /32 bytes/);
});
test('rotates marked fields without changing unrelated data', () => {
  const doc = { _id: 1, _encrypt: ['secret', 'empty'], secret: encrypt('hello'), empty: '', other: 'keep' };
  const updates = transformDocument(doc, oldKey, newKey, false);
  assert.equal(decrypt(updates.secret), 'hello');
  assert.deepEqual(Object.keys(updates), ['secret']);
  assert.equal(doc.other, 'keep');
});
test('does not skip ordinary objects with a user-defined BSON marker', () => {
  const doc = { _bsontype: 'custom', _encrypt: ['secret'], secret: encrypt('hello') };
  const updates = transformDocument(doc, oldKey, newKey, false);
  assert.equal(decrypt(updates.secret), 'hello');
});
test('rotates file metadata and historical snapshots', () => {
  const doc = { metadata: { _encrypt: ['secret'], secret: encrypt('file') }, item: { _encrypt: ['secret'], secret: encrypt('history') } };
  const updates = transformDocument(doc, oldKey, newKey, true);
  assert.equal(decrypt(updates['metadata.secret']), 'file');
  assert.equal(decrypt(updates['item.secret']), 'history');
});
test('rejects wrong keys, plaintext, legacy CBC and unsafe field names', () => {
  for (const secret of [encrypt('hello', newKey), 'plaintext', '00'.repeat(16) + ':' + '00'.repeat(16)]) {
    assert.throws(() => transformDocument({ _encrypt: ['secret'], secret }, oldKey, newKey, false), /cannot safely decrypt/i);
  }
  assert.throws(() => transformDocument({ _encrypt: ['a.b'], 'a.b': encrypt('hello') }, oldKey, newKey, false), /unsafe/i);
});
test('rejects a history delta or serialized update', () => {
  assert.throws(() => transformDocument({ delta: { a: [1, 2] } }, oldKey, newKey, true), /history/i);
  assert.throws(() => transformDocument({ update: '{}' }, oldKey, newKey, true), /history/i);
});
test('rotates a history chain while preserving reconstructed versions', async () => {
  const patcher = jsondiffpatch.create({ objectHash: (obj, index) => obj.name || obj.id || obj._id || `$$index:${index}` });
  const first = { _id: 'a', _version: 0, _encrypt: ['secret'], secret: encrypt('first') };
  const second = { ...first, _version: 1, secret: encrypt('second') };
  const records = [
    { _id: 'h0', id: 'a', _version: 0, item: first },
    { _id: 'h1', id: 'a', _version: 1, delta: patcher.diff(first, second) }
  ];
  const db = {
    listCollections: () => ({ toArray: async () => [{ name: 'users_hist', type: 'collection' }] }),
    collection: () => ({ find: () => ({ async *[Symbol.asyncIterator]() { yield* records; } }) })
  };
  const plan = await planDatabase(db, oldKey, newKey);
  const updated = structuredClone(records);
  for (const change of plan.changes) {
    const record = updated.find(r => r._id === change.id);
    for (const [path, value] of Object.entries(change.updates)) {
      const parts = path.split('.');
      let target = record;
      for (const part of parts.slice(0, -1)) target = target[part];
      target[parts.at(-1)] = value;
    }
  }
  assert.equal(decrypt(updated[0].item.secret), 'first');
  const reconstructed = patcher.patch(structuredClone(updated[0].item), updated[1].delta);
  assert.equal(decrypt(reconstructed.secret), 'second');
  assert.equal(reconstructed._version, 1);
});

test('preserves unrelated history delta operations', async () => {
  const patcher = jsondiffpatch.create({ objectHash: (obj, index) => obj.name || obj.id || obj._id || `$$index:${index}` });
  const first = { _id: 'a', _version: 0, _encrypt: ['secret'], secret: encrypt('first'), label: 'same' };
  const second = { ...first, _version: 1, secret: encrypt('second') };
  const delta = patcher.diff(first, second);
  delta.label = ['same', 'same'];
  const records = [{ _id: 'h0', id: 'a', _version: 0, item: first }, { _id: 'h1', id: 'a', _version: 1, delta }];
  const db = { listCollections: () => ({ toArray: async () => [{ name: 'users_hist', type: 'collection' }] }), collection: () => ({ find: () => ({ async *[Symbol.asyncIterator]() { yield* records; } }) }) };
  const plan = await planDatabase(db, oldKey, newKey);
  const change = plan.changes.find(change => change.id === 'h1');
  assert.deepEqual(Object.keys(change.updates), ['delta.secret']);
  assert.deepEqual(delta.label, ['same', 'same']);
});

test('updates only encrypted delta paths and leaves unrelated BSON intact', async () => {
  const patcher = jsondiffpatch.create({ objectHash: (obj, index) => obj.name || obj.id || obj._id || `$$index:${index}` });
  const first = { _id: 'a', _version: 0, _encrypt: ['secret'], secret: encrypt('first'), label: 'a' };
  const second = { ...first, _version: 1, secret: encrypt('second'), label: 'b' };
  const records = [{ _id: 'h0', id: 'a', _version: 0, item: first }, { _id: 'h1', id: 'a', _version: 1, delta: patcher.diff(first, second) }];
  const db = { listCollections: () => ({ toArray: async () => [{ name: 'users_hist', type: 'collection' }] }), collection: () => ({ find: () => ({ async *[Symbol.asyncIterator]() { yield* records; } }) }) };
  const plan = await planDatabase(db, oldKey, newKey);
  const deltaChange = plan.changes.find(change => change.id === 'h1');
  assert.deepEqual(Object.keys(deltaChange.updates), ['delta.secret']);
});

test('does not count an unrelated delta as a verified secret', async () => {
  const first = { _id: 'a', _version: 0, _encrypt: ['secret'], _versionLabel: 'first' };
  const records = [{ _id: 'h0', id: 'a', _version: 0, item: first }, { _id: 'h1', id: 'a', _version: 1, delta: { _version: [0, 1], _versionLabel: ['first', 'second'] } }];
  const db = { listCollections: () => ({ toArray: async () => [{ name: 'users_hist', type: 'collection' }] }), collection: () => ({ find: () => ({ async *[Symbol.asyncIterator]() { yield* records; } }) }) };
  const plan = await planDatabase(db, oldKey, newKey);
  assert.equal(plan.verifiedCiphertexts, 0);
  assert.equal(plan.changes.length, 0);
});

test('preserves the reader behavior at a snapshot and delta boundary', async () => {
  const patcher = jsondiffpatch.create({ objectHash: (obj, index) => obj.name || obj.id || obj._id || `$$index:${index}` });
  const first = { _id: 'a', _version: 0, _encrypt: ['secret'], secret: encrypt('first'), label: 'a' };
  const second = { ...first, _version: 1, secret: encrypt('second') };
  const third = { ...second, _version: 2, label: 'b' };
  const records = [
    { _id: 'h0', id: 'a', _version: 0, item: first },
    { _id: 'h1', id: 'a', _version: 1, item: first, delta: patcher.diff(first, second) },
    { _id: 'h2', id: 'a', _version: 2, delta: patcher.diff(second, third) }
  ];
  const db = { listCollections: () => ({ toArray: async () => [{ name: 'users_hist', type: 'collection' }] }), collection: () => ({ find: () => ({ async *[Symbol.asyncIterator]() { yield* records; } }) }) };
  const plan = await planDatabase(db, oldKey, newKey);
  const migrated = structuredClone(records);
  for (const change of plan.changes) {
    const record = migrated.find(r => r._id === change.id);
    for (const [path, value] of Object.entries(change.updates)) {
      const parts = path.split('.'); let target = record;
      for (const part of parts.slice(0, -1)) target = target[part];
      target[parts.at(-1)] = value;
    }
  }
  assert.equal(decrypt(migrated[1].item.secret), 'first');
  const versionTwo = patcher.patch(structuredClone(migrated[1].item), migrated[2].delta);
  assert.equal(decrypt(versionTwo.secret), 'first');
  assert.equal(versionTwo.label, 'b');
});

test('refuses a history chain with a missing version', async () => {
  const first = { _id: 'a', _version: 0, _encrypt: ['secret'], secret: encrypt('first') };
  const records = [{ _id: 'h0', id: 'a', _version: 0, item: first }, { _id: 'h2', id: 'a', _version: 2, delta: { _version: [0, 2] } }];
  const db = { listCollections: () => ({ toArray: async () => [{ name: 'users_hist', type: 'collection' }] }), collection: () => ({ find: () => ({ async *[Symbol.asyncIterator]() { yield* records; } }) }) };
  await assert.rejects(planDatabase(db, oldKey, newKey), /version gap/);
});

test('preflight performs no writes and refuses unsupported history', async () => {
  let writes = 0;
  const db = {
    listCollections: () => ({ toArray: async () => [{ name: 'users', type: 'collection' }, { name: 'users_hist', type: 'collection' }] }),
    collection: name => ({
      find: () => ({ async *[Symbol.asyncIterator]() { yield name === 'users' ? { _id: 1, _encrypt: ['secret'], secret: encrypt('hello') } : { _id: 2, delta: {} }; } }),
      updateOne: async () => { writes++; }
    })
  };
  await assert.rejects(planDatabase(db, oldKey, newKey), /history/i);
  assert.equal(writes, 0);
});
