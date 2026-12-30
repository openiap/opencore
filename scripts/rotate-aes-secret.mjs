#!/usr/bin/env node
import crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { MongoClient, BSON } from 'mongodb';
import { isDeepStrictEqual } from 'node:util';
import jsondiffpatch from 'jsondiffpatch';

const historyPatch = jsondiffpatch.create({
  objectHash: (obj, index) => obj.name || obj.id || obj._id || `$$index:${index}`
});

// The application takes 32 JavaScript characters, then encodes them as UTF-8.
export function deriveKey(secret) {
  if (typeof secret !== 'string') throw new Error('Both AES secrets are required.');
  const key = Buffer.from(secret.substring(0, 32), 'utf8');
  if (key.length !== 32) throw new Error('Each effective AES key must contain exactly 32 bytes.');
  return key;
}

function rotateValue(value, oldKey, newKey) {
  if (typeof value !== 'string') throw new Error('A marked field cannot safely decrypt as AES-GCM.');
  const parts = value.split(':');
  if (parts.length !== 3 || !/^[0-9a-f]{32}$/i.test(parts[0]) ||
      !/^(?:[0-9a-f]{2})*$/i.test(parts[1]) || !/^[0-9a-f]{32}$/i.test(parts[2])) {
    throw new Error('A marked field cannot safely decrypt as AES-GCM.');
  }
  let plaintext;
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', oldKey, Buffer.from(parts[0], 'hex'));
    decipher.setAuthTag(Buffer.from(parts[2], 'hex'));
    plaintext = Buffer.concat([decipher.update(Buffer.from(parts[1], 'hex')), decipher.final()]);
  } catch {
    throw new Error('A marked field cannot safely decrypt as AES-GCM.');
  }
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv('aes-256-gcm', newKey, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return `${iv.toString('hex')}:${encrypted.toString('hex')}:${cipher.getAuthTag().toString('hex')}`;
}

function inspectMarkedObjects(value, path, allowed, updates, rotate) {
  if (!value || typeof value !== 'object') return;
  const prototype = Object.getPrototypeOf(value);
  if (!Array.isArray(value) && prototype !== Object.prototype && prototype !== null) return;
  if (Object.hasOwn(value, '_encrypt')) {
    if (!allowed.has(path)) throw new Error('An encrypted object has an unsupported location.');
    if (!Array.isArray(value._encrypt)) throw new Error('An encryption field list is invalid.');
    for (const field of value._encrypt) {
      if (typeof field !== 'string' || !field || field.includes('.') || field.startsWith('$') ||
          ['_id', '_encrypt', '__proto__', 'constructor', 'prototype'].includes(field)) {
        throw new Error('An encrypted field name is unsafe.');
      }
      if (Object.hasOwn(value, field) && value[field]) {
        const fieldPath = path ? `${path}.${field}` : field;
        updates[fieldPath] = rotate(value[field]);
      }
    }
  }
  for (const [key, child] of Object.entries(value)) {
    if (key === '_encrypt') continue;
    inspectMarkedObjects(child, path ? `${path}.${key}` : key, allowed, updates, rotate);
  }
}

export function transformDocument(doc, oldKey, newKey, history, rotate = value => rotateValue(value, oldKey, newKey)) {
  if (history && (doc.delta != null || doc.update != null)) {
    throw new Error('History deltas and serialized history updates are not supported.');
  }
  const allowed = new Set(history ? ['', 'metadata', 'item', 'item.metadata'] : ['', 'metadata']);
  const updates = Object.create(null);
  inspectMarkedObjects(doc, '', allowed, updates, rotate);
  return updates;
}

const historyError = (reason = 'unsupported format') => new Error(`History cannot be safely reconstructed and rotated: ${reason}.`);
const cloneDocument = value => BSON.deserialize(BSON.serialize(value));

function rotateState(state, oldKey, newKey, rotate) {
  const result = cloneDocument(state);
  const updates = transformDocument(result, oldKey, newKey, false, rotate);
  for (const [path, value] of Object.entries(updates)) {
    const parts = path.split('.');
    let target = result;
    for (const part of parts.slice(0, -1)) target = target[part];
    target[parts.at(-1)] = value;
  }
  return result;
}

function markers(state) {
  return [state._encrypt ?? [], state.metadata?._encrypt ?? []];
}

function replaceEncryptedDelta(original, generated, markerLists) {
  const result = cloneDocument(original);
  const updates = Object.create(null);
  for (let i = 0; i < markerLists.length; i++) {
    const node = i === 0 ? result : result.metadata;
    const replacement = i === 0 ? generated : generated?.metadata;
    if (node == null) continue;
    if (Array.isArray(node) || typeof node !== 'object') throw historyError();
    for (const field of markerLists[i]) {
      if (!Object.hasOwn(node, field)) continue;
      if (replacement == null || Array.isArray(replacement) || !Object.hasOwn(replacement, field)) throw historyError();
      node[field] = replacement[field];
      updates[i === 0 ? `delta.${field}` : `delta.metadata.${field}`] = replacement[field];
    }
  }
  return { delta: result, updates };
}

function reconstructHistory(records, target, deltas) {
  let base = -1;
  for (let i = 0; i <= target; i++) if (records[i].item != null) base = i;
  if (base < 0) throw historyError();
  let state = cloneDocument(records[base].item);
  for (let i = base + 1; i <= target; i++) {
    const delta = deltas[i];
    if (delta != null) state = historyPatch.patch(state, cloneDocument(delta));
  }
  return state;
}

function planHistory(records, oldKey, newKey, rotate) {
  const updates = new Map();
  const groups = new Map();
  for (const doc of records) {
    if (doc.update != null) throw new Error('Serialized history updates are not supported.');
    const withoutDelta = { ...doc, delta: undefined };
    const update = transformDocument(withoutDelta, oldKey, newKey, true, rotate);
    updates.set(doc, update);
    if (doc.delta != null) {
      if (doc.id == null) throw historyError('missing id');
    }
    if (doc.id != null) {
      const id = BSON.EJSON.stringify({ id: doc.id }, { relaxed: false });
      if (!groups.has(id)) groups.set(id, []);
      groups.get(id).push(doc);
    }
  }
  for (const group of groups.values()) {
    if (!group.some(doc => doc.delta != null)) continue;
    if (group.some(doc => !Number.isSafeInteger(doc._version) || doc._version < 0)) throw historyError('invalid version');
    group.sort((a, b) => a._version - b._version);
    const oldDeltas = group.map(doc => doc.delta);
    const newDeltas = [...oldDeltas];
    let state = null;
    let previousVersion = null;
    for (let i = 0; i < group.length; i++) {
      const doc = group[i];
      if (previousVersion != null && doc._version !== previousVersion + 1) throw historyError('version gap');
      if (doc.item != null) {
        if (state != null && !isDeepStrictEqual(state, doc.item)) throw historyError('snapshot mismatch');
        state = cloneDocument(doc.item);
      }
      if (doc.delta != null) {
        if (state == null) throw historyError('missing baseline');
        const before = state;
        let after;
        try { after = historyPatch.patch(cloneDocument(before), cloneDocument(doc.delta)); }
        catch { throw historyError('original delta failed'); }
        const beforeMarkers = markers(before);
        if (!isDeepStrictEqual(beforeMarkers, markers(after))) throw historyError('encryption markers changed');
        const rotatedBefore = rotateState(before, oldKey, newKey, rotate);
        const rotatedAfter = rotateState(after, oldKey, newKey, rotate);
        if (beforeMarkers.some(list => list.length > 0)) {
          const generatedDelta = historyPatch.diff(rotatedBefore, rotatedAfter);
          const replacement = replaceEncryptedDelta(doc.delta, generatedDelta, beforeMarkers);
          let checked;
          try { checked = historyPatch.patch(cloneDocument(rotatedBefore), cloneDocument(replacement.delta)); }
          catch { throw historyError('new delta failed'); }
          if (!isDeepStrictEqual(checked, rotatedAfter)) throw historyError('new delta mismatch');
          newDeltas[i] = replacement.delta;
          Object.assign(updates.get(doc), replacement.updates);
        }
        state = after;
      }
      previousVersion = doc._version;
    }
    const newGroup = group.map(doc => {
      const result = cloneDocument(doc);
      for (const [path, value] of Object.entries(updates.get(doc))) {
        if (path === 'delta' || path.startsWith('delta.')) continue;
        const parts = path.split('.');
        let target = result;
        for (const part of parts.slice(0, -1)) target = target[part];
        target[parts.at(-1)] = value;
      }
      return result;
    });
    for (let i = 0; i < group.length; i++) {
      let oldVersion, newVersion;
      try {
        oldVersion = reconstructHistory(group, i, oldDeltas);
        newVersion = reconstructHistory(newGroup, i, newDeltas);
      } catch { throw historyError('version replay failed'); }
      if (!isDeepStrictEqual(rotateState(oldVersion, oldKey, newKey, rotate), newVersion)) throw historyError('version replay mismatch');
    }
  }
  return updates;
}

export async function planDatabase(db, oldKey, newKey, session) {
  const collections = await db.listCollections({}, { nameOnly: false }).toArray();
  const changes = [];
  const rotated = new Map();
  const rotate = value => {
    if (!rotated.has(value)) rotated.set(value, rotateValue(value, oldKey, newKey));
    return rotated.get(value);
  };
  let fields = 0;
  for (const info of collections) {
    if (info.type === 'view' || info.name.startsWith('system.')) continue;
    const history = info.name.endsWith('_hist');
    const collection = db.collection(info.name);
    const documents = [];
    for await (const doc of collection.find({}, session ? { session } : {})) documents.push(doc);
    const historyUpdates = history ? planHistory(documents, oldKey, newKey, rotate) : null;
    for (const doc of documents) {
      if (info.name === 'config' && typeof doc.aes_secret === 'string' && doc.aes_secret !== '') {
        throw new Error('The database config contains aes_secret; resolve it before rotation.');
      }
      const updates = history ? historyUpdates.get(doc) : transformDocument(doc, oldKey, newKey, false, rotate);
      const count = Object.keys(updates).length;
      if (count) {
        if (info.type === 'timeseries') throw new Error('Encrypted time-series data is not supported.');
        if (!Object.hasOwn(doc, '_id')) throw new Error('A document has no id.');
        changes.push({ collection: info.name, id: doc._id, updates });
        fields += count;
      }
    }
  }
  return { changes, fields, verifiedCiphertexts: rotated.size };
}

async function run() {
  const args = process.argv.slice(2);
  if (args.includes('--help')) {
    console.log('Usage: node scripts/rotate-aes-secret.mjs --dry-run | --apply --confirm-db NAME --confirm-offline-and-backup');
    console.log('Set MONGODB_URL, MONGODB_DB, OLD_AES_SECRET and NEW_AES_SECRET in a protected environment.');
    return;
  }
  const dryRun = args.length === 1 && args[0] === '--dry-run';
  const apply = args.length === 4 && args[0] === '--apply' && args[1] === '--confirm-db' &&
    args[3] === '--confirm-offline-and-backup' && args[2] === process.env.MONGODB_DB;
  if (!dryRun && !apply) throw new Error('Choose --dry-run or confirm the exact database, offline state, and verified backup.');
  if (!process.env.MONGODB_URL || !process.env.MONGODB_DB) throw new Error('MONGODB_URL and MONGODB_DB are required.');
  const oldKey = deriveKey(process.env.OLD_AES_SECRET);
  const newKey = deriveKey(process.env.NEW_AES_SECRET);
  if (crypto.timingSafeEqual(oldKey, newKey)) throw new Error('The effective old and new AES keys must differ.');
  const client = new MongoClient(process.env.MONGODB_URL, { appName: 'openflow-aes-rotation' });
  let transactionStarted = false;
  try {
    await client.connect();
    const db = client.db(process.env.MONGODB_DB);
    if (dryRun) {
      const plan = await planDatabase(db, oldKey, newKey);
      if (plan.verifiedCiphertexts === 0) throw new Error('No encrypted fields were found; the old key cannot be verified.');
      console.log(`Dry run passed: ${plan.changes.length} documents, ${plan.fields} encrypted fields. No writes made.`);
      return;
    }
    // Refuse unsupported records before starting any writes.
    await planDatabase(db, oldKey, newKey);
    const session = client.startSession();
    try {
      let summary;
      await session.withTransaction(async () => {
        transactionStarted = true;
        const plan = await planDatabase(db, oldKey, newKey, session);
        if (plan.verifiedCiphertexts === 0) throw new Error('No encrypted fields were found; the old key cannot be verified.');
        for (const change of plan.changes) {
          const result = await db.collection(change.collection).updateOne(
            { _id: change.id }, { $set: change.updates }, { session }
          );
          if (result.matchedCount !== 1) throw new Error('A document changed during rotation.');
        }
        summary = { documents: plan.changes.length, fields: plan.fields };
      }, { readConcern: { level: 'snapshot' }, writeConcern: { w: 'majority' } });
      console.log(`Rotation committed: ${summary.documents} documents, ${summary.fields} encrypted fields.`);
      console.log('Keep writers stopped until the new deployment secret is set and reads are verified.');
    } finally {
      await session.endSession();
    }
  } catch (error) {
    if (transactionStarted) {
      console.error('The transaction did not report success. Its commit outcome may be unknown.');
      console.error('Keep writers stopped and verify the database or restore the verified backup.');
    }
    throw error;
  } finally {
    await client.close();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  run().catch(error => {
    const safeMessages = [
      'Both AES secrets are required.', 'Each effective AES key must contain exactly 32 bytes.',
      'The effective old and new AES keys must differ.', 'MONGODB_URL and MONGODB_DB are required.',
      'Choose --dry-run or confirm the exact database, offline state, and verified backup.',
      'A marked field cannot safely decrypt as AES-GCM.', 'An encrypted object has an unsupported location.',
      'An encryption field list is invalid.', 'An encrypted field name is unsafe.',
      'History deltas and serialized history updates are not supported.',
      'Serialized history updates are not supported.', 'History cannot be safely reconstructed and rotated.',
      'The database config contains aes_secret; resolve it before rotation.',
      'Encrypted time-series data is not supported.', 'A document has no id.',
      'No encrypted fields were found; the old key cannot be verified.', 'A document changed during rotation.'
    ];
    const safeHistoryErrors = new Set(['unsupported format', 'missing id', 'invalid version', 'version gap', 'snapshot mismatch', 'missing baseline', 'original delta failed', 'encryption markers changed', 'unrelated delta changed', 'new delta failed', 'new delta mismatch', 'version replay failed', 'version replay mismatch']);
    const historyReason = /^History cannot be safely reconstructed and rotated: ([a-z ]+)\.$/.exec(error.message)?.[1];
    console.error(safeMessages.includes(error.message) || safeHistoryErrors.has(historyReason) ? error.message : 'Rotation failed. Check connectivity, permissions, and transaction support.');
    process.exitCode = 1;
  });
}
