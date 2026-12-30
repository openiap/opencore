#!/usr/bin/env node
// DESTRUCTIVE: run only on a disposable, offline, network-isolated restored copy.
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { isDeepStrictEqual } from 'node:util';
import { BSON, MongoClient } from 'mongodb';
import jsondiffpatch from 'jsondiffpatch';
import { deriveKey } from './rotate-aes-secret.mjs';

const patcher = jsondiffpatch.create({
  objectHash: (obj, index) => obj.name || obj.id || obj._id || `$$index:${index}`
});
const bsonOptions = { promoteLongs: false, promoteBuffers: false };
const clone = value => BSON.deserialize(BSON.serialize(value), bsonOptions);
const identity = value => BSON.EJSON.stringify({ value }, { relaxed: false });
const fail = () => { throw new Error('verification failed'); };

function settings() {
  if (process.env.ROTATION_VERIFY_COPY !== '1') fail();
  const uri = process.env.TEST_MONGO_URI;
  if (!uri || !/^mongodb:\/\//i.test(uri)) fail();
  const url = new URL(uri);
  // Single literal localhost host; no SRV, alternate hosts, sockets, or proxy options.
  if (url.hostname !== 'localhost' || url.hash || !url.pathname || url.pathname === '/') fail();
  const options = [...url.searchParams];
  if (options.some(([k]) => !['replicaset', 'directconnection', 'authsource', 'authmechanism', 'tls'].includes(k.toLowerCase()))) fail();
  const one = name => options.filter(([k]) => k.toLowerCase() === name).map(([, v]) => v);
  if (one('replicaset').length !== 1 || one('replicaset')[0] !== 'backupverify') fail();
  if (one('directconnection').length !== 1 || one('directconnection')[0].toLowerCase() !== 'true') fail();
  if (new Set(options.map(([k]) => k.toLowerCase())).size !== options.length) fail();
  const dbName = decodeURIComponent(url.pathname.slice(1));
  if (!dbName || /[/\\. "$\0]/.test(dbName) || ['admin', 'local', 'config'].includes(dbName)) fail();
  const oldKey = deriveKey(process.env.OLD_AES_SECRET);
  const newKey = deriveKey(process.env.NEW_AES_SECRET);
  if (crypto.timingSafeEqual(oldKey, newKey)) fail();
  return { uri, dbName, oldKey, newKey };
}

function normalize(document, key, allowed = new Set(['', 'metadata'])) {
  const result = clone(document);
  function visit(value, path) {
    if (!value || typeof value !== 'object') return;
    const proto = Object.getPrototypeOf(value);
    if (!Array.isArray(value) && proto !== Object.prototype && proto !== null) return;
    if (Object.hasOwn(value, '_encrypt')) {
      if (!allowed.has(path) || !Array.isArray(value._encrypt)) fail();
      for (const field of value._encrypt) {
        if (typeof field !== 'string' || !field || field.includes('.') || field.startsWith('$') ||
            ['_id', '_encrypt', '__proto__', 'constructor', 'prototype'].includes(field)) fail();
        if (Object.hasOwn(value, field) && value[field]) {
          if (typeof value[field] !== 'string') fail();
          const parts = value[field].split(':');
          if (parts.length !== 3 || !/^[0-9a-f]{32}$/i.test(parts[0]) ||
              !/^(?:[0-9a-f]{2})*$/i.test(parts[1]) || !/^[0-9a-f]{32}$/i.test(parts[2])) fail();
          const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(parts[0], 'hex'));
          decipher.setAuthTag(Buffer.from(parts[2], 'hex'));
          value[field] = Buffer.concat([decipher.update(Buffer.from(parts[1], 'hex')), decipher.final()]);
        }
      }
    }
    for (const [k, child] of Object.entries(value)) if (k !== '_encrypt') visit(child, path ? `${path}.${k}` : k);
  }
  visit(result, '');
  return result;
}

function history(records, key) {
  const groups = new Map();
  const metadata = new Map();
  const versions = new Map();
  for (const doc of records) {
    if (doc.update != null || !Object.hasOwn(doc, '_id')) fail();
    const id = identity(doc._id);
    if (metadata.has(id)) fail();
    const meta = clone(doc);
    delete meta.item;
    delete meta.delta;
    metadata.set(id, normalize(meta, key));
    if (doc.id == null) {
      if (doc.delta != null || doc.item == null) fail();
      versions.set(id, normalize(doc.item, key));
      continue;
    }
    const groupId = identity(doc.id);
    if (!groups.has(groupId)) groups.set(groupId, []);
    groups.get(groupId).push(doc);
  }
  for (const group of groups.values()) {
    if (group.some(d => !Number.isSafeInteger(d._version) || d._version < 0)) fail();
    group.sort((a, b) => a._version - b._version);
    let state, previous;
    for (const doc of group) {
      if (previous != null && doc._version !== previous + 1) fail();
      if (doc.item != null && doc.delta != null) fail();
      if (doc.item != null) {
        if (state != null && !isDeepStrictEqual(state, doc.item)) fail();
        state = clone(doc.item);
      } else if (doc.delta != null) {
        if (state == null) fail();
        state = patcher.patch(clone(state), clone(doc.delta));
      } else fail();
      if (!state || typeof state !== 'object' || Array.isArray(state)) fail();
      versions.set(identity(doc._id), normalize(state, key));
      previous = doc._version;
    }
  }
  return { metadata, versions };
}

async function snapshot(db, key) {
  const infos = await db.listCollections({}, { nameOnly: false }).toArray();
  const result = new Map();
  let documents = 0, versions = 0;
  for (const info of infos) {
    if (info.type === 'view' || info.name.startsWith('system.')) continue;
    const docs = await db.collection(info.name).find({}, bsonOptions).toArray();
    documents += docs.length;
    if (info.name.endsWith('_hist')) {
      const h = history(docs, key);
      versions += h.versions.size;
      result.set(info.name, h);
    } else {
      const entries = new Map();
      for (const doc of docs) {
        if (!Object.hasOwn(doc, '_id')) fail();
        const id = identity(doc._id);
        if (entries.has(id)) fail();
        entries.set(id, normalize(doc, key));
      }
      result.set(info.name, entries);
    }
  }
  return { result, documents, versions };
}

async function rotate(uri, dbName) {
  const script = fileURLToPath(new URL('./rotate-aes-secret.mjs', import.meta.url));
  const env = { ...process.env, MONGODB_URL: uri, MONGODB_DB: dbName };
  await new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [script, '--apply', '--confirm-db', dbName, '--confirm-offline-and-backup'],
      { env, stdio: 'ignore' });
    child.once('error', reject);
    child.once('exit', (code, signal) => code === 0 && !signal ? resolve() : reject(new Error('rotation failed')));
  });
}

async function main() {
  const { uri, dbName, oldKey, newKey } = settings();
  const client = new MongoClient(uri, { ...bsonOptions, appName: 'openflow-rotation-copy-verification', serverSelectionTimeoutMS: 5000 });
  try {
    await client.connect();
    const hello = await client.db('admin').command({ hello: 1 });
    if (hello.setName !== 'backupverify' || !hello.isWritablePrimary) fail();
    const db = client.db(dbName);
    const before = await snapshot(db, oldKey);
    await rotate(uri, dbName);
    const after = await snapshot(db, newKey);
    if (!isDeepStrictEqual(before, after)) fail();
    console.log(`collections=${before.result.size} documents=${before.documents} history_versions=${before.versions}`);
  } finally {
    await client.close();
  }
}

main().catch(() => { console.error('verification_failed=1'); process.exitCode = 1; });
