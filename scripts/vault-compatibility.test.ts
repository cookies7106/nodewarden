import assert from 'node:assert/strict';
import test, { type TestContext } from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { StorageService } from '../src/services/storage';
import { handleAuthenticatedRoute } from '../src/router-authenticated';
import { handlePublicUploadAttachment } from '../src/handlers/attachments';
import { cipherToResponse } from '../src/handlers/ciphers';
import { bytesToBase64, encryptBw, decryptStr } from '../webapp/src/lib/crypto';
import { decryptSingleCipher } from '../webapp/src/lib/decrypt-cipher';
import { updateCipher, buildCipherImportPayload, repairCipherKeyMismatches } from '../webapp/src/lib/api/vault';
import { importCipherToDraft } from '../webapp/src/lib/app-support';
import { draftFromCipher } from '../webapp/src/components/vault/vault-page-helpers';
import { t as translate } from '../webapp/src/lib/i18n';

const owner = '00000000-0000-4000-8000-000000000001';
const otherOwner = '00000000-0000-4000-8000-000000000002';
const id = '00000000-0000-4000-8000-000000000003';
const otherId = '00000000-0000-4000-8000-000000000004';
const attachmentId = '00000000-0000-4000-8000-000000000005';
const revision = '2026-10-04T00:00:00.000Z';
const enc = new Uint8Array(32).fill(1);
const mac = new Uint8Array(32).fill(2);
const session: any = { symEncKey: bytesToBase64(enc), symMacKey: bytesToBase64(mac) };
const encrypt = (value: string) => encryptBw(new TextEncoder().encode(value), enc, mac);

function testDatabase(sqlite: DatabaseSync) {
  return {
    batch: (statements: { run(): Promise<unknown> }[]) => Promise.all(statements.map((statement) => statement.run())),
    prepare(sql: string) {
      let values: any[] = [];
      const statement = {
        bind(...bound: any[]) { values = bound; return statement; },
        async run() { const result = sqlite.prepare(sql).run(...values); return { success: true, meta: { changes: Number(result.changes) } }; },
        async all() { return { success: true, results: sqlite.prepare(sql).all(...values) }; },
        async first() { return sqlite.prepare(sql).get(...values) ?? null; },
      };
      return statement;
    },
  };
}

async function fixture(ctx: TestContext) {
  // Execute production SQL in a fresh in-memory SQLite database. Only the D1
  // result wrapper and unrelated audit/notification integrations are substituted.
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(async () => { await new Promise((resolve) => setImmediate(resolve)); sqlite.close(); });
  sqlite.exec(`
    CREATE TABLE ciphers(id TEXT PRIMARY KEY, user_id TEXT, type INTEGER,
      folder_id TEXT, name TEXT, notes TEXT, favorite INTEGER, data TEXT,
      reprompt INTEGER, key TEXT, created_at TEXT, updated_at TEXT,
      archived_at TEXT, deleted_at TEXT);
    CREATE TABLE attachments(id TEXT PRIMARY KEY, cipher_id TEXT,
      file_name TEXT, size INTEGER, size_name TEXT, key TEXT);
    CREATE TABLE folders(id TEXT PRIMARY KEY, user_id TEXT, name TEXT,
      created_at TEXT, updated_at TEXT);
    CREATE TABLE devices(user_id TEXT, push_token TEXT);
  `);
  const db: any = testDatabase(sqlite);
  ctx.mock.method(StorageService.prototype, 'updateRevisionDate', async () => revision);
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {});
  ctx.mock.method(StorageService.prototype, 'getConfigValue', async () => null);
  ctx.mock.method(StorageService.prototype, 'pruneAuditLogs', async () => {});
  const deletedBlobs: string[] = [];
  const notifications: any[] = [];
  const env: any = {
    DB: db,
    ATTACHMENTS: { delete: async (key: string) => { deletedBlobs.push(key); } },
    NOTIFICATIONS_HUB: {
      idFromName: (name: string) => name,
      get: () => ({ fetch: async (_url: string, init: RequestInit) => { notifications.push(JSON.parse(init.body as string)); return new Response(null, { status: 204 }); } }),
    },
  };
  const storage = new StorageService(db);
  const base: any = {
    id, userId: owner, type: 1, name: await encrypt('Initial title'),
    notes: await encrypt('Notes'), favorite: false, folderId: null, key: null,
    login: { username: await encrypt('Username'), password: await encrypt('Password') },
    createdAt: revision, updatedAt: revision, deletedAt: null,
  };
  await storage.saveCipher(base);
  await storage.saveCipher({ ...base, id: otherId, userId: otherOwner });
  const route = async (path: string, method: string, body?: unknown, headers: Record<string, string> = {}) => {
    const request = new Request(`https://vault.example.test${path}`, {
      method, headers: { 'Content-Type': 'application/json', ...headers },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    const response = await handleAuthenticatedRoute(request, env, owner, { id: owner } as any, path, method);
    assert.ok(response, `${method} ${path} must be handled`);
    return response;
  };
  const attachment = { id: attachmentId, cipherId: id, fileName: await encrypt('file.txt'), key: null, size: 7, sizeName: '7 B' };
  return { storage, base, env, sqlite, route, deletedBlobs, notifications, attachment };
}

test('whole-second SDK saves accept the current second and reject stale or fractional revisions', async (ctx) => {
  const f = await fixture(ctx);
  await f.storage.saveCipher({ ...f.base, updatedAt: '2026-10-04T00:00:00.456Z' });
  const path = `/api/ciphers/${id}`;
  const name = await encrypt('Changed');
  for (const lastKnownRevisionDate of ['2026-10-03T23:59:59Z', revision]) {
    assert.equal((await f.route(path, 'PUT', { name, lastKnownRevisionDate })).status, 400);
  }
  assert.equal((await f.route(path, 'PUT', { name, lastKnownRevisionDate: '2026-10-04T00:00:00Z' })).status, 200);
});

test('cipher writes normalize blank optional passkey metadata without accepting plaintext', async (ctx) => {
  const f = await fixture(ctx);
  const credential = { creationDate: revision } as Record<string, unknown>;
  for (const key of ['credentialId', 'keyType', 'keyAlgorithm', 'keyCurve', 'keyValue', 'rpId', 'counter', 'discoverable']) {
    credential[key] = await encrypt(key);
  }
  const body = { name: f.base.name, type: 1, login: { fido2Credentials: [{
    ...credential, userHandle: '', userName: ' ', rpName: '', userDisplayName: await encrypt('Display name'),
  }] } };
  const response = await f.route(`/api/ciphers/${id}`, 'PUT', body);
  assert.equal(response.status, 200);
  const expected = { ...body.login.fido2Credentials[0], userHandle: null, userName: null, rpName: null };
  assert.deepEqual((await response.json() as any).login.fido2Credentials, [expected]);
  assert.deepEqual((await f.storage.getCipherForUser(id, owner))?.login?.fido2Credentials, [expected]);

  const created = await f.route('/api/ciphers', 'POST', body);
  assert.equal(created.status, 200);
  assert.deepEqual((await created.json() as any).login.fido2Credentials, [expected]);
  const imported = await f.route('/api/ciphers/import', 'POST', { ciphers: [body] });
  assert.equal(imported.status, 200);
  const ciphers = await f.storage.getAllCiphers(owner);
  assert.equal(ciphers.length, 3);
  assert.ok(ciphers.every((cipher) => cipher.login?.fido2Credentials?.[0].rpName === null));

  for (const [key, value] of [['rpName', 'example.test'], ['discoverable', true], ['keyValue', '']] as const) {
    const rejected = await f.route(`/api/ciphers/${id}`, 'PUT', {
      ...body, login: { fido2Credentials: [{ ...credential, [key]: value }] },
    });
    assert.equal(rejected.status, 400);
    assert.match(await rejected.text(), new RegExp(`FIDO2 credential ${key} must be an encrypted string`));
  }
});

test('sync canonicalizes stored login aliases and reports passkey-only two-step verification across cache hits', async (ctx) => {
  const f = await fixture(ctx);
  const uri = await encrypt('https://example.test');
  const checksum = await encrypt('checksum');
  const login = { Username: f.base.login.username, Uris: [{ Uri: uri, UriChecksum: checksum, Match: 3, extra: 1 }] };
  await f.storage.saveCipher({ ...f.base, Login: login, login: { ...login, username: null } as any });

  const user = { id: owner, email: 'owner@example.test', status: 'active' } as any;
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => user);
  ctx.mock.method(StorageService.prototype, 'getRevisionDate', async () => revision);
  ctx.mock.method(StorageService.prototype, 'getAccountPasskeyCredentialsByUserId', async () => []);
  let count = 0;
  const countPasskeys: StorageService['countAccountPasskeyCredentialsByUserId'] = async (userId, purpose) => {
    assert.equal(userId, owner);
    assert.equal(purpose, 'twoFactor');
    return count;
  };
  ctx.mock.method(StorageService.prototype, 'countAccountPasskeyCredentialsByUserId', countPasskeys);
  const cache = new Map<string, Response>();
  const previousCaches = Object.getOwnPropertyDescriptor(globalThis, 'caches');
  Object.defineProperty(globalThis, 'caches', { configurable: true, value: { default: {
    match: async (request: Request) => cache.get(request.url)?.clone(),
    put: async (request: Request, response: Response) => { cache.set(request.url, response); },
  } } });
  ctx.after(() => {
    if (previousCaches) Object.defineProperty(globalThis, 'caches', previousCaches);
    else Reflect.deleteProperty(globalThis, 'caches');
  });
  const sync = async () => {
    const request = new Request('https://vault.example.test/api/sync?excludeDomains=true&excludeSends=true');
    const response = await handleAuthenticatedRoute(request, f.env, owner, user, '/api/sync', 'GET');
    assert.equal(response?.status, 200);
    return await response!.json() as any;
  };

  const initial = await sync();
  assert.equal(initial.profile.twoFactorEnabled, false);
  assert.equal(Object.hasOwn(initial.ciphers[0], 'Login'), false);
  assert.deepEqual(initial.ciphers[0].login, {
    username: null, uris: [{ uri, uriChecksum: checksum, match: 3, extra: 1 }], fido2Credentials: null,
  });
  count = 1;
  assert.equal((await sync()).profile.twoFactorEnabled, true);
  assert.equal((await (await f.route('/api/accounts/profile', 'GET')).json() as any).twoFactorEnabled, true);
  count = 0;
  assert.equal((await sync()).profile.twoFactorEnabled, false);
  assert.equal(cache.size, 2);
});

test('direct attachment upload preserves the revision from metadata creation for a subsequent cipher save', async (ctx) => {
  const f = await fixture(ctx);
  f.env.JWT_SECRET = 'synthetic-attachment-test-secret-for-signing';
  f.env.ATTACHMENTS.get = async () => null;
  let uploaded = '';
  f.env.ATTACHMENTS.put = async (_path: string, body: ReadableStream) => { uploaded = await new Response(body).text(); };
  const path = `/api/ciphers/${id}`;
  const created = await f.route(`${path}/attachment/v2`, 'POST', { fileName: f.attachment.fileName, key: await encrypt('key'), fileSize: 7 });
  assert.equal(created.status, 200);
  const metadata = await created.json() as any;
  const lastKnownRevisionDate = metadata.cipherResponse.revisionDate;
  await new Promise((resolve) => setTimeout(resolve, 10));
  const upload = await handlePublicUploadAttachment(new Request(metadata.url, {
    method: 'PUT', body: 'payload', headers: { 'Content-Length': '7' },
  }), f.env, id, metadata.attachmentId);
  assert.equal(upload.status, 201);
  assert.equal(uploaded, 'payload');
  assert.equal((await f.storage.getCipherForUser(id, owner))?.updatedAt, lastKnownRevisionDate);
  assert.equal((await f.route(path, 'PUT', { name: await encrypt('Changed'), lastKnownRevisionDate })).status, 200);
  assert.equal((await f.route(path, 'PUT', { name: await encrypt('Stale'), lastKnownRevisionDate })).status, 400);
});

for (const method of ['PUT', 'POST']) {
  test(`${method} bulk soft delete and restore retain ownership and return restored items`, async (ctx) => {
    const f = await fixture(ctx);
    await f.storage.saveAttachment(f.attachment);
    const ids = [id, otherId, id, '00000000-0000-4000-8000-000000000099'];
    assert.equal((await f.route('/api/ciphers/delete', method, { ids })).status, 204);
    assert.ok((await f.storage.getCipherForUser(id, owner))?.deletedAt);
    assert.equal((await f.storage.getCipherForUser(otherId, otherOwner))?.deletedAt, null);
    const response = await f.route('/api/ciphers/restore', method, { ids });
    assert.equal(response.status, 200);
    const body: any = await response.json();
    assert.equal(body.object, 'list');
    assert.equal(body.continuationToken, null);
    assert.equal(body.data.length, 1);
    assert.equal(body.data[0].id, id);
    assert.equal(body.data[0].deletedDate, null);
    assert.equal(body.data[0].attachments[0].id, attachmentId);
    assert.deepEqual(f.deletedBlobs, []);
    const empty: any = await (await f.route('/api/ciphers/restore', method, { ids: [] })).json();
    assert.deepEqual(empty.data, []);
  });
}

for (const [path, method] of [['/api/ciphers', 'DELETE'], ['/api/ciphers/delete-permanent', 'POST']]) {
  test(`${method} ${path} permanently deletes only owned items and their attachments`, async (ctx) => {
    const f = await fixture(ctx);
    await f.storage.saveAttachment(f.attachment);
    await f.storage.saveAttachment({ ...f.attachment, id: otherId, cipherId: otherId });
    assert.equal((await f.route(path, method, { ids: [id, otherId, id] })).status, 204);
    assert.equal(await f.storage.getCipherForUser(id, owner), null);
    assert.ok(await f.storage.getCipherForUser(otherId, otherOwner));
    assert.equal(await f.storage.getAttachment(attachmentId), null);
    assert.ok(await f.storage.getAttachment(otherId));
    assert.deepEqual(f.deletedBlobs, [`${id}/${attachmentId}`]);
  });
}

test('single POST delete alias is permanent; existing root DELETE still moves an active item to trash', async (ctx) => {
  const f = await fixture(ctx);
  assert.equal((await f.route(`/api/ciphers/${id}`, 'DELETE')).status, 200);
  assert.ok((await f.storage.getCipherForUser(id, owner))?.deletedAt);
  assert.equal((await f.route(`/api/ciphers/${id}/delete`, 'POST')).status, 204);
  assert.equal(await f.storage.getCipherForUser(id, owner), null);
  assert.equal((await f.route(`/api/ciphers/${otherId}/delete`, 'POST')).status, 404);
});

test('invalid bulk requests are rejected without changing vault items', async (ctx) => {
  const f = await fixture(ctx);
  for (const [path, method] of [['/api/ciphers', 'DELETE'], ['/api/ciphers/delete', 'PUT'], ['/api/ciphers/restore', 'PUT']]) {
    assert.equal((await f.route(path, method, {})).status, 400);
    assert.equal((await f.route(path, method, { ids: 'invalid' })).status, 400);
  }
  assert.deepEqual(await f.storage.getCipherForUser(id, owner), await f.storage.getCipher(id));
  assert.equal((await f.storage.getCipherForUser(id, owner))?.deletedAt, null);
});

test('stale updates less than a second apart cannot bypass checks with attachment metadata', async (ctx) => {
  const f = await fixture(ctx);
  await f.storage.saveAttachment(f.attachment);
  await f.storage.saveCipher({ ...f.base, updatedAt: '2026-10-04T00:00:00.001Z' });
  const response = await f.route(`/api/ciphers/${id}`, 'PUT', {
    name: await encrypt('Stale title'), lastKnownRevisionDate: revision,
    attachments2: { [attachmentId]: { fileName: await encrypt('Stale file') } },
  });
  assert.equal(response.status, 400);
  assert.equal((await f.storage.getCipherForUser(id, owner))?.name, f.base.name);
  assert.equal((await f.storage.getAttachment(attachmentId))?.fileName, f.attachment.fileName);
  assert.equal(f.notifications.length, 0);
});

test('a write conflict detected after reading leaves attachment metadata untouched', async (ctx) => {
  const f = await fixture(ctx);
  await f.storage.saveAttachment(f.attachment);
  const update = StorageService.prototype.updateCipherIfUnchanged;
  ctx.mock.method(StorageService.prototype, 'updateCipherIfUnchanged', async function (this: StorageService, cipher: any, expected: string) {
    await f.storage.saveCipher({ ...f.base, updatedAt: '2026-10-04T00:00:01.000Z' });
    return update.call(this, cipher, expected);
  });
  assert.equal((await f.route(`/api/ciphers/${id}`, 'PUT', {
    name: await encrypt('Stale title'), lastKnownRevisionDate: revision,
    attachments2: { [attachmentId]: { fileName: await encrypt('Stale file') } },
  })).status, 400);
  assert.equal((await f.storage.getAttachment(attachmentId))?.fileName, f.attachment.fileName);
  assert.equal(f.notifications.length, 0);
});

test('concurrent saves from the same revision accept only one, even in the same millisecond', async (ctx) => {
  const f = await fixture(ctx);
  ctx.mock.method(Date, 'now', () => Date.parse(revision));
  const response = await Promise.all(['First title', 'Second title'].map(async (title) =>
    f.route(`/api/ciphers/${id}`, 'PUT', { name: await encrypt(title), lastKnownRevisionDate: revision })
  ));
  assert.deepEqual(response.map((r) => r.status).sort(), [200, 400]);
  assert.equal((await f.storage.getCipherForUser(id, owner))?.updatedAt, '2026-10-04T00:00:00.001Z');
});

test('a competing deletion cannot be resurrected by a delayed update', async (ctx) => {
  const f = await fixture(ctx);
  const get = StorageService.prototype.getCipherForUser;
  ctx.mock.method(StorageService.prototype, 'getCipherForUser', async function (this: StorageService, ...args: [string, string]) {
    const result = await get.apply(this, args);
    await f.storage.deleteCipher(id, owner);
    return result;
  });
  assert.equal((await f.route(`/api/ciphers/${id}`, 'PUT', { name: await encrypt('Delayed title') })).status, 400);
  assert.equal(await f.storage.getCipher(id), null);
});

test('normal legacy saves without a revision still work and nullable fields can be cleared', async (ctx) => {
  const f = await fixture(ctx);
  assert.equal((await f.route(`/api/ciphers/${id}`, 'PUT', { name: await encrypt('Legacy title'), notes: null, fields: [] })).status, 200);
  const saved = await f.storage.getCipherForUser(id, owner);
  assert.equal(saved?.notes, null);
  assert.deepEqual(saved?.fields, []);
});

test('storage conditional updates cannot change another owner or recreate missing items', async (ctx) => {
  const f = await fixture(ctx);
  assert.equal(await f.storage.updateCipherIfUnchanged({ ...f.base, userId: otherOwner }, revision), false);
  await f.storage.deleteCipher(id, owner);
  assert.equal(await f.storage.updateCipherIfUnchanged(f.base, revision), false);
  assert.equal(await f.storage.getCipher(id), null);
});

test('Web editing preserves linked IDs and field metadata through reorder, removal, encryption, storage and response', async (ctx) => {
  const f = await fixture(ctx);
  const extra = await encrypt('Future encrypted field');
  const cipher = {
    ...f.base,
    fields: [
      { type: 3, name: await encrypt('Linked username'), value: null, linkedId: 100, futureValue: extra },
      { type: 0, name: await encrypt('Remove me'), value: await encrypt('Remove value') },
      { type: 1, name: await encrypt('Keep me'), value: await encrypt('Secret'), futureValue: extra },
    ],
  };
  await f.storage.saveCipher(cipher);
  const decrypted = await decryptSingleCipher(cipherToResponse(cipher) as any, enc, mac);
  const draft = draftFromCipher(decrypted);
  draft.customFields = [draft.customFields[2], draft.customFields[0]];
  draft.name = 'Edited title';
  const updated = await updateCipher((path, init) => f.route(path, init!.method!, JSON.parse(init!.body as string)), session, decrypted, draft);
  assert.equal(updated.fields?.length, 2);
  assert.equal('lastKnownRevisionDate' in updated, false);
  assert.equal(updated.fields?.[1].linkedId, 100);
  for (const field of updated.fields || []) {
    assert.equal((field as any).futureValue, extra);
    assert.equal('decName' in field, false);
    assert.equal('decValue' in field, false);
  }
  const roundtrip = await decryptSingleCipher(updated, enc, mac);
  assert.equal(roundtrip.decName, 'Edited title');
  assert.equal(roundtrip.fields?.[0].decValue, 'Secret');
  assert.equal((await f.storage.getCipherForUser(id, owner))?.fields?.[1].linkedId, 100);
});

for (const [type, property] of [[3, 'card'], [4, 'identity'], [2, 'secureNote']] as const) {
  test(`Web editing ${property} keeps unknown encrypted values without sending decoded properties`, async (ctx) => {
    const f = await fixture(ctx);
    const extra = await encrypt('Future secret');
    const source = { ...f.base, type, login: null, [property]: { futureEncrypted: extra, decFutureEncrypted: 'Decoded secret', type: 0 } };
    await f.storage.saveCipher(source);
    const decrypted = await decryptSingleCipher(cipherToResponse(source) as any, enc, mac);
    const draft = draftFromCipher(decrypted);
    draft.name = 'Changed';
    let payload: any;
    const updated = await updateCipher((path, init) => { payload = JSON.parse(init!.body as string); return f.route(path, init!.method!, payload); }, session, decrypted, draft);
    assert.equal(payload[property].futureEncrypted, extra);
    assert.equal('decFutureEncrypted' in payload[property], false);
    assert.equal((updated as any)[property].futureEncrypted, extra);
  });
}

test('Web sends the revision captured at edit start and exposes a localized conflict while preserving the draft', async (ctx) => {
  const f = await fixture(ctx);
  const initial = await decryptSingleCipher(cipherToResponse(f.base) as any, enc, mac);
  const draft = draftFromCipher(initial);
  draft.name = 'Unsaved edit';
  const newer = { ...f.base, name: await encrypt('New remote title'), updatedAt: '2026-10-04T00:00:00.500Z' };
  await f.storage.saveCipher(newer);
  const synced = await decryptSingleCipher(cipherToResponse(newer) as any, enc, mac);
  let submitted: any;
  await assert.rejects(updateCipher((path, init) => {
    submitted = JSON.parse(init!.body as string);
    return f.route(path, init!.method!, submitted);
  }, session, synced, draft), (error: any) => {
    assert.equal(error.status, 400);
    assert.equal(error.message, translate('txt_item_changed_elsewhere'));
    return true;
  });
  assert.equal(submitted.lastKnownRevisionDate, revision);
  assert.equal(draft.name, 'Unsaved edit');
  assert.equal((await f.storage.getCipherForUser(id, owner))?.name, newer.name);
});

test('plaintext import keeps linked field IDs attached to the encrypted field', async () => {
  const draft = importCipherToDraft({ type: 1, name: 'Imported', fields: [{ type: 3, name: 'Linked', value: null, linkedId: 100 }] }, '');
  assert.equal(draft.customFields[0].linkedId, 100);
  const payload: any = await buildCipherImportPayload(session, draft);
  assert.equal(payload.fields[0].linkedId, 100);
  assert.equal(await decryptStr(payload.fields[0].name, enc, mac), 'Linked');
  assert.equal('lastKnownRevisionDate' in payload, false);
});

test('a draft cannot be saved into a different item after the selection changes', async (ctx) => {
  const f = await fixture(ctx);
  const cipher = await decryptSingleCipher(cipherToResponse(f.base) as any, enc, mac);
  const draft = draftFromCipher(cipher);
  let requested = false;
  await assert.rejects(updateCipher(async () => { requested = true; return new Response(); }, session, { ...cipher, id: otherId }, draft));
  assert.equal(requested, false);
});

test('automatic item-key repair preserves linked metadata and the intentional revision-date behavior', async (ctx) => {
  const f = await fixture(ctx);
  const itemEnc = new Uint8Array(32).fill(3);
  const itemMac = new Uint8Array(32).fill(4);
  const itemKey = new Uint8Array([...itemEnc, ...itemMac]);
  const extra = await encryptBw(new TextEncoder().encode('Future secret'), itemEnc, itemMac);
  const mixed = { ...f.base, key: await encryptBw(itemKey, enc, mac), fields: [
    { type: 3, name: await encrypt('Linked username'), value: null, linkedId: 100, futureEncrypted: extra },
  ] };
  await f.storage.saveCipher(mixed);
  const decrypted = await decryptSingleCipher(cipherToResponse(mixed) as any, enc, mac);
  const repaired = await repairCipherKeyMismatches((path, init) =>
    f.route(path, init!.method!, JSON.parse(init!.body as string), init!.headers as Record<string, string>), session, [decrypted]);
  assert.equal(repaired, 1);
  const saved = (await f.storage.getCipherForUser(id, owner))!;
  assert.equal(saved.updatedAt, revision);
  assert.equal(saved.fields?.[0].linkedId, 100);
  assert.equal((saved.fields?.[0] as any).futureEncrypted, extra);
  assert.equal(await decryptStr(saved.name, itemEnc, itemMac), 'Initial title');
  assert.equal(await decryptStr(saved.fields![0].name!, itemEnc, itemMac), 'Linked username');
  assert.equal('lastKnownRevisionDate' in saved, false);
});

test('file quota combines attachments and Send, isolates users and releases deleted bytes', async ctx => {
  const { readFileSync } = await import('node:fs');
  const db = new DatabaseSync(':memory:');
  ctx.after(() => db.close());
  db.exec(readFileSync(new URL('../migrations/0001_init.sql', import.meta.url), 'utf8'));
  db.exec(`
    INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,security_stamp,created_at,updated_at)
      VALUES ('a','a@example.org','','',0,1,'','',''), ('b','b@example.org','','',0,1,'','','');
    INSERT INTO config VALUES ('fileQuota.a','10');
    INSERT INTO ciphers(id,user_id,type,data,created_at,updated_at) VALUES ('c','a',1,'{}','','');
    INSERT INTO attachments(id,cipher_id,file_name,size,size_name) VALUES ('x','c','',4,'');
    INSERT INTO sends(id,user_id,type,name,data,key,created_at,updated_at,deletion_date)
      VALUES ('s','a',1,'','{"size":6}','','','',''), ('t','b',1,'','{"size":20}','','','','');
  `);
  const used = () => db.prepare("SELECT used_bytes FROM file_usage WHERE user_id='a'").get()?.used_bytes;
  assert.equal(used(), 10);
  assert.throws(() => db.exec('UPDATE attachments SET size=5'), /quota exceeded/);
  assert.throws(() => db.exec("UPDATE sends SET data='{\"size\":7}' WHERE id='s'"), /quota exceeded/);
  db.exec('DELETE FROM attachments');
  assert.equal(used(), 6);
  db.exec("UPDATE config SET value='0' WHERE key='fileQuota.a'");
  assert.throws(() => db.exec("INSERT INTO attachments(id,cipher_id,file_name,size,size_name) VALUES ('y','c','',1,'')"), /quota exceeded/);
  db.exec('DELETE FROM sends');
  assert.equal(used(), 0);
});

test('changing email preserves the vault key and derives login credentials with the new email', async ctx => {
  const { changeMasterPassword, deriveLoginHashLocally } = await import('../webapp/src/lib/api/auth');
  const { hkdfExpand, decryptBw } = await import('../webapp/src/lib/crypto');
  const password = 'test-only password';
  const email = 'old@example.org';
  const newEmail = 'new@example.org';
  const old = await deriveLoginHashLocally(email, password, 1000);
  const next = await deriveLoginHashLocally(newEmail, password, 1000);
  const key = new Uint8Array([...enc, ...mac]);
  const profileKey = await encryptBw(key, await hkdfExpand(old.masterKey, 'enc', 32), await hkdfExpand(old.masterKey, 'mac', 32));
  ctx.mock.method(globalThis, 'fetch', async () => Response.json({ kdfIterations: 1000 }));
  await changeMasterPassword(async (_, init) => {
    const body = JSON.parse(String(init?.body));
    assert.equal(body.masterPasswordHash, old.hash);
    assert.equal(body.newEmail, newEmail);
    assert.equal(body.authenticationData.masterPasswordAuthenticationHash, next.hash);
    assert.equal(body.unlockData.salt, newEmail);
    const decrypted = await decryptBw(body.unlockData.masterKeyWrappedUserKey,
      await hkdfExpand(next.masterKey, 'enc', 32), await hkdfExpand(next.masterKey, 'mac', 32));
    assert.deepEqual(decrypted, key);
    return new Response();
  }, { email, newEmail, currentPassword: password, newPassword: password, currentIterations: 1000, profileKey });
});

test('only the first user controls roles, and self-deletion clears files and account records', async ctx => {
  const { ensureStorageSchema } = await import('../src/services/storage-schema');
  const { AuthService } = await import('../src/services/auth');
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const db: any = testDatabase(sqlite);
  await ensureStorageSchema(db);
  const storage = new StorageService(db);
  const removed: string[] = [];
  const env: any = { DB: db, ATTACHMENTS: { delete: async (key: string) => removed.push(key) } };
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async (value: string) => value === 'valid');
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {});
  for (const userId of [owner, otherOwner, id]) {
    await storage.createUser({
      id: userId, email: userId + '@example.org', role: 'user', status: 'active', key: 'key',
      masterPasswordHash: 'test', kdfType: 0, kdfIterations: 1000, securityStamp: 'stamp',
      createdAt: revision, updatedAt: revision,
    } as any);
  }
  await ensureStorageSchema(db);
  const route = async (actor: string, path: string, method: string, body = {}) => {
    const user = await storage.getUserById(actor);
    assert.ok(user);
    const req = new Request('https://vault.example.test' + path, {
      method, body: JSON.stringify({ masterPasswordHash: 'valid', ...body }),
    });
    const response = await handleAuthenticatedRoute(req, env, actor, user, path, method);
    assert.ok(response);
    return response.status;
  };
  const admin = '/api/admin/users/';
  const stale = await storage.getUserById(otherOwner);
  assert.ok(stale);
  assert.equal(await route(owner, '/api/accounts/delete', 'POST'), 403);
  assert.equal(await storage.deleteUserById(owner), false);
  assert.equal(await route(owner, admin + otherOwner + '/role', 'PUT', { role: 'admin', masterPasswordHash: 'wrong' }), 400);
  assert.equal(await route(owner, admin + otherOwner + '/role', 'PUT', { role: 'admin' }), 200);
  assert.equal(await route(otherOwner, admin + id + '/role', 'PUT', { role: 'admin' }), 403);
  assert.equal(await route(otherOwner, admin + owner, 'DELETE'), 403);
  assert.equal(await route(otherOwner, admin + owner + '/status', 'PUT', { status: 'banned' }), 403);
  assert.equal(await route(otherOwner, '/api/accounts/delete', 'POST'), 403);
  assert.equal(await route(owner, admin + otherOwner + '/role', 'PUT', { role: 'user' }), 200);
  const victim = await storage.getUserById(otherOwner);
  assert.ok(victim);
  assert.equal(victim.role, 'user');
  sqlite.exec(`
    INSERT INTO ciphers(id,user_id,type,data,created_at,updated_at) VALUES ('c','${otherOwner}',1,'{}','','');
    INSERT INTO attachments(id,cipher_id,file_name,size,size_name) VALUES ('a','c','',1,'');
    INSERT INTO sends(id,user_id,type,name,data,key,created_at,updated_at,deletion_date)
      VALUES ('s','${otherOwner}',1,'','{"id":"f","size":5}','','','','');
    INSERT INTO config VALUES ('fileQuota.${otherOwner}','10');
    INSERT INTO webauthn_challenges(challenge_hash,scope,user_id,expires_at,created_at)
      VALUES ('challenge','test','${otherOwner}',1,0);
  `);
  assert.equal(await route(otherOwner, '/api/accounts/delete', 'POST', { masterPasswordHash: 'wrong' }), 400);
  assert.deepEqual(removed, []);
  assert.equal(await route(otherOwner, '/api/accounts/delete', 'POST'), 204);
  assert.deepEqual(removed, ['c/a', 'sends/s/f']);
  await storage.saveUser(stale);
  assert.equal(await storage.getUserById(otherOwner), null);
  assert.equal(await storage.getConfigValue('fileQuota.' + otherOwner), null);
  for (const table of ['attachments', 'sends', 'ciphers', 'webauthn_challenges']) {
    assert.equal(sqlite.prepare('SELECT 1 FROM ' + table).get(), undefined);
  }
  assert.equal(await storage.getUserCount(), 2);
});

async function notificationFixture(ctx: TestContext) {
  const { ensureStorageSchema } = await import('../src/services/storage-schema');
  const { saveMailConfig, MAIL_SETTINGS_KEY } = await import('../src/services/mail-notifications');
  const { DEFAULT_MAIL_RULES } = await import('../shared/mail-notifications');
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const db: any = testDatabase(sqlite);
  await ensureStorageSchema(db);
  const storage = new StorageService(db);
  for (const userId of [owner, otherOwner]) {
    await storage.createUser({ id: userId, email: userId + '@example.org', role: userId === owner ? 'admin' : 'user', status: 'active',
      key: 'key', masterPasswordHash: 'test', kdfType: 0, kdfIterations: 1000, securityStamp: 'stamp', createdAt: revision, updatedAt: revision } as any);
  }
  await saveMailConfig(db, MAIL_SETTINGS_KEY, { enabled: true, endpoint: 'https://mail.example.org/api/integration/notifications/send', defaults: DEFAULT_MAIL_RULES });
  const env: any = { DB: db, JWT_SECRET: 'test-only runtime secret with at least 32 chars' };
  return { sqlite, db, storage, env };
}

test('account mail respects inherited rules and overrides, throttles failures and never includes sensitive fields', async ctx => {
  const f = await notificationFixture(ctx);
  const { enqueueAccountMail, saveMailConfig, MAIL_USER_PREFIX } = await import('../src/services/mail-notifications');
  const event: any = { id: 'one', action: 'user.password.change', actorUserId: otherOwner, targetType: 'user', targetId: otherOwner, createdAt: revision,
    metadata: JSON.stringify({ ip: '203.0.113.10', userAgent: 'Firefox', password: 'LEAK', token: 'LEAK', recoveryCode: 'LEAK', key: 'LEAK' }) };
  await saveMailConfig(f.db, MAIL_USER_PREFIX + otherOwner, { email: 'alerts@example.org', rules: { login: false } });
  await enqueueAccountMail(f.db, event);
  let rows = f.sqlite.prepare('SELECT * FROM mail_outbox').all();
  assert.equal(rows.length, 1);
  assert.equal(rows[0].recipient, 'alerts@example.org');
  assert.match(String(rows[0].body), /Master password changed/);
  assert.match(String(rows[0].body), /Time \(UTC\):/);
  assert.match(String(rows[0].body), /203\.0\.113\.10/);
  assert.doesNotMatch(String(rows[0].body), /LEAK/);
  for (const action of ['auth.login.success', 'auth.refresh.failed.expired']) {
    await enqueueAccountMail(f.db, { ...event, id: action, action });
  }
  assert.equal(f.sqlite.prepare('SELECT COUNT(*) AS n FROM mail_outbox').get()?.n, 1);
  for (const id of ['failure-one', 'failure-two']) {
    await enqueueAccountMail(f.db, { ...event, id, action: 'auth.login.failed.two_factor' });
  }
  assert.equal(f.sqlite.prepare('SELECT COUNT(*) AS n FROM mail_outbox').get()?.n, 2);
  await enqueueAccountMail(f.db, { ...event, id: 'email-change', action: 'user.email.change', metadata: JSON.stringify({ previousEmail: 'old@example.org' }) });
  rows = f.sqlite.prepare("SELECT recipient FROM mail_outbox WHERE id LIKE 'email-change:%'").all();
  assert.deepEqual(rows.map(row => row.recipient).sort(), ['alerts@example.org', 'old@example.org']);
});

test('mail delivery encrypts the service key, retries failures and marks success without retaining the message body', async ctx => {
  const f = await notificationFixture(ctx);
  const { enqueueAccountMail, setMailSecret, deliverAccountMail } = await import('../src/services/mail-notifications');
  await setMailSecret(f.env, 'private-test-service-key-with-more-than-32-characters');
  const stored = f.sqlite.prepare("SELECT value FROM config WHERE key='mail.credential.v1'").get();
  assert.doesNotMatch(String(stored?.value), /private-test-service-key/);
  await enqueueAccountMail(f.db, { id: 'send', actorUserId: otherOwner, action: 'user.password.change', targetType: 'user', targetId: otherOwner, createdAt: revision } as any);
  let calls = 0;
  ctx.mock.method(globalThis, 'fetch', async (_url, options) => {
    calls++;
    assert.equal(options.redirect, 'error');
    assert.match(options.headers.Authorization, /^Bearer private-test-service-key/);
    assert.match(options.headers['X-Notification-ID'], /^[a-f0-9]{64}$/);
    return calls === 1 ? Response.json({ code: 502 }, {status: 502}) : Response.json({ code: 200 });
  });
  await deliverAccountMail(f.env);
  let row = f.sqlite.prepare('SELECT * FROM mail_outbox').get();
  assert.equal(row?.state, 'pending'); assert.equal(row?.attempts, 1);
  f.sqlite.exec('UPDATE mail_outbox SET next_attempt=0');
  await Promise.all([deliverAccountMail(f.env), deliverAccountMail(f.env)]);
  row = f.sqlite.prepare('SELECT * FROM mail_outbox').get();
  assert.equal(calls, 2);
  assert.equal(row?.state, 'sent'); assert.equal(row?.body, '');
});

test('mail configuration requires the super administrator and user changes require master password verification', async ctx => {
  const f = await notificationFixture(ctx);
  const { handleMailSettings } = await import('../src/handlers/mail-notifications');
  const { AuthService } = await import('../src/services/auth');
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async value => value === 'valid');
  const admin = await f.storage.getUserById(owner);
  const user = await f.storage.getUserById(otherOwner);
  assert.ok(admin); assert.ok(user);
  const req = (body: unknown) => new Request('https://vault.example.org/api/accounts/notifications', { method: 'PUT', body: JSON.stringify(body) });
  assert.equal((await handleMailSettings(new Request('https://vault.example.org/api/admin/mail'), f.env, user, true)).status, 403);
  assert.equal((await handleMailSettings(req({ email: 'alerts@example.org', rules: {}, masterPasswordHash: 'bad' }), f.env, user, false)).status, 400);
  assert.equal((await handleMailSettings(req({ email: 'alerts@example.org', rules: {login: false}, masterPasswordHash: 'valid' }), f.env, user, false)).status, 200);
  const self = await handleMailSettings(new Request('https://vault.example.org/api/accounts/notifications'), f.env, user, false);
  const prefs = await self.json() as any;
  assert.equal(prefs.preferences.email, 'alerts@example.org');
  assert.equal(prefs.preferences.rules.login, false);
  const { DEFAULT_MAIL_RULES } = await import('../shared/mail-notifications');
  assert.equal((await handleMailSettings(req({ enabled: true, endpoint: 'http://127.0.0.1/api/integration/notifications/send', defaults: DEFAULT_MAIL_RULES, masterPasswordHash: 'valid' }), f.env, admin, true)).status, 400);
  const system = await handleMailSettings(new Request('https://vault.example.org/api/admin/mail'), f.env, admin, true);
  assert.equal(system.status, 200);
  assert.doesNotMatch(await system.text(), /private-test-service-key|masterPasswordHash/);
});

test('mail endpoint has no deployment-specific default and disabled settings can be saved before setup', async ctx => {
  const f = await notificationFixture(ctx);
  const { mailSettings, MAIL_SETTINGS_KEY } = await import('../src/services/mail-notifications');
  const { handleMailSettings } = await import('../src/handlers/mail-notifications');
  const { DEFAULT_MAIL_RULES } = await import('../shared/mail-notifications');
  const { AuthService } = await import('../src/services/auth');
  await f.db.prepare('DELETE FROM config WHERE key=?').bind(MAIL_SETTINGS_KEY).run();
  const settings = await mailSettings(f.db);
  assert.equal(settings.endpoint, '');
  assert.equal(settings.enabled, false);
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async value => value === 'valid');
  const user = await f.storage.getUserById(owner);
  assert.ok(user);
  const request = (enabled: boolean) => new Request('https://vault.example.org/api/admin/mail', {
    method: 'PUT', body: JSON.stringify({ enabled, endpoint: '', defaults: DEFAULT_MAIL_RULES, masterPasswordHash: 'valid' }),
  });
  assert.equal((await handleMailSettings(request(false), f.env, user, true)).status, 200);
  assert.equal((await handleMailSettings(request(true), f.env, user, true)).status, 400);
});
