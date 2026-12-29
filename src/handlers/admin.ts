import { enqueueAccountMail, MAIL_USER_PREFIX } from '../services/mail-notifications';
import { Env, User, Invite } from '../types';
import { firstUserId } from '../services/storage-user-repo';
import { AuthService } from '../services/auth';
import { StorageService } from '../services/storage';
import { jsonResponse, errorResponse } from '../utils/response';
import { deleteBlobObject, getAttachmentObjectKey, getSendFileObjectKey } from '../services/blob-store';
import { auditRequestMetadata, getAuditLogSettings, normalizeAuditLogSettings, saveAuditLogSettings, writeAuditEvent } from '../services/audit-events';

function isAdmin(user: User): boolean {
  return user.role === 'admin' && user.status === 'active';
}

async function requireMasterPasswordHash(
  env: Env,
  actorUser: User,
  masterPasswordHash: unknown
): Promise<Response | null> {
  const normalized = String(masterPasswordHash || '').trim();
  if (!normalized) {
    return errorResponse('masterPasswordHash is required', 400);
  }
  const auth = new AuthService(env);
  const valid = await auth.verifyPassword(normalized, actorUser.masterPasswordHash, actorUser.email);
  if (!valid) {
    return errorResponse('Invalid password', 400);
  }
  return null;
}

async function readJsonBody(request: Request): Promise<Record<string, unknown>> {
  try {
    const body = await request.json();
    return body && typeof body === 'object' && !Array.isArray(body)
      ? body as Record<string, unknown>
      : {};
  } catch {
    return {};
  }
}

function randomHex(bytes: number): string {
  const data = crypto.getRandomValues(new Uint8Array(bytes));
  return Array.from(data).map(v => v.toString(16).padStart(2, '0')).join('');
}

function buildInviteLink(request: Request, code: string): string {
  const url = new URL(request.url);
  return `${url.origin}/?invite=${encodeURIComponent(code)}`;
}

async function writeAuditLog(
  storage: StorageService,
  actorUserId: string | null,
  action: string,
  targetType: string | null,
  targetId: string | null,
  metadata: Record<string, unknown> | null,
  request?: Request
): Promise<void> {
  await writeAuditEvent(storage, {
    actorUserId,
    action,
    targetType,
    targetId,
    category: action.startsWith('admin.user.') ? 'security' : 'system',
    level: action.startsWith('admin.user.') ? 'security' : 'info',
    metadata: {
      ...(metadata || {}),
      ...(request ? auditRequestMetadata(request) : {}),
    },
  });
}

function toInviteResponse(request: Request, invite: Invite): Record<string, unknown> {
  return {
    code: invite.code,
    status: invite.status,
    createdBy: invite.createdBy,
    usedBy: invite.usedBy,
    createdAt: invite.createdAt,
    updatedAt: invite.updatedAt,
    expiresAt: invite.expiresAt,
    inviteLink: buildInviteLink(request, invite.code),
    object: 'invite',
  };
}

// GET /api/admin/users
export async function handleAdminListUsers(
  request: Request,
  env: Env,
  actorUser: User
): Promise<Response> {
  void request;
  if (!isAdmin(actorUser)) {
    return errorResponse('Forbidden', 403);
  }

  const storage = new StorageService(env.DB);
  const users = await storage.getAllUsers();
  const owner = await firstUserId(env.DB);
  const usage = await env.DB.prepare('SELECT * FROM file_usage')
    .all<{ user_id: string; used_bytes: number; limit_bytes: number | null }>();
  const byUser = new Map(usage.results.map(row => [row.user_id, row]));
  const data = await Promise.all(users.map(async user => {
    const hasTwoFactorPasskey = await storage.countAccountPasskeyCredentialsByUserId(user.id, 'twoFactor') > 0;
    return {
      id: user.id,
      email: user.email,
      isSuperAdmin: user.id === owner,
      usedBytes: byUser.get(user.id)?.used_bytes ?? 0,
      limitBytes: byUser.get(user.id)?.limit_bytes ?? null,
      name: user.name,
      role: user.role,
      status: user.status,
      twoFactorEnabled: !!user.totpSecret || Boolean(user.yubikeyKey1 || user.yubikeyKey2 || user.yubikeyKey3 || user.yubikeyKey4 || user.yubikeyKey5) || hasTwoFactorPasskey,
      creationDate: user.createdAt,
      revisionDate: user.updatedAt,
      object: 'user',
    };
  }));
  return jsonResponse({
    data,
    object: 'list',
    continuationToken: null,
  });
}

export async function handleAdminQuota(request: Request, env: Env, actor: User, id: string): Promise<Response> {
  if (!isAdmin(actor)) return errorResponse('Forbidden', 403);
  const body = await request.json<{ limitBytes?: number | null }>().catch(() => null);
  const limit = body?.limitBytes;
  if (limit !== null && (typeof limit !== 'number' || !Number.isSafeInteger(limit) || limit < 0)) {
    return errorResponse('Invalid quota', 400);
  }
  const storage = new StorageService(env.DB);
  if (!await storage.getUserById(id)) return errorResponse('User not found', 404);
  if (id !== actor.id && id === await firstUserId(env.DB)) return errorResponse('Forbidden', 403);
  const key = 'fileQuota.' + id;
  if (limit === null) await env.DB.prepare('DELETE FROM config WHERE key=?').bind(key).run();
  else await storage.setConfigValue(key, String(limit));
  await writeAuditEvent(storage, {
    actorUserId: actor.id, action: 'admin.user.quota', category: 'security', level: 'info',
    targetType: 'user', targetId: id, metadata: { limitBytes: limit, ...auditRequestMetadata(request) },
  });
  return jsonResponse({ limitBytes: limit });
}

// GET /api/admin/logs
export async function handleAdminListAuditLogs(
  request: Request,
  env: Env,
  actorUser: User
): Promise<Response> {
  if (!isAdmin(actorUser)) {
    return errorResponse('Forbidden', 403);
  }

  const url = new URL(request.url);
  const limit = Math.max(1, Math.min(200, Number(url.searchParams.get('limit') || 50)));
  const offset = Math.max(0, Number(url.searchParams.get('offset') || 0));
  const category = String(url.searchParams.get('category') || '').trim() || null;
  const level = String(url.searchParams.get('level') || '').trim() || null;
  const q = String(url.searchParams.get('q') || '').trim().toLowerCase() || null;
  const from = String(url.searchParams.get('from') || '').trim() || null;
  const to = String(url.searchParams.get('to') || '').trim() || null;

  const storage = new StorageService(env.DB);
  const result = await storage.listAuditLogs({ limit, offset, category, level, q, from, to });
  return jsonResponse({
    data: result.logs.map(log => ({
      id: log.id,
      actorUserId: log.actorUserId,
      actorEmail: log.actorEmail,
      action: log.action,
      category: log.category,
      level: log.level,
      targetType: log.targetType,
      targetId: log.targetId,
      targetUserEmail: log.targetUserEmail,
      metadata: log.metadata,
      createdAt: log.createdAt,
      object: 'auditLog',
    })),
    total: result.total,
    limit,
    offset,
    hasMore: result.hasMore,
    object: 'list',
    continuationToken: result.hasMore ? String(offset + result.logs.length) : null,
  });
}

// GET /api/admin/logs/settings
export async function handleAdminGetAuditLogSettings(
  request: Request,
  env: Env,
  actorUser: User
): Promise<Response> {
  void request;
  if (!isAdmin(actorUser)) {
    return errorResponse('Forbidden', 403);
  }
  const storage = new StorageService(env.DB);
  return jsonResponse({
    object: 'auditLogSettings',
    ...await getAuditLogSettings(storage),
  });
}

// PUT /api/admin/logs/settings
export async function handleAdminUpdateAuditLogSettings(
  request: Request,
  env: Env,
  actorUser: User
): Promise<Response> {
  if (!isAdmin(actorUser)) {
    return errorResponse('Forbidden', 403);
  }
  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400);
  }
  const storage = new StorageService(env.DB);
  const settings = await saveAuditLogSettings(storage, normalizeAuditLogSettings(body));
  await writeAuditLog(storage, actorUser.id, 'admin.audit.settings.update', 'auditLog', null, { ...settings }, request);
  return jsonResponse({
    object: 'auditLogSettings',
    ...settings,
  });
}

// DELETE /api/admin/logs
export async function handleAdminClearAuditLogs(
  request: Request,
  env: Env,
  actorUser: User
): Promise<Response> {
  if (!isAdmin(actorUser)) {
    return errorResponse('Forbidden', 403);
  }
  const storage = new StorageService(env.DB);
  const deleted = await storage.clearAuditLogs();
  await writeAuditLog(storage, actorUser.id, 'admin.audit.clear', 'auditLog', null, {
    deleted,
  }, request);
  return jsonResponse({ object: 'auditLogClear', deleted });
}

// POST /api/admin/invites
export async function handleAdminCreateInvite(
  request: Request,
  env: Env,
  actorUser: User
): Promise<Response> {
  if (!isAdmin(actorUser)) {
    return errorResponse('Forbidden', 403);
  }

  const storage = new StorageService(env.DB);
  const body = await readJsonBody(request);
  const passwordError = await requireMasterPasswordHash(env, actorUser, body.masterPasswordHash);
  if (passwordError) return passwordError;

  const expiresInHours = Number.isFinite(Number(body.expiresInHours))
    ? Math.max(1, Math.min(24 * 30, Math.floor(Number(body.expiresInHours))))
    : 24 * 7;
  const now = new Date();
  const expiresAt = new Date(now.getTime() + expiresInHours * 60 * 60 * 1000);
  const invite: Invite = {
    code: randomHex(20),
    createdBy: actorUser.id,
    usedBy: null,
    expiresAt: expiresAt.toISOString(),
    status: 'active',
    createdAt: now.toISOString(),
    updatedAt: now.toISOString(),
  };

  await storage.createInvite(invite);
  await writeAuditLog(storage, actorUser.id, 'admin.invite.create', 'invite', null, {
    expiresInHours,
  }, request);

  return jsonResponse(toInviteResponse(request, invite), 201);
}

// GET /api/admin/invites
export async function handleAdminListInvites(
  request: Request,
  env: Env,
  actorUser: User
): Promise<Response> {
  if (!isAdmin(actorUser)) {
    return errorResponse('Forbidden', 403);
  }

  const storage = new StorageService(env.DB);
  const url = new URL(request.url);
  const includeInactive = url.searchParams.get('includeInactive') === 'true';
  const invites = await storage.listInvites(includeInactive);
  return jsonResponse({
    data: invites.map(invite => toInviteResponse(request, invite)),
    object: 'list',
    continuationToken: null,
  });
}

// DELETE /api/admin/invites/:code
export async function handleAdminDeleteInvite(
  request: Request,
  env: Env,
  actorUser: User,
  code: string
): Promise<Response> {
  if (!isAdmin(actorUser)) {
    return errorResponse('Forbidden', 403);
  }

  const body = await readJsonBody(request);
  const passwordError = await requireMasterPasswordHash(env, actorUser, body.masterPasswordHash);
  if (passwordError) return passwordError;

  const storage = new StorageService(env.DB);
  const deleted = await storage.deleteInvite(code);
  if (!deleted) {
    return errorResponse('Invite not found', 404);
  }

  await writeAuditLog(storage, actorUser.id, 'admin.invite.delete', 'invite', null, {
    code,
  }, request);
  return new Response(null, { status: 204 });
}

// DELETE /api/admin/invites
export async function handleAdminDeleteAllInvites(
  request: Request,
  env: Env,
  actorUser: User
): Promise<Response> {
  if (!isAdmin(actorUser)) {
    return errorResponse('Forbidden', 403);
  }

  const body = await readJsonBody(request);
  const passwordError = await requireMasterPasswordHash(env, actorUser, body.masterPasswordHash);
  if (passwordError) return passwordError;

  const storage = new StorageService(env.DB);
  const url = new URL(request.url);
  if (url.searchParams.get('scope') === 'invalid') {
    const deleted = await storage.deleteInvalidInvites();
    await writeAuditLog(storage, actorUser.id, 'admin.invite.delete_invalid', 'invite', null, {
      deleted,
    }, request);

    return jsonResponse({ deleted }, 200);
  }

  const deleted = await storage.deleteAllInvites();
  await writeAuditLog(storage, actorUser.id, 'admin.invite.delete_all', 'invite', null, {
    deleted,
  }, request);

  return jsonResponse({ deleted }, 200);
}

// PUT /api/admin/users/:id/status
export async function handleAdminSetUserStatus(
  request: Request,
  env: Env,
  actorUser: User,
  targetUserId: string
): Promise<Response> {
  if (!isAdmin(actorUser)) {
    return errorResponse('Forbidden', 403);
  }

  const body = await readJsonBody(request);
  const passwordError = await requireMasterPasswordHash(env, actorUser, body.masterPasswordHash);
  if (passwordError) return passwordError;

  const nextStatus = body.status === 'banned' ? 'banned' : body.status === 'active' ? 'active' : null;
  if (!nextStatus) {
    return errorResponse('status must be active or banned', 400);
  }
  if (targetUserId === actorUser.id && nextStatus !== 'active') {
    return errorResponse('You cannot ban yourself', 400);
  }

  const storage = new StorageService(env.DB);
  const target = await storage.getUserById(targetUserId);
  if (!target) {
    return errorResponse('User not found', 404);
  }

  const owner = await firstUserId(env.DB);
  if (target.id === owner || (target.role === 'admin' && actorUser.id !== owner)) {
    return errorResponse('Forbidden', 403);
  }
  target.status = nextStatus;
  await env.DB.prepare('UPDATE users SET status=?, updated_at=? WHERE id=?')
    .bind(nextStatus, new Date().toISOString(), target.id).run();
  if (nextStatus === 'banned') {
    await storage.deleteRefreshTokensByUserId(target.id);
  }
  AuthService.invalidateUserCache(target.id);
  await writeAuditLog(storage, actorUser.id, 'admin.user.status', 'user', target.id, {
    status: nextStatus,
  }, request);

  return jsonResponse({
    id: target.id,
    email: target.email,
    role: target.role,
    status: target.status,
    object: 'user',
  });
}

export async function handleAdminRole(request: Request, env: Env, actor: User, id: string): Promise<Response> {
  if (!isAdmin(actor) || actor.id === id || actor.id !== await firstUserId(env.DB)) {
    return errorResponse('Forbidden', 403);
  }
  const body = await readJsonBody(request);
  const passwordError = await requireMasterPasswordHash(env, actor, body.masterPasswordHash);
  if (passwordError) return passwordError;
  const role = body.role;
  if (role !== 'user' && role !== 'admin') return errorResponse('Invalid role', 400);
  const storage = new StorageService(env.DB);
  const result = await env.DB.prepare('UPDATE users SET role=?, updated_at=?, security_stamp=? WHERE id=?')
    .bind(role, new Date().toISOString(), crypto.randomUUID(), id).run();
  if (!result.meta.changes) return errorResponse('User not found', 404);
  AuthService.invalidateUserCache(id);
  await storage.deleteRefreshTokensByUserId(id);
  await writeAuditLog(storage, actor.id, 'admin.user.role', 'user', id, { role }, request);
  return jsonResponse({ id, role });
}

export async function handleDeleteSelf(request: Request, env: Env, userId: string): Promise<Response> {
  const storage = new StorageService(env.DB);
  const user = await storage.getUserById(userId);
  if (!user || user.role !== 'user' || user.status !== 'active') return errorResponse('Forbidden', 403);
  const body = await readJsonBody(request);
  const error = await requireMasterPasswordHash(env, user, body.masterPasswordHash);
  if (error) return error;
  return removeAccount(env, storage, user, request, user.id);
}

// DELETE /api/admin/users/:id
export async function handleAdminDeleteUser(
  request: Request,
  env: Env,
  actorUser: User,
  targetUserId: string
): Promise<Response> {
  if (!isAdmin(actorUser)) {
    return errorResponse('Forbidden', 403);
  }
  if (targetUserId === actorUser.id) {
    return errorResponse('You cannot delete yourself', 400);
  }

  const body = await readJsonBody(request);
  const passwordError = await requireMasterPasswordHash(env, actorUser, body.masterPasswordHash);
  if (passwordError) return passwordError;

  const storage = new StorageService(env.DB);
  const target = await storage.getUserById(targetUserId);
  if (!target) {
    return errorResponse('User not found', 404);
  }

  const response = await removeAccount(env, storage, target, request, actorUser.id);
  if (response.ok) await writeAuditLog(storage, actorUser.id, 'admin.user.delete', 'user', target.id, {}, request);
  return response;
}

async function removeAccount(env: Env, storage: StorageService, target: User, request: Request, actor: string): Promise<Response> {
  if (target.role !== 'user' || target.id === await firstUserId(env.DB)) {
    return errorResponse('Forbidden', 403);
  }
  // Clean up R2 files before DB cascade deletes the metadata rows.
  // 1. Attachment files (keyed by cipherId/attachmentId)
  const attachmentMap = await storage.getAttachmentsByUserId(target.id);
  for (const [cipherId, attachments] of attachmentMap) {
    for (const att of attachments) {
      await deleteBlobObject(env, getAttachmentObjectKey(cipherId, att.id));
    }
  }
  // 2. Send files (keyed by sends/sendId/fileId)
  const sends = await storage.getAllSends(target.id);
  for (const send of sends) {
    if (send.type === 1) { // SendType.File
      const parsed = JSON.parse(send.data) as Record<string, unknown>;
      if (typeof parsed.id === 'string' && parsed.id) {
        await deleteBlobObject(env, getSendFileObjectKey(send.id, parsed.id));
      }
    }
  }

  if (!await storage.deleteUserById(target.id)) return errorResponse('Account changed', 409);
  AuthService.invalidateUserCache(target.id);
  try {
    await enqueueAccountMail(env.DB, {
      id: crypto.randomUUID(), actorUserId: actor, action: 'user.delete', category: 'security', level: 'security',
      targetType: 'user', targetId: target.id, createdAt: new Date().toISOString(),
      metadata: JSON.stringify(auditRequestMetadata(request)),
    }, target);
  } catch { console.error('Unable to queue account deletion notification'); }
  await env.DB.prepare('DELETE FROM config WHERE key=?').bind(MAIL_USER_PREFIX + target.id).run();

  return new Response(null, { status: 204 });
}
