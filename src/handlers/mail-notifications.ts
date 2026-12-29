import type { Env, User } from '../types';
import { AuthService } from '../services/auth';
import { firstUserId, getUserById } from '../services/storage-user-repo';
import { auditRequestMetadata, writeAuditEvent } from '../services/audit-events';
import { StorageService } from '../services/storage';
import { jsonResponse, errorResponse } from '../utils/response';
import { mailSettings, mailPreferences, saveMailConfig, setMailSecret, MAIL_SETTINGS_KEY, MAIL_SECRET_KEY, MAIL_USER_PREFIX, validateMailRules, validMailAddress, validMailEndpoint } from '../services/mail-notifications';

export async function handleMailSettings(request: Request, env: Env, actor: User, system: boolean): Promise<Response> {
  const user = await getUserById(env.DB, actor.id);
  if (!user || user.status !== 'active' || user.securityStamp !== actor.securityStamp) return errorResponse('Unauthorized', 401);
  if (system && (user.role !== 'admin' || user.id !== await firstUserId(env.DB))) return errorResponse('Forbidden', 403);
  if (request.method === 'GET') {
    const settings = await mailSettings(env.DB);
    if (!system) return jsonResponse({ preferences: await mailPreferences(env.DB, user.id), defaults: settings.defaults, available: settings.enabled });
    const credential = await env.DB.prepare('SELECT key FROM config WHERE key=?').bind(MAIL_SECRET_KEY).first();
    const status = await env.DB.prepare('SELECT state, COUNT(*) AS count FROM mail_outbox GROUP BY state').all();
    return jsonResponse({ ...settings, tokenConfigured: !!credential, delivery: status.results });
  }
  if (request.method !== 'PUT') return errorResponse('Method not allowed', 405);
  const body = await request.json<Record<string, any>>().catch(() => null);
  if (!body || typeof body.masterPasswordHash !== 'string' ||
      !await new AuthService(env).verifyPassword(body.masterPasswordHash, user.masterPasswordHash, user.email)) {
    return errorResponse('Invalid master password', 400);
  }
  try {
    if (system) {
      if (typeof body.enabled !== 'boolean' || typeof body.endpoint !== 'string' || ((body.enabled || body.endpoint) && !validMailEndpoint(body.endpoint))) throw new Error('Invalid mail endpoint');
      validateMailRules(body.defaults, false);
      if (body.token !== undefined && (typeof body.token !== 'string' || body.token.length < 32 || body.token.length > 4096)) throw new Error('Service key must contain at least 32 characters');
      if (body.token) await setMailSecret(env, body.token);
      if (body.enabled && !await env.DB.prepare('SELECT key FROM config WHERE key=?').bind(MAIL_SECRET_KEY).first()) throw new Error('Configure the mail service key before enabling notifications');
      await saveMailConfig(env.DB, MAIL_SETTINGS_KEY, { enabled: body.enabled, endpoint: body.endpoint, defaults: body.defaults });
      await writeAuditEvent(new StorageService(env.DB), {
        actorUserId: user.id, action: 'account.notifications.defaults.update', category: 'security',
        targetType: 'user', targetId: user.id, metadata: auditRequestMetadata(request),
      });
    } else {
      if (typeof body.email !== 'string' || (body.email && !validMailAddress(body.email))) throw new Error('Invalid notification email');
      validateMailRules(body.rules, true);
      const oldPreferences = await mailPreferences(env.DB, user.id);
      const event = { actorUserId: user.id, action: 'account.notifications.update', category: 'security' as const, targetType: 'user', targetId: user.id, metadata: auditRequestMetadata(request) };
      // Notify the previous destination before replacing preferences.
      await writeAuditEvent(new StorageService(env.DB), event);
      await saveMailConfig(env.DB, MAIL_USER_PREFIX + user.id, { email: body.email.trim().toLowerCase(), rules: body.rules });
      if (body.email && body.email !== oldPreferences.email) await writeAuditEvent(new StorageService(env.DB), { ...event, action: 'account.notifications.destination.updated' });
    }
    return jsonResponse({ saved: true });
  } catch (error) {
    return errorResponse(error instanceof Error ? error.message : 'Invalid settings', 400);
  }
}
