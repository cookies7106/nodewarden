import type { AuditLog, Env } from '../types';
import { DEFAULT_MAIL_RULES, MAIL_GROUPS, mailGroup, type MailPreferences, type MailSystemSettings } from '../../shared/mail-notifications';
import { decryptBackupSettingsRuntime, encryptBackupSettingsEnvelope } from './backup-settings-crypto';

export const MAIL_SETTINGS_KEY = 'mail.settings.v1';
export const MAIL_SECRET_KEY = 'mail.credential.v1';
export const MAIL_USER_PREFIX = 'mail.user.';
export const MAIL_SCHEMA = [
  `CREATE TABLE IF NOT EXISTS mail_outbox (id TEXT PRIMARY KEY, user_id TEXT, recipient TEXT NOT NULL, subject TEXT NOT NULL, body TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'pending', attempts INTEGER NOT NULL DEFAULT 0, next_attempt INTEGER NOT NULL, created_at INTEGER NOT NULL, last_error TEXT)`,
  `CREATE INDEX IF NOT EXISTS idx_mail_outbox_due ON mail_outbox(state, next_attempt)`,
  `CREATE TABLE IF NOT EXISTS mail_throttle (id TEXT PRIMARY KEY, sent_at INTEGER NOT NULL)`,
] as const;

async function read<T>(db: D1Database, key: string, fallback: T): Promise<T> {
  const row = await db.prepare('SELECT value FROM config WHERE key=?').bind(key).first<{value: string}>();
  if (!row) return fallback;
  return JSON.parse(row.value) as T;
}
export async function saveMailConfig(db: D1Database, key: string, value: unknown) {
  await db.prepare('INSERT INTO config(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value')
    .bind(key, JSON.stringify(value)).run();
}
export async function mailSettings(db: D1Database): Promise<MailSystemSettings> {
  const value = await read<Partial<MailSystemSettings>>(db, MAIL_SETTINGS_KEY, {});
  return { enabled: value.enabled === true, endpoint: value.endpoint || 'https://mail.nekocookies.com/api/integration/notifications/send', defaults: { ...DEFAULT_MAIL_RULES, ...value.defaults } };
}
export async function mailPreferences(db: D1Database, id: string): Promise<MailPreferences> {
  return read(db, MAIL_USER_PREFIX + id, { email: '', rules: {} });
}
export function validMailAddress(value: unknown): value is string {
  return typeof value === 'string' && value.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
}
export function validMailEndpoint(value: string): boolean {
  try {
    const u = new URL(value);
    return u.protocol === 'https:' && !u.username && !u.password && !u.search && !u.hash &&
      u.port === '' && u.pathname === '/api/integration/notifications/send' &&
      u.hostname.includes('.') && !/^(localhost|127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.)/i.test(u.hostname) && !u.hostname.endsWith('.local');
  } catch { return false; }
}
export async function setMailSecret(env: Env, token: string) {
  // Reuse the existing AES-GCM runtime envelope. Service credentials are excluded
  // from backups and must be re-entered after restore or JWT_SECRET rotation.
  const encrypted = await encryptBackupSettingsEnvelope(JSON.stringify({ token }), env, []);
  await env.DB.prepare('INSERT INTO config(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value')
    .bind(MAIL_SECRET_KEY, encrypted).run();
}
async function mailToken(env: Env): Promise<string> {
  const row = await env.DB.prepare('SELECT value FROM config WHERE key=?').bind(MAIL_SECRET_KEY).first<{value: string}>();
  if (!row) return '';
  return JSON.parse(await decryptBackupSettingsRuntime(row.value, env)).token || '';
}
const INFO_KEYS = ['previousEmail', 'deviceName', 'country', 'region', 'city', 'limitBytes', 'method', 'path', 'ip', 'userAgent', 'grantType', 'deviceType', 'deviceIdentifier', 'status', 'role', 'reason', 'changed', 'removed', 'removedSessions', 'removedDevices', 'removedTrusted', 'type', 'count'];
export async function enqueueAccountMail(db: D1Database, log: AuditLog, snapshot?: { email: string; id: string }) {
  const group = mailGroup(log.action);
  if (!group) return;
  const settings = await mailSettings(db);
  if (!settings.enabled) return;
  const id = snapshot?.id || (log.targetType === 'user' ? log.targetId : log.actorUserId);
  if (!id) return;
  const user = snapshot || await db.prepare('SELECT id,email FROM users WHERE id=?').bind(id).first<{id: string; email: string}>();
  if (!user) return;
  const preferences = await mailPreferences(db, id);
  if (!(preferences.rules[group] ?? settings.defaults[group])) return;
  let metadata: Record<string, unknown> = {};
  try { metadata = JSON.parse(log.metadata || '{}'); } catch {}
  const recipient = preferences.email || user.email;
  if (!validMailAddress(recipient)) return;
  // Failed attempts are grouped per account for 15 minutes to limit abuse.
  if (group === 'loginFailure') {
    const slot = id + ':' + group + ':' + Math.floor(Date.now() / 900000);
    const result = await db.prepare('INSERT OR IGNORE INTO mail_throttle(id,sent_at) VALUES(?,?)').bind(slot, Date.now()).run();
    if (!result.meta.changes) return;
  }
  const details = INFO_KEYS.flatMap(key => {
    const value = metadata[key];
    return value === undefined || value === null || typeof value === 'object' ? [] : [key + ': ' + String(value).slice(0, 800)];
  });
  const titles: Record<string, string> = {
    'auth.login.success': 'Successful sign-in', 'auth.passkey.login.success': 'Successful passkey sign-in',
    'auth.logout': 'Signed out', 'user.password.change': 'Master password changed',
    'user.email.change': 'Login email changed', 'user.delete': 'Account deleted',
    'admin.user.role': 'Administrator access changed', 'admin.user.status': 'Account status changed',
    'admin.user.quota': 'Storage limit changed',
  };
  const title = titles[log.action] || log.action.split('.').map(word => word.charAt(0).toUpperCase() + word.slice(1)).join(' ');
  const subject = '[NodeWarden Security] ' + title;
  const text = [
    'NodeWarden account security notification', '',
    'An account-related event was recorded for your account.',
    'Event: ' + title, 'Event code: ' + log.action, 'Event ID: ' + log.id,
    'Account: ' + user.email, 'Account ID: ' + id,
    'Time (UTC): ' + log.createdAt, 'Result: ' + (group === 'loginFailure' ? 'Login attempt failed' : 'Operation completed'),
    'Initiated by: ' + (group === 'loginFailure' ? 'Unauthenticated sign-in attempt' : group === 'login' ? 'Authenticated sign-in' : log.actorUserId === id ? 'Your signed-in account' : log.actorUserId ? 'Administrator or authorized account' : 'Unauthenticated request'),
    '', 'Available request and device details', ...details,
    '', 'If you recognize this activity, no action is required.',
    'If you did not initiate it, open NodeWarden using your saved address, change your master password, review your devices and sessions, and enable two-step login. Contact your administrator if you cannot sign in.',
    'For failed login attempts, your account was not signed in by that attempt.',
    '', 'Manage these notifications and your notification email in Account Settings.',
    'This message never includes your password, vault contents, recovery codes or access tokens.',
  ].join('\n');
  const recipients = new Set([recipient]);
  if (log.action === 'user.email.change' && validMailAddress(metadata.previousEmail)) recipients.add(metadata.previousEmail);
  for (const to of recipients) {
    await db.prepare('INSERT OR IGNORE INTO mail_outbox(id,user_id,recipient,subject,body,next_attempt,created_at) VALUES(?,?,?,?,?,?,?)')
      .bind(log.id + ':' + to, id, to, subject, text, Date.now(), Date.now()).run();
  }
}
let lastCleanupAt = 0;
export async function deliverAccountMail(env: Env): Promise<void> {
  const now = Date.now();
  if (now - lastCleanupAt >= 300000) {
    await env.DB.prepare("UPDATE mail_outbox SET state='failed',last_error='Delivery attempts exhausted' WHERE state='pending' AND attempts>=5 AND next_attempt<=?").bind(now).run();
    await env.DB.prepare('DELETE FROM mail_outbox WHERE created_at<?').bind(now - 7 * 86400000).run();
    await env.DB.prepare('DELETE FROM mail_throttle WHERE sent_at<?').bind(now - 86400000).run();
    lastCleanupAt = now;
  }
  const settings = await mailSettings(env.DB);
  if (!settings.enabled || !validMailEndpoint(settings.endpoint)) return;
  const token = await mailToken(env);
  if (!token) return;
  const rows = await env.DB.prepare("SELECT id FROM mail_outbox WHERE state='pending' AND next_attempt<=? AND attempts<5 ORDER BY created_at LIMIT 8").bind(now).all<{id: string}>();
  await Promise.all(rows.results.map(async row => {
    const mail = await env.DB.prepare("UPDATE mail_outbox SET attempts=attempts+1,next_attempt=? WHERE id=? AND state='pending' AND next_attempt<=? RETURNING *")
      .bind(now + 300000, row.id, now).first<{id: string; recipient: string; subject: string; body: string; attempts: number}>();
    if (!mail) return;
    try {
      const response = await fetch(settings.endpoint, {
        method: 'POST', redirect: 'error', signal: AbortSignal.timeout(12000),
        headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json', 'X-Notification-ID': Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(mail.id)))).map(byte => byte.toString(16).padStart(2, '0')).join('') },
        body: JSON.stringify({ to: mail.recipient, subject: mail.subject, text: mail.body }),
      });
      const result = await response.json() as {code?: number};
      if (!response.ok || result.code !== 200) throw new Error('Mail service rejected request');
      await env.DB.prepare("UPDATE mail_outbox SET state='sent',body='',last_error=NULL WHERE id=?").bind(mail.id).run();
    } catch {
      await env.DB.prepare("UPDATE mail_outbox SET state=?,next_attempt=?,last_error='Mail delivery failed' WHERE id=?")
        .bind(mail.attempts >= 5 ? 'failed' : 'pending', Date.now() + Math.min(3600000, 60000 * 2 ** mail.attempts), mail.id).run();
    }
  }));

}
export function validateMailRules(value: unknown, partial: boolean) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Invalid notification rules');
  const source = value as Record<string, unknown>;
  for (const [key, flag] of Object.entries(source)) {
    if (!MAIL_GROUPS.includes(key as typeof MAIL_GROUPS[number]) || typeof flag !== 'boolean') throw new Error('Invalid notification rules');
  }
  if (!partial && MAIL_GROUPS.some(key => typeof source[key] !== 'boolean')) throw new Error('Missing notification rules');
}
