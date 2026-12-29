export const MAIL_GROUPS = ['login', 'loginFailure', 'account', 'security', 'devices', 'administration'] as const;
export type MailGroup = typeof MAIL_GROUPS[number];
export type MailRules = Record<MailGroup, boolean>;
export const DEFAULT_MAIL_RULES: MailRules = {
  login: true, loginFailure: true, account: true, security: true, devices: true, administration: true,
};
export interface MailPreferences {
  email: string;
  rules: Partial<MailRules>;
}
export interface MailSystemSettings {
  enabled: boolean;
  endpoint: string;
  defaults: MailRules;
}
export function mailGroup(action: string): MailGroup | null {
  if (action.startsWith('auth.refresh.') || action.endsWith('.rejected')) return null;
  if (/^auth\.(passkey\.)?login\.failed/.test(action)) return 'loginFailure';
  if (/^auth\.(passkey\.)?login\.success$/.test(action)) return 'login';
  if (/^admin\.user\./.test(action)) return 'administration';
  if (action === 'auth.logout' || action.startsWith('account.auth_request.')) return 'devices';
  if (/^device\./.test(action)) return 'devices';
  if (/^user\.(register|email|password|delete)|^account\.(profile|keys|notifications)/.test(action)) return 'account';
  if (/^account\./.test(action)) return 'security';
  return null;
}
