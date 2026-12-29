import { useEffect, useState } from 'preact/hooks';
import { getLocale, t } from '@/lib/i18n';
import { deriveLoginHash } from '@/lib/api/auth';
import type { AuthedFetch } from '@/lib/api/shared';
import type { Profile } from '@/lib/types';
import { MAIL_GROUPS, DEFAULT_MAIL_RULES, type MailRules, type MailPreferences } from '../../../shared/mail-notifications';

export default function MailNotificationSettings(props: { fetch: AuthedFetch; profile: Profile; system?: boolean }) {
  const zh = getLocale().startsWith('zh');
  const words = zh ? {
    title: '账号邮件通知', defaults: '账号邮件通知默认设置', email: '通知邮箱', emailHelp: '留空使用登录邮箱。邮件内容为英文。',
    enabled: '启用邮件通知服务', endpoint: 'Cloud Mail 发件接口', token: '服务密钥', tokenHelp: '留空保留现有密钥。首次启用前请填写 Cloud Mail 生成的服务密钥。',
    configured: '服务密钥已配置', inherit: '跟随系统默认', on: '开启', off: '关闭', unavailable: '邮件服务尚未由超级管理员启用。你的偏好仍可保存。',
    saved: '通知设置已保存', failed: '无法保存通知设置，请检查主密码和配置。', loading: '正在读取通知设置…', failedLoad: '读取通知设置失败。',
    groups: ['登录成功', '登录失败（每 15 分钟最多一封）', '注册、改密、邮箱和账户资料变更', '双重验证、恢复和通行密钥', '设备和会话变更', '管理员对账户的操作'],
    delivery: '发送记录', pending: '待发送', sent: '已发送', failedState: '发送失败',
  } : {
    title: 'Account email notifications', defaults: 'Default account email notifications', email: 'Notification email', emailHelp: 'Leave blank to use your login email. All notification messages are in English.',
    enabled: 'Enable email notifications', endpoint: 'Cloud Mail sending endpoint', token: 'Service key', tokenHelp: 'Leave blank to retain the current key. Enter the key generated in Cloud Mail before enabling notifications.',
    configured: 'Service key configured', inherit: 'Use system default', on: 'Enabled', off: 'Disabled', unavailable: 'The super administrator has not enabled the mail service. You can still save your preferences.',
    saved: 'Notification settings saved', failed: 'Could not save notification settings. Check your password and configuration.', loading: 'Loading notification settings…', failedLoad: 'Could not load notification settings.',
    groups: ['Successful logins', 'Failed logins (at most once per 15 minutes)', 'Registration, password, email and profile changes', 'Two-step login, recovery and passkeys', 'Device and session changes', 'Administrator actions on your account'],
    delivery: 'Delivery records', pending: 'Pending', sent: 'Sent', failedState: 'Failed',
  };
  const url = props.system ? '/api/admin/mail' : '/api/accounts/notifications';
  const [loaded, setLoaded] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  const [enabled, setEnabled] = useState(false);
  const [available, setAvailable] = useState(true);
  const [endpoint, setEndpoint] = useState('');
  const [tokenConfigured, setTokenConfigured] = useState(false);
  const [token, setToken] = useState('');
  const [password, setPassword] = useState('');
  const [defaults, setDefaults] = useState<MailRules>(DEFAULT_MAIL_RULES);
  const [preferences, setPreferences] = useState<MailPreferences>({ email: '', rules: {} });
  const [delivery, setDelivery] = useState<{state: string; count: number}[]>([]);
  useEffect(() => {
    let cancelled = false;
    void props.fetch(url).then(async response => {
      if (!response.ok) throw new Error();
      const data = await response.json();
      if (cancelled) return;
      setDefaults(data.defaults);
      if (props.system) {
        setEnabled(data.enabled); setEndpoint(data.endpoint); setTokenConfigured(data.tokenConfigured); setDelivery(data.delivery);
      } else { setPreferences(data.preferences); setAvailable(data.available); }
      setLoaded(true);
    }).catch(() => { if (!cancelled) setMessage(words.failedLoad); });
    return () => { cancelled = true; };
  }, [url, props.profile.id]);
  return <section className="card mail-settings">
    <h3>{props.system ? words.defaults : words.title}</h3>
    {!loaded && !message && <p>{words.loading}</p>}
    {!!message && <p role="status">{message}</p>}
    {loaded && <form onSubmit={async event => {
      event.preventDefault();
      setBusy(true); setMessage('');
      try {
        const derived = await deriveLoginHash(props.profile.email, password, 600000);
        const response = await props.fetch(url, {
          method: 'PUT', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ masterPasswordHash: derived.hash, ...(props.system ? { enabled, endpoint, defaults, ...(token ? {token} : {}) } : preferences) }),
        });
        if (!response.ok) throw new Error();
        if (token) setTokenConfigured(true);
        setToken(''); setMessage(words.saved);
      } catch { setMessage(words.failed); }
      finally { setPassword(''); setBusy(false); }
    }}>
      {props.system ? <>
        <label className="mail-toggle"><input type="checkbox" checked={enabled} onChange={e => setEnabled(e.currentTarget.checked)} /> {words.enabled}</label>
        <label className="field"><span>{words.endpoint}</span><input className="input" type="url" required={enabled} placeholder="https://mail.example.com/api/integration/notifications/send" value={endpoint} onInput={e => setEndpoint(e.currentTarget.value)} /></label>
        <label className="field"><span>{words.token}</span><input className="input" type="password" autoComplete="new-password" value={token} minLength={32} maxLength={4096} onInput={e => setToken(e.currentTarget.value)} />
          <small>{tokenConfigured && words.configured + '. '}{words.tokenHelp}</small>
        </label>
      </> : <>
        {!available && <p>{words.unavailable}</p>}
        <label className="field"><span>{words.email}</span><input className="input" type="email" maxLength={254} value={preferences.email} placeholder={props.profile.email}
          onInput={e => setPreferences({ ...preferences, email: e.currentTarget.value })} />
          <small>{words.emailHelp}</small>
        </label>
      </>}
      <div className="mail-rules">{MAIL_GROUPS.map((group, index) => <label className="field" key={group}>
        <span>{words.groups[index]}</span>
        {props.system ? <select className="input" value={String(defaults[group])} onChange={e => setDefaults({...defaults, [group]: e.currentTarget.value === 'true'})}>
          <option value="true">{words.on}</option><option value="false">{words.off}</option>
        </select> : <select className="input" value={preferences.rules[group] === undefined ? 'inherit' : String(preferences.rules[group])} onChange={e => {
          const rules = { ...preferences.rules };
          if (e.currentTarget.value === 'inherit') delete rules[group]; else rules[group] = e.currentTarget.value === 'true';
          setPreferences({ ...preferences, rules });
        }}>
          <option value="inherit">{words.inherit} ({defaults[group] ? words.on : words.off})</option>
          <option value="true">{words.on}</option><option value="false">{words.off}</option>
        </select>}
      </label>)}</div>
      <label className="field"><span>{t('txt_current_password')}</span><input className="input" type="password" required value={password} autoComplete="current-password" onInput={e => setPassword(e.currentTarget.value)} /></label>
      <button className="btn btn-primary" disabled={busy}>{t('txt_save')}</button>
    </form>}
    {props.system && delivery.length > 0 && <p>{words.delivery} · {delivery.map(row => (row.state === 'pending' ? words.pending : row.state === 'sent' ? words.sent : words.failedState) + ' ' + row.count).join(' · ')}</p>}
  </section>;
}
