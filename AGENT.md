# NodeWarden 维护指南

## 同步和发布

- origin 为 cookies7106/nodewarden，upstream 为 shuaiplus/NodeWarden。先检查工作区并 fetch 两端 main，保留 fork 的功能和用户未提交的改动。能快进时优先快进，分叉时合并并回归测试。
- 推送 origin/main 会触发托管部署。核对提交 SHA 对应的 GitHub 检查、Cloudflare Workers Builds 或线上静态资源。失败时先查日志，再修复、测试和推送。无法读取状态时说明原因。

## 代码与数据

- 公开代码、注释、示例和文档中使用 example.com 等通用域名。实际部署地址、邮箱和凭据通过运行时设置提供，不提交个人域名或部署信息。

- src 为 Worker 路由、处理器和存储服务，webapp/src 为 Preact 前端。新界面文字维护 lib/i18n/locales 下所有语言。
- 邮箱是登录密钥派生的盐。变更时验证当前主密码，在客户端用新邮箱重新包装原保险库密钥，同时更新登录凭证并注销旧会话。禁止记录密码、密钥、令牌或保险库内容。
- 系统设置的空间统计包含附件和 Send 文件的预留字节。config 中 fileQuota.<用户 ID> 按字节保存。留空不限，0 禁止新增，降低上限保留现有文件。D1 视图和触发器负责统计及拦截超限写入。
- 修改 D1 结构时同步 migrations/0001_init.sql 和 src/services/storage-schema.ts，更新 storage.ts 的 STORAGE_SCHEMA_VERSION，并检查备份恢复兼容性。

## 账户与界面

- 首个账户按 created_at、rowid 排序识别。超级管理员不可删除、封禁或降级，独享管理员任免和整库备份管理。角色变更要求主密码并撤销目标账户会话。
- 普通用户通过主密码确认后可以删除自己。共用 removeAccount 清理附件、Send 文件、D1 关联记录、配额和验证挑战。历史备份和安全审计按原保留策略管理。
- 空间显示与输入用 MiB，接口用字节。Material 主题位于 webapp/src/styles/material.css，维护浅色和深色 Material 配色。

## 邮件通知

- shared/mail-notifications.ts 定义通知类别。账号审计事件经 StorageService 进入 D1 发件队列，响应后异步发送，五分钟 cron 重试。令牌续期不发邮件，已知账户登录失败每 15 分钟合并一次。
- 超管管理服务开关、发件接口、加密保存的密钥和默认规则，用户可覆盖规则并设置独立通知邮箱，保存设置需主密码确认。邮件正文统一英文，只包含明确允许的事件与请求信息。
- mail_outbox 和 mail_throttle 是临时运行数据，不导出备份。mail.credential.v1 不导出或导入，恢复或更换 JWT_SECRET 后重新配置。普通规则与用户偏好沿用 config 备份。详细操作见 docs/account-email-notifications.md。

## 验证

使用 package.json 指定的 Node.js 版本，执行 npm ci、npx tsc --noEmit、npx tsc -p webapp --noEmit、npm run i18n、npm run test:vault-compatibility 和 npm run build。用 npx wrangler deploy --dry-run 验证 Worker 打包。勿提交本地配置或密钥。
