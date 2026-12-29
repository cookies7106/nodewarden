# Account email notifications

NodeWarden sends English security notifications through the Cloud Mail service API. Messages contain the event, account, UTC timestamp, source IP, user agent, available location and device details, and recovery guidance. Vault data, credentials and recovery codes are excluded.

## Configure Cloud Mail

1. Create or choose the sender mailbox and configure its existing mail provider. Verify that the mailbox can send to external addresses.
2. Open System Settings and find **Account notification service**.
3. Set the sender mailbox, generate a service key, enable the service and save. The key is shown only at creation. Cloud Mail retains only its SHA-256 digest.
4. Copy the key into NodeWarden. Rotating the key requires updating NodeWarden again.

## Configure NodeWarden

Sign in as the super administrator and open System Settings. Enter your Cloud Mail URL followed by `/api/integration/notifications/send`, for example `https://mail.example.com/api/integration/notifications/send`. The endpoint has no deployment-specific default. Enter the service key, select the default event categories, enable notifications and confirm with the master password. The service starts disabled until configured.

Each user can open Account Settings, under Email notifications, to set a separate notification email and select Enabled, Disabled or Use system default for each category. Leaving the address blank uses the login email. Changes require the master password. A destination change notifies the previous destination, and the new destination when configured and enabled. Login email changes also notify the previous login email.

Categories cover successful sign-ins, failed sign-ins, registration and profile/password/email changes, two-step login and recovery, passkeys and API keys, devices and sessions, and administrator changes to roles/status/storage limits. Refreshing an access token does not generate mail. Failed logins are grouped into at most one notification per account every 15 minutes. Unknown accounts are never sent mail.

## Delivery and retention

Events enter a D1 outbox and are delivered after the HTTP response using `waitUntil`. The existing five-minute cron retries pending mail. Each message gets up to five attempts with exponential backoff. Cloud Mail deduplicates the same notification ID for seven days. A provider accepting a message immediately before a process failure can still produce duplicates, so delivery is best effort with retries.

The super administrator sees counts for pending, sent and failed messages. Sent bodies are removed immediately. Delivery records and undelivered bodies expire after seven days. The outbox, throttling state and service credential are excluded from instance backups. Rules and user preferences are backed up through the existing config table. After a restore or JWT_SECRET change, re-enter the service key. Outbox contents are cleared after an instance restore.

The key in NodeWarden uses the existing AES-GCM runtime settings envelope bound to JWT_SECRET. Only the super administrator can configure the endpoint and credential. Mail delivery failures do not fail account operations.
