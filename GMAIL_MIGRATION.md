# RAMN CHAT Gmail / Cloudflare migration scaffold

This branch starts the backend replacement work without changing the live site. The current `index.html` still calls Supabase for chat, profiles, groups, storage, realtime, and admin features. Do not remove Supabase from the live frontend until those APIs have been migrated and tested.

## Included in this first backend slice

- Cloudflare Worker auth endpoints: register, login, verify email, forgot password, reset password, logout, and current session.
- D1 schema for users, hashed sessions, and single-use email tokens.
- Password hashing with PBKDF2-SHA-256 (310,000 iterations); session and email tokens are stored as SHA-256 hashes.
- Verification and password-reset email delivery through the Gmail API using a Google OAuth refresh token.

## Deploy configuration

Create a Cloudflare D1 database and apply `schema.sql`. Deploy `index.js` as a Worker with a D1 binding named `DB`.

Set these Worker variables/secrets:
- `APP_URL`: the deployed RAMN CHAT origin, e.g. `https://ramns-chat.nx1.lol`
- `ALLOWED_ORIGIN`: the same exact origin
- `GMAIL_SENDER`: the Gmail address authorized for sending
- `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REFRESH_TOKEN`: Google OAuth credentials and refresh token (secrets, never commit them)

Google must authorize the Gmail API `gmail.send` scope once. The existing ChatGPT Gmail connection cannot be reused as a website OAuth token. Never put these credentials in browser code or commit them.

## API

All endpoints accept JSON POST requests:
- `/api/auth/register`: `{email, username, password}`
- `/api/auth/login`: `{identity, password}`
- `/api/auth/verify`: `{token}`
- `/api/auth/forgot`: `{email}`
- `/api/auth/reset`: `{token, password}`
- `/api/auth/logout`: bearer session token
- `/api/auth/me`: bearer session token

## Not production-complete yet

This does not yet replace chat rooms, messages, profiles, avatars, group invites, realtime updates, announcements, or owner/admin operations. The existing frontend is intentionally unchanged. The next stage must implement those APIs, migrate the UI, configure Cloudflare, and test with separate accounts before cutover.
