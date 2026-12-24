# RAMN CHAT API foundation

This branch adds a first backend foundation for moving RAMN CHAT off Supabase.

## Included in this stage
- Cloudflare Worker API for signup, email verification, login, logout, password reset.
- D1 schema for accounts, sessions, profiles, chat rooms, memberships, messages, and announcements.
- Passwords are PBKDF2-SHA-256 hashed; session and one-time tokens are stored as SHA-256 digests.
- Gmail API delivery uses a Google OAuth refresh token stored only as a Cloudflare Worker secret.

## Not switched live
The current `index.html` still uses Supabase for its UI and chat operations. This foundation is deliberately not wired into the live frontend yet. Chat endpoints, realtime delivery, avatar uploads, group/admin RPC equivalents, migration of existing accounts/messages, and full frontend conversion must be completed and tested before Supabase can be removed.

## Cloudflare setup
1. Create a D1 binding named `DB` pointing to database `ramn-chat-db`.
2. Apply `schema.sql` to that D1 database.
3. Set Worker secrets `GMAIL_CLIENT_ID`, `GMAIL_CLIENT_SECRET`, and `GMAIL_REFRESH_TOKEN`. Optional variable: `GMAIL_FROM`.
4. The Google OAuth app must grant Gmail API `gmail.send` scope and provide an offline refresh token. Never put OAuth secrets in GitHub or browser code.

The Worker allows requests only from `https://ramns-chat.nx1.lol`. It intentionally returns an error for email-dependent actions until Gmail OAuth is configured.
