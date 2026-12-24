# RAMN CHAT — Social features

RAMN CHAT is a responsive email/password chat app with a classic, compact interface.

## Features
- Find people by username and start private conversations.
- Share a personal invite link that opens your username in search.
- Create group chats, add members by username, and share group invite links.
- Edit your display name and upload a profile picture.
- Owner control room for the account whose profile username is `ramn`: usage counts, recent group overview, group removal, message moderation, and site announcements.
- Owner permissions are checked in database functions; profile editing cannot change usernames.

## Database update
The app uses the existing Supabase project configured in `index.html`. Open the Supabase SQL Editor for that project and run the complete updated `schema.sql`. It is designed to be safe to re-run over the existing RAMN CHAT schema. The migration creates the `ramn-avatars` public image bucket and its user-folder upload policies.

The admin panel is authorized by the existing `public.ramn_admins` owner record (currently the account whose profile is `@ramn`). Other users do not see the Admin button, and the database rejects admin RPC calls from non-owner accounts. Users can change their own username without gaining owner privileges.

## Publish
GitHub Pages serves the root `index.html` from the `main` branch.
