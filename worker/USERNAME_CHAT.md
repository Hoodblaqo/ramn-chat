# Username/password chat preview

This preview uses the existing Cloudflare D1 schema and Worker binding `DB`. It removes email verification from this flow: users register with a username and password. Passwords are PBKDF2-SHA-256 hashed server-side; sessions are opaque random tokens stored as SHA-256 hashes in D1 and issued in HttpOnly Secure cookies. The preview supports username search, direct conversations, message history, and polling-based updates.

## Important
- This is a separate preview page at `/username-chat.html`; the current `index.html` and live site are unchanged.
- Upload `worker/username-chat.js` as the Worker entrypoint with the existing D1 binding `DB`, then deploy it before testing the preview page.
- Cross-origin cookies require the frontend origin to remain `https://ramns-chat.nx1.lol` and browser third-party-cookie policies may affect sessions. A same-origin Worker route is preferable for production.
- This initial preview intentionally does not yet port groups, avatars, admin tools, announcements, or realtime subscriptions.
- Do not merge this preview into production until the API and browser flow are tested.
