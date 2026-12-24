# RAMN CHAT

A small, classic, responsive private-messaging website.

## Included
- Email + password login
- Username + email + password registration (same RAMN SITE signup flow)
- Password reset by email
- Google sign-in button (requires Google provider credentials in Supabase)
- Username search and private one-to-one conversations
- Realtime incoming messages
- Mobile-first layout with a traditional, quiet visual style

## Setup

1. This app uses the existing RAMN SITE Supabase project:
   - Project URL: `https://tuiehgyscvwummvqyerm.supabase.co`
   - Browser publishable key is in `index.html`. It is designed to be public; never put a service-role or secret key in browser code.
2. The chat tables, row-level security policies, RPC function, and Realtime publication have already been created in the connected Supabase project. `schema.sql` is kept here as a reproducible setup script; run it only if you are setting up another project or need to reapply it.
   - It expects the existing RAMN SITE `public.profiles` table, with `id` and `username` columns.
   - New accounts must be inserted into `profiles` by the existing RAMN SITE auth trigger. If your project does not have that trigger, configure the same profile-creation trigger used by RAMN SITE before using chat.
3. For Google login, open Supabase Dashboard → Authentication → Sign In / Providers → Google. Enable Google and enter the OAuth Client ID and Client Secret from Google Cloud Console. Add your deployed site URL to Supabase's allowed redirect URLs. The button is already wired to Supabase OAuth, but Google cannot sign in until this provider setup is complete.
4. Deploy the repository as a static site. For GitHub Pages, open Settings → Pages and select the `main` branch and `/(root)`.

## Notes
- The repository can remain private; visibility was not changed.
- No service-role key, private OAuth secret, or database password belongs in this repository.
- Direct chats are private to their two members through row-level security. The `open_direct_chat` RPC validates the signed-in user and target profile before creating membership.
- A public launch still deserves a real-device test with two separate accounts, email confirmation, and Google OAuth enabled. No developer can honestly promise a bug-free app without that testing.
