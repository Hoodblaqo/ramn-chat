PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS users (
 id TEXT PRIMARY KEY,
 email TEXT NOT NULL UNIQUE COLLATE NOCASE,
 username TEXT NOT NULL UNIQUE COLLATE NOCASE,
 password_salt TEXT NOT NULL,
 password_hash TEXT NOT NULL,
 verified_at INTEGER,
 created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS auth_tokens (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 token_hash TEXT NOT NULL UNIQUE,
 user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 purpose TEXT NOT NULL CHECK(purpose IN ('verify','reset')),
 expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS auth_tokens_expiry ON auth_tokens(expires_at);
CREATE TABLE IF NOT EXISTS sessions (
 token_hash TEXT PRIMARY KEY,
 user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
CREATE TABLE IF NOT EXISTS profiles (
 user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
 display_name TEXT NOT NULL DEFAULT '',
 avatar_url TEXT NOT NULL DEFAULT '',
 bio TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS chat_rooms (
 id TEXT PRIMARY KEY,
 direct_key TEXT UNIQUE,
 created_by TEXT NOT NULL REFERENCES users(id),
 created_at INTEGER NOT NULL,
 updated_at INTEGER NOT NULL,
 is_group INTEGER NOT NULL DEFAULT 0,
 room_name TEXT NOT NULL DEFAULT '',
 invite_code TEXT UNIQUE
);
CREATE TABLE IF NOT EXISTS chat_members (
 room_id TEXT NOT NULL REFERENCES chat_rooms(id) ON DELETE CASCADE,
 user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 joined_at INTEGER NOT NULL,
 PRIMARY KEY(room_id,user_id)
);
CREATE INDEX IF NOT EXISTS chat_members_user ON chat_members(user_id,room_id);
CREATE TABLE IF NOT EXISTS chat_messages (
 id TEXT PRIMARY KEY,
 room_id TEXT NOT NULL REFERENCES chat_rooms(id) ON DELETE CASCADE,
 sender_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 body TEXT NOT NULL CHECK(length(body) BETWEEN 1 AND 4000),
 created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS chat_messages_room_created ON chat_messages(room_id,created_at);
CREATE TABLE IF NOT EXISTS chat_announcements (
 id TEXT PRIMARY KEY,
 body TEXT NOT NULL CHECK(length(body) BETWEEN 1 AND 240),
 created_at INTEGER NOT NULL,
 created_by TEXT NOT NULL REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS admins (
 user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS oauth_states (id INTEGER PRIMARY KEY AUTOINCREMENT, state_hash TEXT NOT NULL UNIQUE, expires_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS oauth_states_expiry ON oauth_states(expires_at);
CREATE TABLE IF NOT EXISTS app_secrets (name TEXT PRIMARY KEY, value_iv TEXT NOT NULL, value_ciphertext TEXT NOT NULL, updated_at INTEGER NOT NULL);
