-- Chatly SDK PostgreSQL Schema

-- Users table (public data only; private keys stay on the user's device)
CREATE TABLE IF NOT EXISTS users (
  id VARCHAR(255) PRIMARY KEY,
  username VARCHAR(50) NOT NULL UNIQUE,
  public_key TEXT NOT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Signed public encryption keys, so that others can start a chat while a user is offline
CREATE TABLE IF NOT EXISTS device_keys (
  user_id VARCHAR(255) PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  identity_key TEXT NOT NULL,
  signing_key TEXT NOT NULL,
  signature TEXT NOT NULL,
  fallback_key TEXT NOT NULL,
  fallback_signature TEXT NOT NULL,
  UNIQUE (user_id, identity_key)
);

-- One-time keys. Each is deleted when it is handed out, so it is never used twice.
CREATE TABLE IF NOT EXISTS one_time_keys (
  id BIGSERIAL PRIMARY KEY,
  user_id VARCHAR(255) NOT NULL,
  identity_key TEXT NOT NULL,
  key TEXT NOT NULL,
  signature TEXT NOT NULL,
  UNIQUE (user_id, key),
  FOREIGN KEY (user_id, identity_key) REFERENCES device_keys(user_id, identity_key) ON DELETE CASCADE
);

-- Messages table
CREATE TABLE IF NOT EXISTS messages (
  id VARCHAR(255) PRIMARY KEY,
  sender_id VARCHAR(255) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  receiver_id VARCHAR(255) REFERENCES users(id) ON DELETE CASCADE,
  group_id VARCHAR(255),
  ciphertext TEXT NOT NULL,
  iv VARCHAR(255) NOT NULL,
  timestamp BIGINT NOT NULL,
  type VARCHAR(20) NOT NULL DEFAULT 'text',
  media JSONB, -- Where an encrypted file is stored, or its content. Without it, files are lost.
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- For databases made with an earlier version of this file
ALTER TABLE messages ADD COLUMN IF NOT EXISTS type VARCHAR(20) NOT NULL DEFAULT 'text';
ALTER TABLE messages ADD COLUMN IF NOT EXISTS media JSONB;

-- Groups table
CREATE TABLE IF NOT EXISTS groups (
  id VARCHAR(255) PRIMARY KEY,
  name VARCHAR(100) NOT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Group members table
CREATE TABLE IF NOT EXISTS group_members (
  group_id VARCHAR(255) NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
  user_id VARCHAR(255) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  joined_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (group_id, user_id)
);

-- Indexes for performance
CREATE INDEX IF NOT EXISTS idx_messages_receiver ON messages(receiver_id, timestamp);
CREATE INDEX IF NOT EXISTS idx_messages_group ON messages(group_id, timestamp);
CREATE INDEX IF NOT EXISTS idx_messages_sender ON messages(sender_id);
CREATE INDEX IF NOT EXISTS idx_one_time_keys_user ON one_time_keys(user_id, id);
CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);

-- Update timestamp trigger
CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = CURRENT_TIMESTAMP;
    RETURN NEW;
END;
$$ language 'plpgsql';

CREATE OR REPLACE TRIGGER update_users_updated_at BEFORE UPDATE ON users
FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();
