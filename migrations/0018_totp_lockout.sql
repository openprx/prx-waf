-- Wrong second-factor codes are counted per admin account; after too many in
-- a row the second factor is locked for a while (see `waf-api` auth). The
-- counter resets on a correct code and when the lock is set.
ALTER TABLE admin_users
    ADD COLUMN IF NOT EXISTS totp_failed_attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE admin_users
    ADD COLUMN IF NOT EXISTS totp_locked_until TIMESTAMPTZ;
