-- Last accepted TOTP time-step per user; a code is only accepted for a strictly later step (replay protection).
ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0;
