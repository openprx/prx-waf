- **Two-factor sign-in and account settings in the admin UI, with a lock on
  wrong codes.** The API enforced TOTP at login, but the admin UI had no field
  for the code, so an account with TOTP enabled could not sign in through it,
  and nothing in the UI could enrol or disable TOTP. The login page now asks
  for the code after a correct password, and the new **Account** page enrols
  (secret and `otpauth://` link, shown once), confirms with a code, and
  disables with a current code or the password, in every shipped language.
  Server side: login answers `401` with `"totp_required": true` only after a
  correct password (a wrong password or unknown user is unchanged); five wrong
  codes in a row lock the account's second factor for 15 minutes (`429`); one
  code admits one request also under concurrent use; `setup` is refused
  (`409`) while TOTP is enabled, so an enabled secret is never replaced or
  returned again; wrong codes on `verify` and `disable` are `400` instead of
  `401`; enrolment, confirmation, disable, reset and every wrong code are
  written to the audit log (`totp_enrol_started`, `totp_enabled`,
  `totp_disabled`, `totp_enrol_cancelled`, `totp_reset`, `totp_failed`).
  Enabling or disabling revokes every refresh token of the account and returns
  a fresh pair to the caller; access tokens already issued elsewhere stay valid
  until they expire (at most 24 hours). New: `GET /api/account/totp` (status,
  never the secret) and the admin-only `POST /api/admin/users/totp-reset`
  (recovery for a lost authenticator; an admin's own account is refused).
  **Upgrade notes:** migration `0018_totp_lockout.sql` adds two columns to
  `admin_users`. `POST /api/account/totp/disable` now also accepts
  `{"password": "..."}`; clients that relied on a `401` for a wrong code on
  `verify` or `disable` now get `400`.
