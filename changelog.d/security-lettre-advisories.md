- **The SMTP library is updated to a release that fixes five published advisories, and email alerts refuse control characters.**
  `lettre` moves from 0.11.25 to 0.11.26 (RUSTSEC-2026-0665 to RUSTSEC-2026-0669), with
  `email-encoding` 0.4.4 alongside it. The email channel now also rejects any
  control character in the SMTP host, credentials, sender, recipients, subject
  and optional `hello_name` or header members, both when a channel is saved
  through the admin API and again just before a message is handed to the library.
