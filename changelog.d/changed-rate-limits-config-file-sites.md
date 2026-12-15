- **Rate-limit policies of a site defined in the config file are shown,
  read-only.** `GET /api/rate-limits/{host_code}` answered `404` for a
  `[[hosts]]` site of the config file, so the CC Protection page could not
  show its policies (nor list the site). It now answers the policies the
  running site enforces, secrets masked, with `"source": "config_file"` and
  `"read_only": true`; a database site answers `"source": "database"`. `PUT`
  to a config-file site answers `409` and changes nothing: the config file
  defines those policies. The new `GET /api/rate-limits` lists every site
  whose policies the caller may read, with its source; the CC Protection page
  uses it and shows a config-file site marked "Defined in config file",
  read-only.
