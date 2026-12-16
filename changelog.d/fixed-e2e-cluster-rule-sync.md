- **`tests/e2e-cluster.sh` tests rule sync.** Its header listed the check, but
  the step only printed that it was not exercised, and the script still ended
  with "ALL TESTS PASSED". It now creates a custom rule on the Main, requires
  that the rule blocks the matching request on both workers and that
  `GET /api/cluster/policy` reports both in sync, deletes the rule and requires
  that the request passes again. The nodes share one database, so the step is
  ordered such that a rule a worker read from the database cannot pass it.
