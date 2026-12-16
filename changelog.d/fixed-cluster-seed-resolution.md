- **A cluster node connects to seeds whose names resolve only after it
  started.** Seed names were looked up once, at startup, and a name that did
  not resolve then was skipped for good. With `docker-compose.cluster.yml` the
  Main starts first, so it never dialled its workers: its pushes did not reach
  them, and rule and policy changes waited for the workers' periodic pull (5
  seconds). A node now looks a seed up before every connection attempt. It
  keeps trying a name that does not resolve, without filling the log, and it
  follows a peer that comes back under another address, which used to take a
  restart of every other node.
