- **A cluster node redials a lost peer after half a second again.** The delay
  before a redial doubled with every lost link, up to 30 seconds, and nothing
  took it back: a node whose peers had been restarted a few times waited 30
  seconds after every later loss, however long the link had been healthy.
  Until it reconnected, changes reached that peer through its periodic pull
  only. A link that was up for 10 seconds now starts the delay at half a second
  again. A peer whose links keep failing sooner is still dialled less and less
  often.
