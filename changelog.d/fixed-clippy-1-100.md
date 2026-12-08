- **The lint gate passes on Rust 1.100.** The new `assert_is_empty` lint
  flagged 64 `assert!(x.is_empty())` assertions in the tests, so those
  assertions now compare against an empty value with `assert_eq!` or
  `assert_ne!` and show the offending value when they fail. `redundant_clone` also reached two
  production sites, `tx.clone()` when a cluster peer channel is registered
  and `cert.host_code.clone()` in the certificate renewal loop; both values
  were not used again, so they are now moved instead of cloned, with no
  behaviour change.
