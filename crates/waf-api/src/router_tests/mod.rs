//! Tests that drive the whole router without a database: the grants of
//! their callers are seeded in-process (`Governance::test_grants`) instead
//! of read from `admin_users` and `team_members`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

mod cluster_write_entry;
mod system_manifest;

use std::collections::BTreeMap;

use uuid::Uuid;

use crate::AppState;
use crate::authz::{Grants, Role};

/// A fresh account with the global role `role` (`member` and unknown names
/// grant nothing); its id, for the token.
fn grant(state: &AppState, role: &str) -> Uuid {
    let id = Uuid::new_v4();
    state.governance.test_grants.write().insert(
        id,
        Grants {
            user_id: id,
            username: "tester".to_owned(),
            global: Role::parse(role),
            sites: BTreeMap::new(),
        },
    );
    id
}
