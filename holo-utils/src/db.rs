//
// Copyright (c) The Holo Core Contributors
//
// SPDX-License-Identifier: MIT
//

use redb::{ReadableTable, TableDefinition};

use crate::protocol::Protocol;
use crate::{Database, DatabaseError};

// Boot counts of the protocol instances.
const BOOT_COUNTS: TableDefinition<'_, &str, u64> =
    TableDefinition::new("boot-counts");

// Increments the boot count of the given protocol instance, and returns the
// updated count.
pub fn boot_count_increment(
    db: &Database,
    protocol: Protocol,
    instance: &str,
) -> Result<u64, DatabaseError> {
    let key = format!("{}-{}", protocol, instance);
    let key = key.as_str();
    let txn = db.begin_write()?;
    let boot_count = {
        let mut table = txn.open_table(BOOT_COUNTS)?;
        let boot_count =
            table.get(key)?.map(|value| value.value()).unwrap_or(0) + 1;
        table.insert(key, boot_count)?;
        boot_count
    };
    txn.commit()?;
    Ok(boot_count)
}
