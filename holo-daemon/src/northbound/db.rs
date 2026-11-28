//
// Copyright (c) The Holo Core Contributors
//
// SPDX-License-Identifier: MIT
//

use redb::{
    Database, ReadableDatabase, ReadableTable, ReadableTableMetadata,
    StorageError, Table, TableDefinition,
};
use tracing::error;

use crate::northbound::core::Transaction;

// Rollback log, mapping each transaction ID to the transaction encoded in JSON.
const ROLLBACK_LOG: TableDefinition<'_, u32, &[u8]> =
    TableDefinition::new("rollback-log");

// ===== global functions =====

// Records a transaction in the rollback log, then prunes the oldest
// transactions so that at most `max_entries` are kept (zero means unlimited).
//
// The transaction ID remains zero if the transaction couldn't be recorded.
pub(crate) fn transaction_record(
    db: &Database,
    transaction: &mut Transaction,
    max_entries: u32,
) {
    let value = match serde_json::to_vec(transaction) {
        Ok(value) => value,
        Err(error) => {
            error!(%error, "failed to encode transaction");
            return;
        }
    };
    match transaction_insert(db, &value, max_entries) {
        Ok(transaction_id) => transaction.id = transaction_id,
        Err(error) => {
            error!(%error, "failed to record transaction in the rollback log");
        }
    }
}

// Retrieves a transaction from the rollback log, identified by its ID.
pub(crate) fn transaction_get(
    db: &Database,
    transaction_id: u32,
) -> Option<Transaction> {
    match transaction_read(db, transaction_id) {
        Ok(transaction) => transaction,
        Err(redb::Error::TableDoesNotExist(_)) => None,
        Err(error) => {
            error!(%error, "failed to read the rollback log");
            None
        }
    }
}

// Retrieves all transactions from the rollback log, oldest first.
pub(crate) fn transaction_get_all(db: &Database) -> Vec<Transaction> {
    match transaction_read_all(db) {
        Ok(transactions) => transactions,
        Err(redb::Error::TableDoesNotExist(_)) => vec![],
        Err(error) => {
            error!(%error, "failed to read the rollback log");
            vec![]
        }
    }
}

// Removes the oldest transactions from the rollback log so that at most
// `max_entries` are kept. A `max_entries` of zero disables pruning.
pub(crate) fn transaction_prune(
    db: &Database,
    max_entries: u32,
) -> Result<(), redb::Error> {
    let txn = db.begin_write()?;
    {
        let mut table = txn.open_table(ROLLBACK_LOG)?;
        table_prune(&mut table, max_entries)?;
    }
    txn.commit()?;
    Ok(())
}

// ===== helper functions =====

// Inserts an encoded transaction under the next available ID, then prunes the
// oldest transactions, in a single write transaction. Returns the ID of the
// new transaction.
fn transaction_insert(
    db: &Database,
    value: &[u8],
    max_entries: u32,
) -> Result<u32, redb::Error> {
    let txn = db.begin_write()?;
    let transaction_id = {
        let mut table = txn.open_table(ROLLBACK_LOG)?;
        let transaction_id =
            table.last()?.map(|(id, _)| id.value() + 1).unwrap_or(1);
        table.insert(transaction_id, value)?;
        table_prune(&mut table, max_entries)?;
        transaction_id
    };
    txn.commit()?;
    Ok(transaction_id)
}

fn transaction_read(
    db: &Database,
    transaction_id: u32,
) -> Result<Option<Transaction>, redb::Error> {
    let txn = db.begin_read()?;
    let table = txn.open_table(ROLLBACK_LOG)?;
    let transaction = table
        .get(transaction_id)?
        .and_then(|value| transaction_decode(transaction_id, value.value()));
    Ok(transaction)
}

fn transaction_read_all(
    db: &Database,
) -> Result<Vec<Transaction>, redb::Error> {
    let txn = db.begin_read()?;
    let table = txn.open_table(ROLLBACK_LOG)?;
    let mut transactions = vec![];
    for entry in table.iter()? {
        let (id, value) = entry?;
        transactions.extend(transaction_decode(id.value(), value.value()));
    }
    Ok(transactions)
}

// Decodes a transaction read from the rollback log. Transactions that can't be
// decoded, for example because the YANG modules changed since they were
// recorded, are skipped.
fn transaction_decode(
    transaction_id: u32,
    value: &[u8],
) -> Option<Transaction> {
    match serde_json::from_slice::<Transaction>(value) {
        Ok(mut transaction) => {
            transaction.id = transaction_id;
            Some(transaction)
        }
        Err(error) => {
            error!(%error, %transaction_id, "failed to decode transaction");
            None
        }
    }
}

fn table_prune(
    table: &mut Table<'_, u32, &'static [u8]>,
    max_entries: u32,
) -> Result<(), StorageError> {
    if max_entries == 0 {
        return Ok(());
    }

    let excess = table.len()?.saturating_sub(max_entries.into());
    for _ in 0..excess {
        table.pop_first()?;
    }
    Ok(())
}
