//! Live SQLite schema connector for DISC-002 field inventory.
//!
//! Reads a local SQLite database, inventories its tables and columns
//! through the SDK's name-based schema classification, and — when
//! `--sample-rows` is given — scans a bounded number of sampled values
//! per table with the SDK's content recognizers.
//!
//! Privacy contract: the report contains schema metadata, finding
//! kinds, and counts only. Sampled values are scanned in memory and
//! never appear in the output. The database is opened with
//! `SQLITE_OPEN_READONLY`, so the connector issues no writes; note
//! that SQLite itself may still checkpoint a WAL file on close, so
//! byte-level file immutability is not promised.
//!
//! Sampling is per column: each column's first `sample_rows` values
//! are scanned independently, so `rows_matched` counts are exact per
//! column but are not guaranteed to cover identical row sets across
//! columns of the same table.

use std::collections::BTreeMap;
use std::path::Path;

use serde_json::{json, Value};
use sqlx::sqlite::SqliteConnectOptions;
use sqlx::{Connection, Row, SqliteConnection};
use vault_sdk::{inventory_database_schema, scan_text};

/// Upper bound on `--sample-rows`. Sampling fetches values into
/// memory, so the bound keeps a single run's footprint predictable.
pub const MAX_SAMPLE_ROWS: u32 = 10_000;

/// Quote a SQLite identifier (table or column name) for interpolation
/// into a statement. Identifiers cannot be bound as parameters, so
/// they are double-quoted with embedded quotes doubled.
fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

struct ColumnInfo {
    name: String,
    data_type: String,
}

/// Inventory one local SQLite database. `sample_rows` bounds how many
/// rows per table are content-scanned (0 disables sampling).
pub async fn inventory_sqlite(path: &Path, sample_rows: u32) -> Result<Value, String> {
    if sample_rows > MAX_SAMPLE_ROWS {
        return Err(format!(
            "--sample-rows must be at most {MAX_SAMPLE_ROWS} (got {sample_rows})"
        ));
    }
    let options = SqliteConnectOptions::new().filename(path).read_only(true);
    let mut conn = SqliteConnection::connect_with(&options)
        .await
        .map_err(|e| format!("cannot open SQLite database {}: {e}", path.display()))?;

    let table_rows = sqlx::query(
        "SELECT name FROM sqlite_master \
         WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%' \
         ORDER BY name",
    )
    .fetch_all(&mut conn)
    .await
    .map_err(|e| format!("cannot list tables in {}: {e}", path.display()))?;

    let mut tables: Vec<(String, Vec<ColumnInfo>)> = Vec::new();
    for row in &table_rows {
        let table: String = row
            .try_get("name")
            .map_err(|e| format!("cannot read table name: {e}"))?;
        // SqlSafeStr: the only interpolation is a double-quoted
        // identifier with embedded quotes doubled (see quote_ident).
        // table_xinfo (not table_info) also reports generated columns.
        let pragma = format!("PRAGMA table_xinfo({})", quote_ident(&table));
        let column_rows = sqlx::query(sqlx::AssertSqlSafe(pragma))
            .fetch_all(&mut conn)
            .await
            .map_err(|e| format!("cannot read schema of table {table}: {e}"))?;
        let mut columns = Vec::new();
        for col in &column_rows {
            let name: String = col
                .try_get("name")
                .map_err(|e| format!("cannot read column name in table {table}: {e}"))?;
            // Declared types can be empty (typeless columns); a decode
            // failure is likewise reported as an empty type, never a
            // failed inventory.
            let data_type: String = col.try_get("type").unwrap_or_default();
            columns.push(ColumnInfo { name, data_type });
        }
        tables.push((table, columns));
    }

    // Name-based classification reuses the SDK's metadata inventory so
    // the live connector and the export-based path agree exactly.
    let schema_document = json!({
        "tables": tables
            .iter()
            .map(|(table, columns)| {
                json!({
                    "name": table,
                    "columns": columns
                        .iter()
                        .map(|c| json!({ "name": c.name, "type": c.data_type }))
                        .collect::<Vec<_>>(),
                })
            })
            .collect::<Vec<_>>(),
    });
    let classifications: Vec<Value> = inventory_database_schema(&schema_document)
        .iter()
        .map(|c| {
            json!({
                "path": c.path,
                "kind": c.kind.as_str(),
                // SDK confidences are short decimals (0.7/0.9/0.95);
                // round the f32 so JSON prints 0.7, not 0.699999988.
                "confidence": (f64::from(c.confidence) * 100.0).round() / 100.0,
                "basis": c.basis.as_str(),
            })
        })
        .collect();

    // Optional bounded content sampling. Values are fetched one column
    // at a time with CAST(... AS TEXT) so numbers stored as INTEGER or
    // REAL are scanned too (a card number in an integer column is
    // still a card number); BLOB bytes only scan when they happen to
    // be valid UTF-8. The report keeps kinds and counts, never values.
    // A table that fails to sample degrades into `sampling_errors`
    // without discarding the schema inventory.
    let mut content_findings: Vec<Value> = Vec::new();
    let mut sampled_columns: Vec<Value> = Vec::new();
    let mut sampling_errors: Vec<Value> = Vec::new();
    let mut total_values_scanned: u64 = 0;
    if sample_rows > 0 {
        for (table, columns) in &tables {
            // (column, kind) -> rows containing at least one match
            let mut per_column_kind: BTreeMap<(&str, &'static str), u64> = BTreeMap::new();
            let mut per_column_scanned: BTreeMap<&str, u64> = BTreeMap::new();
            let mut table_values_scanned: u64 = 0;
            let mut table_failed = false;
            for column in columns {
                // SqlSafeStr: interpolations are quoted identifiers
                // and a validated u32 row bound; no user text reaches
                // the SQL.
                let query = format!(
                    "SELECT CAST({} AS TEXT) FROM {} LIMIT {sample_rows}",
                    quote_ident(&column.name),
                    quote_ident(table)
                );
                let cells = match sqlx::query(sqlx::AssertSqlSafe(query))
                    .fetch_all(&mut conn)
                    .await
                {
                    Ok(rows) => rows,
                    Err(e) => {
                        sampling_errors.push(json!({
                            "table": table,
                            "error": format!("cannot sample table {table}: {e}"),
                        }));
                        table_failed = true;
                        break;
                    }
                };
                for row in &cells {
                    // NULL cells and non-UTF-8 blobs decode to None
                    // here and are skipped; every decoded value counts
                    // as scanned whether or not it matches.
                    let Some(text) = row.try_get::<Option<String>, _>(0).unwrap_or_default() else {
                        continue;
                    };
                    *per_column_scanned.entry(column.name.as_str()).or_insert(0) += 1;
                    table_values_scanned += 1;
                    let mut kinds: Vec<&'static str> =
                        scan_text(&text).iter().map(|f| f.kind.as_str()).collect();
                    kinds.sort_unstable();
                    kinds.dedup();
                    for kind in kinds {
                        *per_column_kind
                            .entry((column.name.as_str(), kind))
                            .or_insert(0) += 1;
                    }
                }
            }
            if table_failed {
                // Partial counts from a failed table are dropped so
                // the totals only ever describe completed sampling.
                continue;
            }
            total_values_scanned += table_values_scanned;
            // Coverage for every sampled column, including clean ones,
            // so "scanned, nothing found" is distinguishable from
            // "never sampled".
            for column in columns {
                sampled_columns.push(json!({
                    "path": format!("{table}.{}", column.name),
                    "values_scanned": per_column_scanned
                        .get(column.name.as_str())
                        .copied()
                        .unwrap_or(0),
                }));
            }
            for ((column_name, kind), rows_matched) in &per_column_kind {
                content_findings.push(json!({
                    "path": format!("{table}.{column_name}"),
                    "kind": kind,
                    "basis": "content",
                    "rows_matched": rows_matched,
                    "values_scanned": per_column_scanned
                        .get(column_name)
                        .copied()
                        .unwrap_or(0),
                }));
            }
        }
        content_findings.sort_by(|a, b| {
            a["path"]
                .as_str()
                .cmp(&b["path"].as_str())
                .then_with(|| a["kind"].as_str().cmp(&b["kind"].as_str()))
        });
    }

    Ok(json!({
        "database": path.display().to_string(),
        "tables": tables
            .iter()
            .map(|(table, columns)| {
                json!({
                    "name": table,
                    "columns": columns
                        .iter()
                        .map(|c| json!({ "name": c.name, "type": c.data_type }))
                        .collect::<Vec<_>>(),
                })
            })
            .collect::<Vec<_>>(),
        "classifications": classifications,
        "sample_rows_per_table": sample_rows,
        "values_scanned": total_values_scanned,
        "sampled_columns": sampled_columns,
        "content_findings": content_findings,
        "sampling_errors": sampling_errors,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// Create a fixture database under a fresh temp directory and
    /// return (dir, db path). Callers remove the dir when done.
    async fn fixture_db(statements: &[&'static str]) -> (PathBuf, PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("tirocrypt-discovery-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let path = dir.join("app.db");
        let options = SqliteConnectOptions::new()
            .filename(&path)
            .create_if_missing(true);
        let mut conn = SqliteConnection::connect_with(&options)
            .await
            .expect("create fixture db");
        for stmt in statements {
            sqlx::query(*stmt)
                .execute(&mut conn)
                .await
                .expect("fixture statement");
        }
        conn.close().await.expect("close fixture db");
        (dir, path)
    }

    fn shop_statements() -> Vec<&'static str> {
        vec![
            "CREATE TABLE users (id INTEGER PRIMARY KEY, email_address TEXT, card_number TEXT, note TEXT)",
            "CREATE TABLE \"order details\" (memo TEXT, total REAL)",
            "CREATE TABLE payments (id INTEGER PRIMARY KEY, card_on_file INTEGER)",
            "CREATE TABLE \"weird\"\"name\" (contact_email TEXT)",
            "CREATE TABLE empty_table (email TEXT)",
            "INSERT INTO users (id, email_address, card_number, note) VALUES (1, 'a@example.com', '4242424242424242', 'plain')",
            "INSERT INTO \"order details\" (memo, total) VALUES ('reach me at buyer@example.org please', 9.5)",
            "INSERT INTO payments (id, card_on_file) VALUES (1, 4242424242424242)",
            "INSERT INTO \"weird\"\"name\" (contact_email) VALUES ('quoted@example.net')",
        ]
    }

    #[tokio::test]
    async fn inventories_schema_by_column_name_without_sampling() {
        let (dir, path) = fixture_db(&shop_statements()).await;
        let report = inventory_sqlite(&path, 0).await.expect("inventory");
        let paths: Vec<&str> = report["classifications"]
            .as_array()
            .expect("classifications")
            .iter()
            .map(|c| c["path"].as_str().expect("path"))
            .collect();
        assert!(paths.contains(&"users.email_address"), "{paths:?}");
        assert!(paths.contains(&"users.card_number"), "{paths:?}");
        assert!(report["content_findings"]
            .as_array()
            .expect("findings")
            .is_empty());
        assert_eq!(report["values_scanned"], 0);
        // Tables whose names need quoting (space, embedded quote) are
        // inventoried too.
        let tables = report["tables"].as_array().expect("tables");
        assert!(tables.iter().any(|t| t["name"] == "order details"));
        assert!(tables.iter().any(|t| t["name"] == "weird\"name"));
        std::fs::remove_dir_all(&dir).expect("clean fixture dir");
    }

    #[tokio::test]
    async fn sampling_reports_kinds_and_counts_but_never_values() {
        let (dir, path) = fixture_db(&shop_statements()).await;
        let report = inventory_sqlite(&path, 10).await.expect("inventory");
        let findings = report["content_findings"].as_array().expect("findings");
        let memo = findings
            .iter()
            .find(|f| f["path"] == "order details.memo" && f["kind"] == "email")
            .expect("sampled email finding in innocuously named column");
        assert_eq!(memo["rows_matched"], 1);
        assert_eq!(memo["values_scanned"], 1);
        // A card number stored as INTEGER is content-scanned too.
        let card = findings
            .iter()
            .find(|f| f["path"] == "payments.card_on_file" && f["kind"] == "credit_card")
            .expect("integer-stored card finding");
        assert_eq!(card["rows_matched"], 1);
        // Sampling works through the quote-bearing table name as well.
        assert!(findings
            .iter()
            .any(|f| f["path"] == "weird\"name.contact_email" && f["kind"] == "email"));
        // No table degraded, and coverage lists clean columns too:
        // the empty table reports zero scanned values rather than
        // vanishing from the sampling record.
        assert!(report["sampling_errors"]
            .as_array()
            .expect("sampling errors")
            .is_empty());
        let coverage = report["sampled_columns"].as_array().expect("coverage");
        assert!(coverage
            .iter()
            .any(|c| c["path"] == "empty_table.email" && c["values_scanned"] == 0));
        assert!(coverage
            .iter()
            .any(|c| c["path"] == "users.note" && c["values_scanned"] == 1));
        let rendered = report.to_string();
        assert!(
            !rendered.contains("buyer@example.org"),
            "sampled values must never appear in the report"
        );
        assert!(!rendered.contains("4242424242424242"));
        std::fs::remove_dir_all(&dir).expect("clean fixture dir");
    }

    #[tokio::test]
    async fn sampling_respects_row_bound_and_rejects_excessive_bounds() {
        let (dir, path) = fixture_db(&shop_statements()).await;
        let report = inventory_sqlite(&path, MAX_SAMPLE_ROWS)
            .await
            .expect("max bound inventories fine");
        assert!(report["values_scanned"].as_u64().expect("count") > 0);
        let err = inventory_sqlite(&path, MAX_SAMPLE_ROWS + 1)
            .await
            .expect_err("excessive bound must error");
        assert!(err.contains("at most"), "{err}");
        std::fs::remove_dir_all(&dir).expect("clean fixture dir");
    }

    #[tokio::test]
    async fn missing_database_is_an_error_not_an_empty_report() {
        let path = std::env::temp_dir().join(format!(
            "tirocrypt-discovery-missing-{}.db",
            uuid::Uuid::new_v4()
        ));
        let err = inventory_sqlite(&path, 0)
            .await
            .expect_err("missing database must error");
        assert!(err.contains("cannot open SQLite database"), "{err}");
    }

    #[tokio::test]
    async fn non_database_file_is_an_error() {
        let dir =
            std::env::temp_dir().join(format!("tirocrypt-discovery-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let path = dir.join("not-a.db");
        std::fs::write(&path, b"this is not a sqlite database").expect("write junk file");
        let err = inventory_sqlite(&path, 0)
            .await
            .expect_err("junk file must error");
        assert!(err.contains("cannot"), "{err}");
        std::fs::remove_dir_all(&dir).expect("clean fixture dir");
    }

    #[tokio::test]
    async fn checkpointed_wal_database_inventories_and_main_file_is_unchanged() {
        let (dir, path) = fixture_db(&[
            "PRAGMA journal_mode=WAL",
            "CREATE TABLE users (email_address TEXT)",
            "INSERT INTO users VALUES ('wal@example.com')",
            "PRAGMA wal_checkpoint(TRUNCATE)",
        ])
        .await;
        let before = std::fs::read(&path).expect("read db before");
        let report = inventory_sqlite(&path, 5).await.expect("inventory");
        assert!(report["classifications"]
            .as_array()
            .expect("classifications")
            .iter()
            .any(|c| c["path"] == "users.email_address"));
        let after = std::fs::read(&path).expect("read db after");
        assert_eq!(
            before, after,
            "read-only inventory must not change the main file"
        );
        std::fs::remove_dir_all(&dir).expect("clean fixture dir");
    }
}
