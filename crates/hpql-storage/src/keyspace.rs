#![forbid(unsafe_code)]

//! Centralized typed keyspace registry, diagnostic key describer, and pairwise
//! prefix-freedom validator for HPQL storage tables and internal key families.
//!
//! Every logical storage table (`__hpql_meta`, `db:<db>:tbl:<table>`, `db:<db>:idx:<table>:<idx>`,
//! `db:<db>:fts:<table>:<idx>`) and every internal sub-key family (catalog metadata, change
//! journal, history before-images, FTS postings) is declared here so overlapping prefixes or
//! misrouted namespaces are caught structurally rather than silently corrupting data.

use hpql_core::HpqlError;

/// Internal system catalog and generation table name.
pub const SYSTEM_META_TABLE: &str = "__hpql_meta";

/// Internal reserved index suffix for opt-in change tracking and history.
pub const INTERNAL_CHANGES_SUFFIX: &str = "internal:changes";

/// Validates a single keyspace path component (database, table, or index identifier).
///
/// Forbids empty names, NUL bytes, and the keyspace separator `:` so sibling namespaces
/// can never spoof or collide with one another.
pub fn validate_component(component: &str, kind: &str) -> Result<(), HpqlError> {
    if component.is_empty()
        || component.len() > 255
        || component.contains(':')
        || component.contains('\0')
    {
        return Err(HpqlError::InvalidIdentifier(format!(
            "invalid {kind} keyspace component `{component}`"
        )));
    }
    Ok(())
}

/// Typed logical storage table namespace inside `StorageEngine` / `PackedStorage` / `MultiDbStorage`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum StorageNamespace {
    /// Global system catalog and schema-generation metadata (`__hpql_meta`).
    SystemMeta,
    /// Primary table data rows (`db:<db>:tbl:<table>`).
    TableData { db: String, table: String },
    /// Secondary, unique, covering, partial, or expression index (`db:<db>:idx:<table>:<index>`).
    SecondaryIndex {
        db: String,
        table: String,
        index: String,
    },
    /// Opt-in change journal and history before-images (`db:<db>:idx:<table>:internal:changes`).
    ChangeJournal { db: String, table: String },
    /// Persistent BM25F full-text postings (`db:<db>:fts:<table>:<index>`).
    FulltextIndex {
        db: String,
        table: String,
        index: String,
    },
    /// Persisted HNSW vector graph (`db:<db>:vec:<table>:<index>`).
    HnswGraph {
        db: String,
        table: String,
        index: String,
    },
}

impl StorageNamespace {
    /// Constructs a validated primary table-data namespace.
    pub fn table_data(db: &str, table: &str) -> Result<Self, HpqlError> {
        validate_component(db, "database")?;
        validate_component(table, "table")?;
        Ok(Self::TableData {
            db: db.to_owned(),
            table: table.to_owned(),
        })
    }

    /// Constructs a validated user secondary-index namespace (rejecting reserved `internal:` names).
    pub fn secondary_index(db: &str, table: &str, index: &str) -> Result<Self, HpqlError> {
        validate_component(db, "database")?;
        validate_component(table, "table")?;
        validate_component(index, "index")?;
        if index.starts_with("internal") && index == "internal" {
            return Err(HpqlError::InvalidIdentifier(
                "index name `internal` is reserved".to_owned(),
            ));
        }
        Ok(Self::SecondaryIndex {
            db: db.to_owned(),
            table: table.to_owned(),
            index: index.to_owned(),
        })
    }

    /// Constructs a validated table change-journal namespace.
    pub fn change_journal(db: &str, table: &str) -> Result<Self, HpqlError> {
        validate_component(db, "database")?;
        validate_component(table, "table")?;
        Ok(Self::ChangeJournal {
            db: db.to_owned(),
            table: table.to_owned(),
        })
    }

    /// Constructs a validated persistent full-text index namespace.
    pub fn fulltext_index(db: &str, table: &str, index: &str) -> Result<Self, HpqlError> {
        validate_component(db, "database")?;
        validate_component(table, "table")?;
        validate_component(index, "fulltext index")?;
        Ok(Self::FulltextIndex {
            db: db.to_owned(),
            table: table.to_owned(),
            index: index.to_owned(),
        })
    }

    /// Constructs a validated persisted HNSW vector-graph namespace.
    pub fn hnsw_graph(db: &str, table: &str, index: &str) -> Result<Self, HpqlError> {
        validate_component(db, "database")?;
        validate_component(table, "table")?;
        validate_component(index, "vector index")?;
        Ok(Self::HnswGraph {
            db: db.to_owned(),
            table: table.to_owned(),
            index: index.to_owned(),
        })
    }

    /// Formats this namespace into its canonical storage table name.
    #[must_use]
    pub fn encode(&self) -> String {
        match self {
            Self::SystemMeta => SYSTEM_META_TABLE.to_owned(),
            Self::TableData { db, table } => format!("db:{db}:tbl:{table}"),
            Self::SecondaryIndex { db, table, index } => format!("db:{db}:idx:{table}:{index}"),
            Self::ChangeJournal { db, table } => {
                format!("db:{db}:idx:{table}:{INTERNAL_CHANGES_SUFFIX}")
            }
            Self::FulltextIndex { db, table, index } => format!("db:{db}:fts:{table}:{index}"),
            Self::HnswGraph { db, table, index } => format!("db:{db}:vec:{table}:{index}"),
        }
    }

    /// Returns the owning logical database name, or `None` for [`Self::SystemMeta`].
    #[must_use]
    pub fn database(&self) -> Option<&str> {
        match self {
            Self::SystemMeta => None,
            Self::TableData { db, .. }
            | Self::SecondaryIndex { db, .. }
            | Self::ChangeJournal { db, .. }
            | Self::FulltextIndex { db, .. }
            | Self::HnswGraph { db, .. } => Some(db.as_str()),
        }
    }

    /// Parses a raw storage table name into a structured [`StorageNamespace`].
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        if raw == SYSTEM_META_TABLE {
            return Some(Self::SystemMeta);
        }
        let rest = raw.strip_prefix("db:")?;
        let (db, tail) = rest.split_once(':')?;
        if db.is_empty() {
            return None;
        }
        if let Some(table) = tail.strip_prefix("tbl:") {
            if table.is_empty() || table.contains(':') {
                return None;
            }
            return Some(Self::TableData {
                db: db.to_owned(),
                table: table.to_owned(),
            });
        }
        if let Some(idx_rest) = tail.strip_prefix("idx:") {
            let (table, index) = idx_rest.split_once(':')?;
            if table.is_empty() || index.is_empty() {
                return None;
            }
            if index == INTERNAL_CHANGES_SUFFIX {
                return Some(Self::ChangeJournal {
                    db: db.to_owned(),
                    table: table.to_owned(),
                });
            }
            if index.contains(':') {
                return None;
            }
            return Some(Self::SecondaryIndex {
                db: db.to_owned(),
                table: table.to_owned(),
                index: index.to_owned(),
            });
        }
        if let Some(fts_rest) = tail.strip_prefix("fts:") {
            let (table, index) = fts_rest.split_once(':')?;
            if table.is_empty() || index.is_empty() || index.contains(':') {
                return None;
            }
            return Some(Self::FulltextIndex {
                db: db.to_owned(),
                table: table.to_owned(),
                index: index.to_owned(),
            });
        }
        if let Some(vec_rest) = tail.strip_prefix("vec:") {
            let (table, index) = vec_rest.split_once(':')?;
            if table.is_empty() || index.is_empty() || index.contains(':') {
                return None;
            }
            return Some(Self::HnswGraph {
                db: db.to_owned(),
                table: table.to_owned(),
                index: index.to_owned(),
            });
        }
        None
    }
}

/// Infallible human-readable description of a storage table name and raw key for diagnostics.
#[must_use]
pub fn describe_storage_key(table: &str, key: &[u8]) -> String {
    match StorageNamespace::parse(table) {
        Some(StorageNamespace::SystemMeta) => match key {
            b"catalog_v1" => "SystemMeta::Catalog(v1)".to_owned(),
            b"schema_gen_v1" => "SystemMeta::SchemaGen(v1)".to_owned(),
            other => format!("SystemMeta::Unknown({}B)", other.len()),
        },
        Some(StorageNamespace::TableData { db, table }) => {
            format!("TableData({db}.{table}, pk={}B)", key.len())
        }
        Some(StorageNamespace::SecondaryIndex { db, table, index }) => {
            format!("SecondaryIndex({db}.{table}.{index}, key={}B)", key.len())
        }
        Some(StorageNamespace::ChangeJournal { db, table }) => {
            if key == b"head" {
                format!("ChangeJournal({db}.{table})::Head")
            } else if key.len() == 9 && key[0] == b'e' {
                let seq = u64::from_be_bytes([
                    key[1], key[2], key[3], key[4], key[5], key[6], key[7], key[8],
                ]);
                format!("ChangeJournal({db}.{table})::Event(seq={seq})")
            } else if key.len() >= 17 && key[0] == b'v' {
                format!("ChangeJournal({db}.{table})::History({}B)", key.len())
            } else {
                format!("ChangeJournal({db}.{table})::Unknown({}B)", key.len())
            }
        }
        Some(StorageNamespace::FulltextIndex { db, table, index }) => {
            if let Some(nul_pos) = key.iter().position(|&b| b == 0) {
                let token = String::from_utf8_lossy(&key[..nul_pos]);
                let pk_len = key.len().saturating_sub(nul_pos + 1);
                format!("Fulltext({db}.{table}.{index}, term=`{token}`, pk={pk_len}B)")
            } else {
                format!("Fulltext({db}.{table}.{index}, raw={}B)", key.len())
            }
        }
        Some(StorageNamespace::HnswGraph { db, table, index }) => {
            format!("HnswGraph({db}.{table}.{index}, key={}B)", key.len())
        }
        None => format!("UnknownTable(`{table}`, key={}B)", key.len()),
    }
}

/// Static key-family descriptor checked by [`validate_prefix_freedom`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyFamily {
    pub name: &'static str,
    pub prefix: &'static [u8],
}

/// Registered top-level table namespace families (within a database).
pub const TABLE_NAMESPACE_FAMILIES: &[KeyFamily] = &[
    KeyFamily {
        name: "system_meta",
        prefix: b"__hpql_meta",
    },
    KeyFamily {
        name: "db_table_data",
        prefix: b"db:<db>:tbl:",
    },
    KeyFamily {
        name: "db_secondary_index",
        prefix: b"db:<db>:idx:",
    },
    KeyFamily {
        name: "db_fulltext_index",
        prefix: b"db:<db>:fts:",
    },
    KeyFamily {
        name: "db_hnsw_graph",
        prefix: b"db:<db>:vec:",
    },
];

/// Registered key families inside `__hpql_meta`.
pub const SYSTEM_META_KEY_FAMILIES: &[KeyFamily] = &[
    KeyFamily {
        name: "catalog_v1",
        prefix: b"catalog_v1",
    },
    KeyFamily {
        name: "schema_gen_v1",
        prefix: b"schema_gen_v1",
    },
];

/// Registered key families inside `db:<db>:idx:<table>:internal:changes`.
pub const CHANGE_JOURNAL_KEY_FAMILIES: &[KeyFamily] = &[
    KeyFamily {
        name: "journal_head",
        prefix: b"head",
    },
    KeyFamily {
        name: "journal_event",
        prefix: b"e",
    },
    KeyFamily {
        name: "journal_history",
        prefix: b"v",
    },
];

/// Symbolically verifies that all key families in `families` are non-empty, unique, and
/// mutually prefix-free (no family's prefix is a prefix of any sibling family).
pub fn validate_prefix_freedom(families: &[KeyFamily]) -> Result<(), String> {
    for (i, a) in families.iter().enumerate() {
        if a.prefix.is_empty() {
            return Err(format!("key family `{}` has empty prefix", a.name));
        }
        for b in &families[i + 1..] {
            if a.prefix.starts_with(b.prefix) || b.prefix.starts_with(a.prefix) {
                return Err(format!(
                    "keyspace prefix collision between `{}` ({:?}) and `{}` ({:?})",
                    a.name, a.prefix, b.name, b.prefix
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_registered_keyspace_families_are_mutually_prefix_free() {
        validate_prefix_freedom(TABLE_NAMESPACE_FAMILIES).unwrap();
        validate_prefix_freedom(SYSTEM_META_KEY_FAMILIES).unwrap();
        validate_prefix_freedom(CHANGE_JOURNAL_KEY_FAMILIES).unwrap();
    }

    #[test]
    fn detects_overlapping_prefixes_in_validator() {
        let overlapping = [
            KeyFamily {
                name: "a",
                prefix: b"ev",
            },
            KeyFamily {
                name: "b",
                prefix: b"e",
            },
        ];
        assert!(validate_prefix_freedom(&overlapping).is_err());
    }

    #[test]
    fn namespace_roundtrip_validation_and_diagnostics() {
        let cases = [
            StorageNamespace::SystemMeta,
            StorageNamespace::table_data("app", "users").unwrap(),
            StorageNamespace::secondary_index("app", "users", "idx_email").unwrap(),
            StorageNamespace::change_journal("app", "users").unwrap(),
            StorageNamespace::fulltext_index("app", "docs", "idx_body").unwrap(),
            StorageNamespace::hnsw_graph("app", "docs", "idx_emb").unwrap(),
        ];
        for ns in cases {
            let encoded = ns.encode();
            let parsed = StorageNamespace::parse(&encoded).expect("round-trip parse");
            assert_eq!(parsed, ns);
        }

        // Delimiter injection is structurally rejected.
        assert!(StorageNamespace::table_data("a:b", "users").is_err());
        assert!(StorageNamespace::secondary_index("app", "users", "internal:changes").is_err());
        assert!(StorageNamespace::fulltext_index("app", "docs", "bad\0idx").is_err());

        // Diagnostic key describer formats all internal families cleanly.
        assert_eq!(
            describe_storage_key("__hpql_meta", b"catalog_v1"),
            "SystemMeta::Catalog(v1)"
        );
        let mut ev_key = vec![b'e'];
        ev_key.extend_from_slice(&42_u64.to_be_bytes());
        assert_eq!(
            describe_storage_key("db:app:idx:users:internal:changes", &ev_key),
            "ChangeJournal(app.users)::Event(seq=42)"
        );
        assert_eq!(
            describe_storage_key("db:app:fts:docs:idx_body", b"hello\0\x00\x01"),
            "Fulltext(app.docs.idx_body, term=`hello`, pk=2B)"
        );
    }
}
