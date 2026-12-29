#![forbid(unsafe_code)]

//! Unified, zero-cost SQL dialect policy shared across `hpql-lang`, `hpql-engine`,
//! `hpql-embedded`, and `hpql-mysql-bridge`.
//!
//! [`DialectPolicy`] is a compact `Copy` value type whose presets are compile-time
//! constants (`NATIVE_HPQL`, `SQLITE`, `MYSQL`), eliminating scattered ad-hoc boolean
//! flags and ensuring zero runtime indirection on hot OLTP execution paths.

/// High-level SQL/HPQL dialect identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum DialectKind {
    /// Native HPQL index-first semantics.
    #[default]
    NativeHpql,
    /// `SQLite` 3 compatibility mode (`hpql-embedded` `SQLite` driver / `@hpql/embedded`).
    Sqlite,
    /// `MySQL` / `MariaDB` wire-bridge compatibility mode (`hpql-mysql-bridge`).
    Mysql,
}

/// Zero-cost `Copy` bundle of dialect behavioral flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct DialectPolicy {
    pub kind: DialectKind,
    /// When `true`, `LENGTH(text)` counts Unicode scalar values (`SQLite` semantics);
    /// when `false`, `LENGTH(text)` counts UTF-8 bytes (native HPQL / `MySQL` `LENGTH`).
    pub length_counts_chars: bool,
    /// When `true`, boolean predicate projections return integer `0`/`1` in SQL compat mode.
    pub bool_as_int: bool,
    /// When `true`, string-vs-number comparisons apply `SQLite` numeric affinity coercion.
    pub numeric_string_affinity: bool,
    /// When `true`, `AUTO_INCREMENT` sequences roll back on transaction abort (`SQLite`
    /// `sqlite_sequence` semantics); when `false`, sequences stay monotonic.
    pub transactional_autoincrement: bool,
    /// When `true`, `LIKE` is ASCII case-insensitive (`SQLite` / `MySQL` default).
    pub like_case_insensitive: bool,
    /// Default strict-index enforcement for new sessions in this dialect.
    pub strict_indexes_default: bool,
}

impl Default for DialectPolicy {
    fn default() -> Self {
        Self::NATIVE_HPQL
    }
}

impl DialectPolicy {
    /// Native HPQL: strict index-first planning, byte-length `LENGTH()`, case-sensitive
    /// `LIKE`, monotonic sequences, and strict typed comparisons.
    pub const NATIVE_HPQL: Self = Self {
        kind: DialectKind::NativeHpql,
        length_counts_chars: false,
        bool_as_int: false,
        numeric_string_affinity: false,
        transactional_autoincrement: false,
        like_case_insensitive: false,
        strict_indexes_default: true,
    };

    /// `SQLite` compatibility mode (`hpql-embedded` `SQLite` SQL API).
    pub const SQLITE: Self = Self {
        kind: DialectKind::Sqlite,
        length_counts_chars: true,
        bool_as_int: true,
        numeric_string_affinity: true,
        transactional_autoincrement: true,
        like_case_insensitive: true,
        strict_indexes_default: false,
    };

    /// `MySQL` / `MariaDB` compatibility mode (`hpql-mysql-bridge`).
    pub const MYSQL: Self = Self {
        kind: DialectKind::Mysql,
        length_counts_chars: false,
        bool_as_int: true,
        numeric_string_affinity: false,
        transactional_autoincrement: false,
        like_case_insensitive: true,
        strict_indexes_default: false,
    };

    #[inline]
    #[must_use]
    pub const fn is_native(self) -> bool {
        matches!(self.kind, DialectKind::NativeHpql)
    }

    #[inline]
    #[must_use]
    pub const fn is_sqlite(self) -> bool {
        matches!(self.kind, DialectKind::Sqlite)
    }

    #[inline]
    #[must_use]
    pub const fn is_mysql(self) -> bool {
        matches!(self.kind, DialectKind::Mysql)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dialect_policy_presets_have_expected_semantics() {
        const {
            assert!(DialectPolicy::NATIVE_HPQL.is_native());
            assert!(DialectPolicy::NATIVE_HPQL.strict_indexes_default);
            assert!(!DialectPolicy::NATIVE_HPQL.like_case_insensitive);

            assert!(DialectPolicy::SQLITE.is_sqlite());
            assert!(DialectPolicy::SQLITE.length_counts_chars);
            assert!(DialectPolicy::SQLITE.numeric_string_affinity);
            assert!(DialectPolicy::SQLITE.transactional_autoincrement);
            assert!(DialectPolicy::SQLITE.like_case_insensitive);
            assert!(!DialectPolicy::SQLITE.strict_indexes_default);

            assert!(DialectPolicy::MYSQL.is_mysql());
            assert!(!DialectPolicy::MYSQL.length_counts_chars);
            assert!(!DialectPolicy::MYSQL.transactional_autoincrement);
            assert!(DialectPolicy::MYSQL.like_case_insensitive);
        }
    }
}
