//! Check a complete statement against the live catalog before planning it.
//! Aliases and derived tables never replace the underlying privilege targets.

use hpql_core::{ColumnDef, FkAction, HpqlError};
use hpql_lang::ast::{
    AlterAction, ConflictAction, Expr, GetQuery, OrderItem, SelectItem, Statement,
};

use crate::{Catalog, Engine, GrantRecord, Privilege, UserRecord};

/// Keep only the authenticated account and credential version on the connection.
/// Grants are read under the same schema lock as the operation they authorize.
pub(crate) struct Identity {
    key: String,
    password_hash: String,
    native: bool,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity")
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

impl Identity {
    pub(crate) fn new(user: UserRecord, native: bool) -> Self {
        Self {
            key: Catalog::user_key(&user.username, &user.host),
            password_hash: user.password_hash,
            native,
        }
    }

    pub(crate) fn current<'a>(&self, catalog: &'a Catalog) -> Result<&'a UserRecord, HpqlError> {
        catalog
            .users
            .get(&self.key)
            .filter(|user| {
                user.password_hash == self.password_hash
                    && (!self.native || user.allows_native_login())
            })
            .ok_or(HpqlError::AuthFailed)
    }
}

impl UserRecord {
    pub(crate) fn revoke_at_scope(&mut self, database: &str, table: &str, revoke: &[Privilege]) {
        let mut split_all = false;
        self.grants.retain(|grant| {
            if grant.database != database || grant.table != table {
                return true;
            }
            if grant.privilege == Privilege::All {
                split_all = true;
            }
            !revoke.contains(&Privilege::All)
                && grant.privilege != Privilege::All
                && !revoke.contains(&grant.privilege)
        });
        if split_all && !revoke.contains(&Privilege::All) {
            for privilege in [
                Privilege::Read,
                Privilege::Write,
                Privilege::Ddl,
                Privilege::Admin,
            ] {
                if revoke.contains(&privilege)
                    || (privilege == Privilege::Admin && (database != "*" || table != "*"))
                {
                    continue;
                }
                let grant = GrantRecord {
                    privilege,
                    database: database.into(),
                    table: table.into(),
                };
                if !self.grants.contains(&grant) {
                    self.grants.push(grant);
                }
            }
        }
    }

    pub(crate) fn allows_native_login(&self) -> bool {
        self.mysql_native_hash.is_some()
            && !self.grants.iter().any(|g| {
                g.database == "*"
                    && g.table == "*"
                    && matches!(g.privilege, Privilege::All | Privilege::Admin)
            })
    }

    pub(crate) fn sees_database(&self, db: &str) -> bool {
        self.grants
            .iter()
            .any(|g| g.database == "*" || g.database == db)
    }

    pub(crate) fn sees_table(&self, db: &str, table: &str) -> bool {
        self.grants.iter().any(|g| {
            (g.database == "*" || g.database == db) && (g.table == "*" || g.table == table)
        })
    }
}

pub(crate) struct Access<'a> {
    pub catalog: &'a Catalog,
    pub user: &'a UserRecord,
    pub db: &'a str,
}

impl Access<'_> {
    fn require(&self, table: &str, privilege: Privilege) -> Result<(), HpqlError> {
        Engine::authorize_table_privilege(self.user, self.db, table, privilege)
    }

    pub(crate) fn check(&self, stmt: &Statement) -> Result<(), HpqlError> {
        use Privilege::{Ddl, Read, Write};
        if self
            .user
            .grants
            .iter()
            .any(|g| g.database == "*" && g.table == "*" && g.privilege == Privilege::All)
        {
            return Ok(());
        }
        match stmt {
            Statement::Get(q) => self.get(q),
            Statement::Put(q) => {
                self.require(&q.table, Write)?;
                for (_, expr) in q.rows.iter().flatten() {
                    self.expr(&q.table, expr)?;
                }
                if let Some(conflict) = &q.on_conflict
                    && let ConflictAction::Update(assignments) = &conflict.action
                {
                    for (_, expr) in assignments {
                        self.expr(&q.table, expr)?;
                    }
                }
                self.projection(&q.table, &q.returning)
            }
            Statement::Update(q) => {
                self.require(&q.table, Write)?;
                self.expr(&q.table, &q.filter)?;
                for (_, expr) in &q.assignments {
                    self.expr(&q.table, expr)?;
                }
                self.projection(&q.table, &q.returning)
            }
            Statement::Delete(q) => {
                self.require(&q.table, Write)?;
                self.expr(&q.table, &q.filter)?;
                self.projection(&q.table, &q.returning)?;
                self.cascade_targets(&q.table)
            }
            Statement::CreateTable { table, .. } => {
                self.require(&table.name, Ddl)?;
                for col in &table.columns {
                    self.foreign_key(&table.name, col)?;
                }
                Ok(())
            }
            Statement::AlterTable { table, actions } => {
                self.require(table, Ddl)?;
                for action in actions {
                    if let AlterAction::AddColumn(col) = action {
                        self.foreign_key(table, col)?;
                    }
                }
                Ok(())
            }
            Statement::DropTable { name, .. } => self.require(name, Ddl),
            Statement::Explain(inner) => self.check(inner),
            Statement::UseDatabase { name } => Engine::authorize_db_access(self.user, name),
            Statement::ShowColumns { table } | Statement::ShowIndexes { table } => {
                if self.user.sees_table(self.db, table) {
                    Ok(())
                } else {
                    self.require(table, Read)
                }
            }
            Statement::ShowTables => Engine::authorize_db_access(self.user, self.db),
            Statement::ShowDatabases
            | Statement::Begin
            | Statement::Commit
            | Statement::Rollback => Ok(()),
            Statement::SetOption { value, .. } => self.expr("", value),
            Statement::CreateDatabase { .. }
            | Statement::DropDatabase { .. }
            | Statement::CreateUser { .. }
            | Statement::Grant { .. }
            | Statement::Revoke { .. }
            | Statement::ShowUsers => {
                Engine::authorize_table_privilege(self.user, "*", "*", Privilege::Admin)
            }
            _ => Err(HpqlError::PermissionDenied("unsupported statement".into())),
        }
    }

    fn foreign_key(&self, table: &str, col: &ColumnDef) -> Result<(), HpqlError> {
        if let Some(fk) = &col.foreign_key
            && fk.target_table != table
        {
            self.require(&fk.target_table, Privilege::Read)?;
        }
        Ok(())
    }

    fn cascade_targets(&self, table: &str) -> Result<(), HpqlError> {
        if self.require("*", Privilege::Write).is_ok() {
            return Ok(());
        }
        let Some(db) = self.catalog.databases.get(self.db) else {
            return Ok(());
        };
        let mut pending = vec![table];
        let mut seen = std::collections::HashSet::new();
        while let Some(parent) = pending.pop() {
            if !seen.insert(parent) {
                continue;
            }
            for child in db.tables.values() {
                for col in &child.columns {
                    if let Some(fk) = &col.foreign_key
                        && fk.target_table == parent
                        && matches!(fk.on_delete, FkAction::Cascade | FkAction::SetNull)
                    {
                        self.require(&child.name, Privilege::Write)?;
                        if fk.on_delete == FkAction::Cascade {
                            pending.push(&child.name);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn get(&self, q: &GetQuery) -> Result<(), HpqlError> {
        self.require(&q.table, Privilege::Read)?;
        if q.for_update {
            self.require(&q.table, Privilege::Write)?;
        }
        for join in &q.joins {
            if let Some(sub) = &join.subquery {
                self.get(sub)?;
            } else {
                self.require(&join.table, Privilege::Read)?;
            }
            self.expr(&q.table, &join.on)?;
        }
        for expr in q
            .filter
            .iter()
            .chain(&q.having)
            .chain(q.near.iter().map(|n| &n.query_vec))
        {
            self.expr(&q.table, expr)?;
        }
        self.order(&q.table, &q.order_by)?;
        self.items(&q.table, &q.select)
    }

    fn order(&self, table: &str, order: &[OrderItem]) -> Result<(), HpqlError> {
        for item in order {
            self.expr(table, &item.expr)?;
        }
        Ok(())
    }

    fn projection(&self, table: &str, items: &[SelectItem]) -> Result<(), HpqlError> {
        if !items.is_empty() {
            self.require(table, Privilege::Read)?;
        }
        self.items(table, items)
    }

    fn relation(&self, table: &str, name: &str) -> Result<&str, HpqlError> {
        let target = self
            .catalog
            .relation(self.db, table, name)
            .ok_or_else(|| HpqlError::PermissionDenied("unavailable relation".into()))?
            .target;
        self.require(target, Privilege::Read)?;
        Ok(target)
    }

    fn items(&self, table: &str, items: &[SelectItem]) -> Result<(), HpqlError> {
        for item in items {
            match item {
                SelectItem::Nested(n) => {
                    let child = self.relation(table, &n.relation)?;
                    if let Some(filter) = &n.filter {
                        self.expr(child, filter)?;
                    }
                    self.order(child, &n.order_by)?;
                    self.items(child, &n.items)?;
                }
                SelectItem::Expr { expr, .. } => self.expr(table, expr)?,
                SelectItem::Star | SelectItem::TableStar(_) => {}
            }
        }
        Ok(())
    }

    fn expr(&self, table: &str, expr: &Expr) -> Result<(), HpqlError> {
        match expr {
            Expr::InSubquery { expr, subquery, .. } => {
                self.expr(table, expr)?;
                self.get(subquery)?;
            }
            Expr::ScalarSubquery(q) | Expr::ExistsSubquery { subquery: q, .. } => self.get(q)?,
            Expr::Exists { relation, filter } => {
                let child = self.relation(table, relation)?;
                if let Some(filter) = filter {
                    self.expr(child, filter)?;
                }
            }
            Expr::Binary { left, right, .. } => {
                self.expr(table, left)?;
                self.expr(table, right)?;
            }
            Expr::Not(inner) | Expr::IsNull { expr: inner, .. } => self.expr(table, inner)?,
            Expr::Case {
                branches,
                else_expr,
            } => {
                for (condition, value) in branches {
                    self.expr(table, condition)?;
                    self.expr(table, value)?;
                }
                if let Some(value) = else_expr {
                    self.expr(table, value)?;
                }
            }
            Expr::InList { expr, list, .. } => {
                self.expr(table, expr)?;
                for item in list {
                    self.expr(table, item)?;
                }
            }
            Expr::FuncCall { args, .. } => {
                for arg in args {
                    self.expr(table, arg)?;
                }
            }
            Expr::Null
            | Expr::Bool(_)
            | Expr::Int(_)
            | Expr::Float(_)
            | Expr::Str(_)
            | Expr::VecLit(_)
            | Expr::Param(_)
            | Expr::Col(_) => {}
            _ => return Err(HpqlError::PermissionDenied("unsupported expression".into())),
        }
        Ok(())
    }
}
