//! Check a complete statement against the live catalog before planning it.
//! Aliases and derived tables never replace the underlying privilege targets.

use hpql_core::{ColumnDef, FkAction, HpqlError};
use hpql_lang::ast::{
    AlterAction, ConflictAction, ConflictPolicy, Expr, GetQuery, OrderItem, SelectItem, Statement,
};

use crate::{Catalog, Engine, GrantRecord, Privilege, UserRecord};

/// Keep only the authenticated account and credential version on the connection.
/// Grants are read under the same schema lock as the operation they authorize.
pub(crate) struct Identity {
    key: String,
    username: String,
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
            username: user.username,
            password_hash: user.password_hash,
            native,
        }
    }

    pub(crate) fn username(&self) -> &str {
        &self.username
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

fn scope_covers(broad_db: &str, broad_tbl: &str, narrow_db: &str, narrow_tbl: &str) -> bool {
    (broad_db == "*" || broad_db == narrow_db) && (broad_tbl == "*" || broad_tbl == narrow_tbl)
}

impl UserRecord {
    /// Revokes `revoke` privileges at `(database, table)` and cascades downward
    /// across any narrower grants covered by wildcards (`*.*` or `db.*`).
    ///
    /// Fails closed instead of silently succeeding when nothing matched or when
    /// a broader wildcard grant still shadows the requested narrower scope.
    pub(crate) fn revoke_at_scope(
        &mut self,
        database: &str,
        table: &str,
        revoke: &[Privilege],
    ) -> Result<(), HpqlError> {
        let revoke_all = revoke.contains(&Privilege::All);
        let mut split_scopes: Vec<(String, String)> = Vec::new();
        let mut modified = false;

        self.grants.retain(|grant| {
            if !scope_covers(database, table, &grant.database, &grant.table) {
                return true;
            }
            if revoke_all || revoke.contains(&grant.privilege) {
                modified = true;
                return false;
            }
            if grant.privilege == Privilege::All {
                modified = true;
                split_scopes.push((grant.database.clone(), grant.table.clone()));
                return false;
            }
            true
        });

        for (db, tbl) in split_scopes {
            for privilege in [
                Privilege::Read,
                Privilege::Write,
                Privilege::Ddl,
                Privilege::Admin,
                Privilege::Metrics,
            ] {
                if revoke.contains(&privilege)
                    || (matches!(privilege, Privilege::Admin | Privilege::Metrics)
                        && (db != "*" || tbl != "*"))
                {
                    continue;
                }
                let grant = GrantRecord {
                    privilege,
                    database: db.clone(),
                    table: tbl.clone(),
                };
                if !self.grants.contains(&grant) {
                    self.grants.push(grant);
                }
            }
        }

        if modified {
            return Ok(());
        }

        // Reject attempts to revoke a narrower scope while a broader wildcard grant
        // still confers those privileges (never report false success).
        if let Some(broader) = self.grants.iter().find(|g| {
            scope_covers(&g.database, &g.table, database, table)
                && (revoke_all || g.privilege == Privilege::All || revoke.contains(&g.privilege))
        }) {
            return Err(HpqlError::PermissionDenied(format!(
                "cannot revoke narrower scope `{database}.{table}` while broader grant `{}.{}` is active; revoke at the broader scope instead",
                broader.database, broader.table
            )));
        }

        Err(HpqlError::Storage(format!(
            "no matching grant at scope `{database}.{table}` for user `{}@{}`",
            self.username, self.host
        )))
    }

    pub(crate) fn is_global_admin(&self) -> bool {
        self.grants.iter().any(|g| {
            g.database == "*"
                && g.table == "*"
                && matches!(g.privilege, Privilege::All | Privilege::Admin)
        })
    }

    pub(crate) fn allows_native_login(&self) -> bool {
        self.mysql_native_hash.is_some() && !self.is_global_admin()
    }

    fn grant_confers_catalog_visibility(grant: &GrantRecord) -> bool {
        match grant.privilege {
            Privilege::All | Privilege::Read | Privilege::Write | Privilege::Ddl => true,
            Privilege::Admin => grant.database == "*" && grant.table == "*",
            Privilege::Metrics => false,
        }
    }

    pub(crate) fn sees_database(&self, db: &str) -> bool {
        self.grants.iter().any(|g| {
            Self::grant_confers_catalog_visibility(g) && (g.database == "*" || g.database == db)
        })
    }

    pub(crate) fn sees_table(&self, db: &str, table: &str) -> bool {
        self.grants.iter().any(|g| {
            Self::grant_confers_catalog_visibility(g)
                && (g.database == "*" || g.database == db)
                && (g.table == "*" || g.table == table)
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

    #[allow(clippy::too_many_lines)]
    pub(crate) fn check(&self, stmt: &Statement) -> Result<(), HpqlError> {
        use Privilege::{Ddl, Read};
        if self
            .user
            .grants
            .iter()
            .any(|g| g.database == "*" && g.table == "*" && g.privilege == Privilege::All)
        {
            return Ok(());
        }
        match stmt {
            Statement::Search { table, .. }
            | Statement::Traverse { table, .. }
            | Statement::Changes { table, .. } => self.require(table, Read),
            Statement::History { table, .. } => {
                self.require(table, Read)?;
                self.require(table, Ddl)
            }
            Statement::Track { table, .. } => self.require(table, Ddl),
            Statement::Get(q) | Statement::Analyze(q) => self.get(q),
            Statement::Put(q) => self.put(q),
            Statement::Update(q) => self.update(q),
            Statement::Delete(q) => self.delete(q),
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
                    match action {
                        AlterAction::AddColumn(col) => {
                            self.foreign_key(table, col)?;
                        }
                        AlterAction::AddForeignKey { fk, .. } if fk.target_table != *table => {
                            self.require(&fk.target_table, Privilege::Read)?;
                        }
                        AlterAction::RenameTable(new_name) => {
                            self.require(new_name, Ddl)?;
                        }
                        _ => {}
                    }
                }
                Ok(())
            }
            Statement::DropTable { name, .. } => self.require(name, Ddl),
            Statement::CreateTrigger { trigger, .. } => self.create_trigger(trigger),
            Statement::DropTrigger { name, .. } => self.drop_trigger(name),
            Statement::Explain(inner) => self.check(inner),
            Statement::UseDatabase { name } => Engine::authorize_db_access(self.user, name),
            Statement::ShowColumns { table }
            | Statement::ShowIndexes { table }
            | Statement::ShowCreateTable { table } => {
                if self.user.sees_table(self.db, table) {
                    Ok(())
                } else {
                    self.require(table, Read)
                }
            }
            Statement::ShowTriggers { table } => match table {
                Some(t) => {
                    if self.user.sees_table(self.db, t) {
                        Ok(())
                    } else {
                        self.require(t, Read)
                    }
                }
                None => Engine::authorize_db_access(self.user, self.db),
            },
            Statement::ShowTables => Engine::authorize_db_access(self.user, self.db),
            Statement::ShowDatabases
            | Statement::Begin
            | Statement::Commit
            | Statement::Rollback
            | Statement::Savepoint { .. }
            | Statement::ReleaseSavepoint { .. }
            | Statement::RollbackToSavepoint { .. } => Ok(()),
            Statement::SetOption { value, .. } => self.expr("", value),
            Statement::ShowGrants { target } => match target {
                None => Ok(()),
                Some((u, h)) if u == &self.user.username && h == &self.user.host => Ok(()),
                Some(_) => Engine::authorize_table_privilege(self.user, "*", "*", Privilege::Admin),
            },
            Statement::AlterUser { username, host, .. } => {
                if username == &self.user.username && host == &self.user.host {
                    Ok(())
                } else {
                    Engine::authorize_table_privilege(self.user, "*", "*", Privilege::Admin)
                }
            }
            Statement::CreateDatabase { .. }
            | Statement::DropDatabase { .. }
            | Statement::CreateUser { .. }
            | Statement::DropUser { .. }
            | Statement::Grant { .. }
            | Statement::Revoke { .. }
            | Statement::ShowUsers => {
                Engine::authorize_table_privilege(self.user, "*", "*", Privilege::Admin)
            }
            _ => Err(HpqlError::PermissionDenied("unsupported statement".into())),
        }
    }

    fn drop_trigger(&self, name: &str) -> Result<(), HpqlError> {
        if let Some(tbl) = self.catalog.databases.get(self.db).and_then(|db| {
            db.tables
                .values()
                .find(|t| t.triggers.iter().any(|tr| tr.name == *name))
        }) && self.user.sees_table(self.db, &tbl.name)
        {
            return self.require(&tbl.name, Privilege::Ddl);
        }
        self.require("*", Privilege::Ddl)
    }

    fn create_trigger(&self, trigger: &hpql_core::TriggerDef) -> Result<(), HpqlError> {
        self.require(&trigger.table, Privilege::Ddl)?;
        if let Some(when_sql) = &trigger.when_expr {
            let expr = hpql_lang::parse_expr(when_sql)?;
            self.expr(&trigger.table, &expr)?;
        }
        for body_sql in &trigger.body_statements {
            let body_stmt = hpql_lang::parse_statement(body_sql)?;
            self.check(&body_stmt)?;
        }
        Ok(())
    }

    fn authorize_cte_list(
        &self,
        with_recursive: bool,
        cte_defs: &[hpql_lang::ast::CteDef],
        ctes: &mut std::collections::HashSet<String>,
    ) -> Result<(), HpqlError> {
        for cte in cte_defs {
            let recursive_self =
                (with_recursive && !cte.query.set_ops.is_empty()).then_some(cte.name.as_str());
            self.get_with_ctes_inner(&cte.query, ctes, recursive_self)?;
            ctes.insert(cte.name.clone());
        }
        Ok(())
    }

    fn authorize_dml_ctes(
        &self,
        with_recursive: bool,
        cte_defs: &[hpql_lang::ast::CteDef],
    ) -> Result<std::collections::HashSet<String>, HpqlError> {
        let mut ctes = std::collections::HashSet::new();
        self.authorize_cte_list(with_recursive, cte_defs, &mut ctes)?;
        Ok(ctes)
    }

    fn put(&self, q: &hpql_lang::ast::PutQuery) -> Result<(), HpqlError> {
        let mut ctes = self.authorize_dml_ctes(q.with_recursive, &q.ctes)?;
        self.require(&q.table, Privilege::Write)?;
        if let Some((_, source)) = &q.source {
            self.get_with_ctes(source, &mut ctes)?;
        }
        for (_, expr) in q.rows.iter().flatten() {
            self.expr_with_ctes(&q.table, expr, &mut ctes)?;
        }
        if let Some(conflict) = &q.on_conflict {
            if let Some(tw) = &conflict.target_where {
                if expr_reads_columns(tw) {
                    self.require(&q.table, Privilege::Read)?;
                }
                self.expr_with_ctes(&q.table, tw, &mut ctes)?;
            }
            if let ConflictAction::Update(assignments) = &conflict.action {
                if assignments.iter().any(|(_, e)| expr_reads_columns(e))
                    || conflict.filter.as_ref().is_some_and(expr_reads_columns)
                {
                    self.require(&q.table, Privilege::Read)?;
                }
                for (_, expr) in assignments {
                    self.expr_with_ctes(&q.table, expr, &mut ctes)?;
                }
                if let Some(filter) = &conflict.filter {
                    self.expr_with_ctes(&q.table, filter, &mut ctes)?;
                }
                self.update_cascade_targets(&q.table, assignments)?;
            } else if matches!(conflict.action, ConflictAction::Replace) {
                self.cascade_targets(&q.table)?;
            }
        }
        if q.conflict_policy == Some(ConflictPolicy::Replace) {
            self.cascade_targets(&q.table)?;
        }
        self.projection_with_ctes(&q.table, &q.returning, &mut ctes)
    }

    fn update(&self, q: &hpql_lang::ast::UpdateQuery) -> Result<(), HpqlError> {
        let mut ctes = self.authorize_dml_ctes(q.with_recursive, &q.ctes)?;
        self.require(&q.table, Privilege::Write)?;
        if expr_reads_columns(&q.filter) || q.assignments.iter().any(|(_, e)| expr_reads_columns(e))
        {
            self.require(&q.table, Privilege::Read)?;
        }
        self.expr_with_ctes(&q.table, &q.filter, &mut ctes)?;
        for (_, expr) in &q.assignments {
            self.expr_with_ctes(&q.table, expr, &mut ctes)?;
        }
        self.projection_with_ctes(&q.table, &q.returning, &mut ctes)?;
        self.update_cascade_targets(&q.table, &q.assignments)?;
        if q.conflict_policy == Some(ConflictPolicy::Replace) {
            self.cascade_targets(&q.table)?;
        }
        Ok(())
    }

    fn update_cascade_targets(
        &self,
        table: &str,
        assignments: &[(String, Expr)],
    ) -> Result<(), HpqlError> {
        if self.require("*", Privilege::Write).is_ok() {
            return Ok(());
        }
        let Some(db) = self.catalog.databases.get(self.db) else {
            return Ok(());
        };
        let mut pending: Vec<(&str, &str)> = assignments
            .iter()
            .map(|(c, _)| (table, c.as_str()))
            .collect();
        let mut seen = std::collections::HashSet::new();
        while let Some((parent, parent_col)) = pending.pop() {
            if !seen.insert((parent, parent_col)) {
                continue;
            }
            for child in db.tables.values() {
                for col in &child.columns {
                    if let Some(fk) = &col.foreign_key
                        && fk.target_table == parent
                        && fk.target_column == parent_col
                        && matches!(fk.on_update, FkAction::Cascade | FkAction::SetNull)
                    {
                        if let Err(err) = self.require(&child.name, Privilege::Write) {
                            if self.user.sees_table(self.db, &child.name) {
                                return Err(err);
                            }
                            return Err(HpqlError::PermissionDenied(
                                "insufficient privilege for foreign key cascade target".into(),
                            ));
                        }
                        pending.push((&child.name, &col.name));
                    }
                }
            }
        }
        Ok(())
    }

    fn delete(&self, q: &hpql_lang::ast::DeleteQuery) -> Result<(), HpqlError> {
        let mut ctes = self.authorize_dml_ctes(q.with_recursive, &q.ctes)?;
        self.require(&q.table, Privilege::Write)?;
        if expr_reads_columns(&q.filter) {
            self.require(&q.table, Privilege::Read)?;
        }
        self.expr_with_ctes(&q.table, &q.filter, &mut ctes)?;
        self.projection_with_ctes(&q.table, &q.returning, &mut ctes)?;
        self.cascade_targets(&q.table)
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
                        if let Err(err) = self.require(&child.name, Privilege::Write) {
                            if self.user.sees_table(self.db, &child.name) {
                                return Err(err);
                            }
                            return Err(HpqlError::PermissionDenied(
                                "insufficient privilege for foreign key cascade target".into(),
                            ));
                        }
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
        let mut ctes = std::collections::HashSet::new();
        self.get_with_ctes(q, &mut ctes)
    }

    fn authorize_virtual_system_table(&self, table: &str) -> Result<(), HpqlError> {
        if crate::exec::sys_tables::requires_admin_privilege(table) {
            if Engine::authorize_table_privilege(self.user, "*", "*", Privilege::Admin).is_ok() {
                return Ok(());
            }
            return Err(HpqlError::PermissionDenied(format!(
                "user `{}@{}` lacks Admin privilege for virtual table `{table}`",
                self.user.username, self.user.host
            )));
        }
        if crate::exec::sys_tables::requires_metrics_privilege(table) {
            if Engine::authorize_table_privilege(self.user, "*", "*", Privilege::Metrics).is_ok()
                || Engine::authorize_table_privilege(self.user, "*", "*", Privilege::Admin).is_ok()
            {
                return Ok(());
            }
            return Err(HpqlError::PermissionDenied(format!(
                "user `{}@{}` lacks Metrics or Admin privilege for virtual table `{table}`",
                self.user.username, self.user.host
            )));
        }
        if crate::exec::sys_tables::is_catalog_scoped(table) {
            return Engine::authorize_db_access(self.user, self.db);
        }
        if crate::exec::sys_tables::is_session_scoped(table) {
            return Ok(());
        }
        Err(HpqlError::PermissionDenied(format!(
            "user `{}@{}` lacks privilege for virtual table `{table}`",
            self.user.username, self.user.host
        )))
    }

    fn get_with_ctes(
        &self,
        q: &GetQuery,
        ctes: &mut std::collections::HashSet<String>,
    ) -> Result<(), HpqlError> {
        self.get_with_ctes_inner(q, ctes, None)
    }

    fn get_with_ctes_inner(
        &self,
        q: &GetQuery,
        ctes: &mut std::collections::HashSet<String>,
        recursive_self: Option<&str>,
    ) -> Result<(), HpqlError> {
        let saved_ctes = if q.ctes.is_empty() {
            None
        } else {
            let prev = ctes.clone();
            self.authorize_cte_list(q.with_recursive, &q.ctes, ctes)?;
            Some(prev)
        };
        let res = (|| {
            if let Some(source) = &q.derived {
                self.get_with_ctes(&source.query, ctes)?;
            } else if let Some(tf) = &q.table_func {
                if tf.name.eq_ignore_ascii_case("fts_match") {
                    match tf.args.first() {
                        Some(Expr::Str(tbl_name)) => self.require(tbl_name, Privilege::Read)?,
                        _ => self.require("*", Privilege::Read)?,
                    }
                }
                for arg in &tf.args {
                    self.expr_with_ctes(&q.table, arg, ctes)?;
                }
            } else if !ctes.contains(&q.table) {
                if crate::exec::sys_tables::is_virtual_system_table(&q.table) {
                    if q.for_update {
                        return Err(HpqlError::PermissionDenied(format!(
                            "virtual system table `{}` is read-only",
                            q.table
                        )));
                    }
                    self.authorize_virtual_system_table(&q.table)?;
                } else {
                    self.require(&q.table, Privilege::Read)?;
                    if q.for_update {
                        self.require(&q.table, Privilege::Write)?;
                    }
                }
            }
            for join in &q.joins {
                if let Some(sub) = &join.subquery {
                    self.get_with_ctes(sub, ctes)?;
                } else if let Some(tf) = &join.table_func {
                    if tf.name.eq_ignore_ascii_case("fts_match") {
                        match tf.args.first() {
                            Some(Expr::Str(tbl_name)) => self.require(tbl_name, Privilege::Read)?,
                            _ => self.require("*", Privilege::Read)?,
                        }
                    }
                    for arg in &tf.args {
                        self.expr_with_ctes(&q.table, arg, ctes)?;
                    }
                } else if !ctes.contains(&join.table) {
                    if crate::exec::sys_tables::is_virtual_system_table(&join.table) {
                        self.authorize_virtual_system_table(&join.table)?;
                    } else {
                        self.require(&join.table, Privilege::Read)?;
                    }
                }
                self.expr_with_ctes(&q.table, &join.on, ctes)?;
            }
            for expr in q
                .filter
                .iter()
                .chain(&q.having)
                .chain(&q.group_by)
                .chain(q.near.iter().map(|n| &n.query_vec))
                .chain(&q.limit_expr)
                .chain(&q.offset_expr)
                .chain(&q.set_limit_expr)
                .chain(&q.set_offset_expr)
            {
                self.expr_with_ctes(&q.table, expr, ctes)?;
            }
            self.order_with_ctes(&q.table, &q.order_by, ctes)?;
            self.items_with_ctes(&q.table, &q.select, ctes)?;
            self.order_with_ctes(&q.table, &q.set_order_by, ctes)?;
            if !q.set_ops.is_empty() {
                let inserted_self = recursive_self.is_some_and(|name| ctes.insert(name.to_owned()));
                let branch_res = (|| {
                    for branch in &q.set_ops {
                        self.get_with_ctes(&branch.query, ctes)?;
                    }
                    Ok(())
                })();
                if inserted_self && let Some(name) = recursive_self {
                    ctes.remove(name);
                }
                branch_res?;
            }
            Ok(())
        })();
        if let Some(prev) = saved_ctes {
            *ctes = prev;
        }
        res
    }

    fn order_with_ctes(
        &self,
        table: &str,
        order: &[OrderItem],
        ctes: &mut std::collections::HashSet<String>,
    ) -> Result<(), HpqlError> {
        for item in order {
            self.expr_with_ctes(table, &item.expr, ctes)?;
        }
        Ok(())
    }

    fn projection_with_ctes(
        &self,
        table: &str,
        items: &[SelectItem],
        ctes: &mut std::collections::HashSet<String>,
    ) -> Result<(), HpqlError> {
        if !items.is_empty() {
            self.require(table, Privilege::Read)?;
        }
        self.items_with_ctes(table, items, ctes)
    }

    fn relation(&self, table: &str, name: &str) -> Result<&str, HpqlError> {
        let target = self
            .catalog
            .relation(self.db, table, name)
            .ok_or_else(|| HpqlError::PermissionDenied("unavailable relation".into()))?
            .target;
        if let Err(err) = self.require(target, Privilege::Read) {
            if self.user.sees_table(self.db, target) {
                return Err(err);
            }
            return Err(HpqlError::PermissionDenied("unavailable relation".into()));
        }
        Ok(target)
    }

    fn items_with_ctes(
        &self,
        table: &str,
        items: &[SelectItem],
        ctes: &mut std::collections::HashSet<String>,
    ) -> Result<(), HpqlError> {
        for item in items {
            match item {
                SelectItem::Nested(n) => {
                    let child = self.relation(table, &n.relation)?;
                    if let Some(filter) = &n.filter {
                        self.expr_with_ctes(child, filter, ctes)?;
                    }
                    self.order_with_ctes(child, &n.order_by, ctes)?;
                    self.items_with_ctes(child, &n.items, ctes)?;
                }
                SelectItem::Expr { expr, .. } => self.expr_with_ctes(table, expr, ctes)?,
                SelectItem::Star | SelectItem::TableStar(_) => {}
            }
        }
        Ok(())
    }

    pub(crate) fn expr(&self, table: &str, expr: &Expr) -> Result<(), HpqlError> {
        let mut ctes = std::collections::HashSet::new();
        self.expr_with_ctes(table, expr, &mut ctes)
    }

    fn expr_with_ctes(
        &self,
        table: &str,
        expr: &Expr,
        ctes: &mut std::collections::HashSet<String>,
    ) -> Result<(), HpqlError> {
        match expr {
            Expr::InSubquery { expr, subquery, .. } => {
                self.expr_with_ctes(table, expr, ctes)?;
                self.get_with_ctes(subquery, ctes)?;
            }
            Expr::TupleCmpSubquery { lhs, subquery, .. }
            | Expr::TupleInSubquery { lhs, subquery, .. } => {
                for e in lhs {
                    self.expr_with_ctes(table, e, ctes)?;
                }
                self.get_with_ctes(subquery, ctes)?;
            }
            Expr::ScalarSubquery(q) | Expr::ExistsSubquery { subquery: q, .. } => {
                self.get_with_ctes(q, ctes)?;
            }
            Expr::Exists { relation, filter } => {
                let child = self.relation(table, relation)?;
                if let Some(filter) = filter {
                    self.expr_with_ctes(child, filter, ctes)?;
                }
            }
            Expr::Binary { left, right, .. } => {
                self.expr_with_ctes(table, left, ctes)?;
                self.expr_with_ctes(table, right, ctes)?;
            }
            Expr::Window { func, over } => {
                self.expr_with_ctes(table, func, ctes)?;
                for e in &over.partition_by {
                    self.expr_with_ctes(table, e, ctes)?;
                }
                self.order_with_ctes(table, &over.order_by, ctes)?;
            }
            Expr::Not(inner)
            | Expr::IsNull { expr: inner, .. }
            | Expr::Collate { expr: inner, .. } => {
                self.expr_with_ctes(table, inner, ctes)?;
            }
            Expr::Case {
                subject,
                branches,
                else_expr,
            } => {
                if let Some(s) = subject {
                    self.expr_with_ctes(table, s, ctes)?;
                }
                for (condition, value) in branches {
                    self.expr_with_ctes(table, condition, ctes)?;
                    self.expr_with_ctes(table, value, ctes)?;
                }
                if let Some(value) = else_expr {
                    self.expr_with_ctes(table, value, ctes)?;
                }
            }
            Expr::InList { expr, list, .. } => {
                self.expr_with_ctes(table, expr, ctes)?;
                for item in list {
                    self.expr_with_ctes(table, item, ctes)?;
                }
            }
            Expr::GroupConcat(group) => {
                for expr in group.expressions() {
                    self.expr_with_ctes(table, expr, ctes)?;
                }
            }
            Expr::OrderedAgg(oa) => {
                for expr in oa.expressions() {
                    self.expr_with_ctes(table, expr, ctes)?;
                }
            }
            Expr::FilteredAgg { agg, filter } => {
                self.expr_with_ctes(table, agg, ctes)?;
                self.expr_with_ctes(table, filter, ctes)?;
            }
            Expr::FuncCall { args, .. } => {
                for arg in args {
                    self.expr_with_ctes(table, arg, ctes)?;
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

fn expr_reads_columns(expr: &Expr) -> bool {
    match expr {
        Expr::Null
        | Expr::Bool(_)
        | Expr::Int(_)
        | Expr::Float(_)
        | Expr::Str(_)
        | Expr::VecLit(_)
        | Expr::Param(_) => false,
        Expr::Binary { left, right, .. } => expr_reads_columns(left) || expr_reads_columns(right),
        Expr::Not(inner) | Expr::IsNull { expr: inner, .. } | Expr::Collate { expr: inner, .. } => {
            expr_reads_columns(inner)
        }
        Expr::InList { expr, list, .. } => {
            expr_reads_columns(expr) || list.iter().any(expr_reads_columns)
        }
        Expr::Case {
            subject,
            branches,
            else_expr,
        } => {
            subject.as_deref().is_some_and(expr_reads_columns)
                || branches
                    .iter()
                    .any(|(c, v)| expr_reads_columns(c) || expr_reads_columns(v))
                || else_expr.as_deref().is_some_and(expr_reads_columns)
        }
        Expr::Window { func, over } => {
            expr_reads_columns(func)
                || over.partition_by.iter().any(expr_reads_columns)
                || over.order_by.iter().any(|o| expr_reads_columns(&o.expr))
        }
        Expr::GroupConcat(group) => group.expressions().any(expr_reads_columns),
        Expr::OrderedAgg(oa) => oa.expressions().any(expr_reads_columns),
        Expr::FilteredAgg { agg, filter } => expr_reads_columns(agg) || expr_reads_columns(filter),
        Expr::FuncCall { args, .. } => args.iter().any(expr_reads_columns),
        // `Col`, subqueries (`ScalarSubquery`, `ExistsSubquery`, `InSubquery`, `Exists`),
        // and any future expression variant fail closed as reading table columns.
        _ => true,
    }
}
