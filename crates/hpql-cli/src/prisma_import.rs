#![forbid(unsafe_code)]

//! Translates Prisma `schema.prisma` files into valid, index-first HPQL DDL.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;

/// Summary statistics for a Prisma-to-HPQL schema translation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct PrismaImportReport {
    pub models: usize,
    pub enums: usize,
    pub indexes: usize,
    pub foreign_keys: usize,
    pub ddl: String,
}

#[derive(Debug, Clone)]
struct ParsedRelation {
    fk_field: String,
    target_model: String,
    target_field: String,
    on_delete: &'static str,
}

#[derive(Debug, Clone)]
struct ParsedField {
    name: String,
    raw_type: String,
    nullable: bool,
    is_list: bool,
    attrs: String,
}

#[derive(Debug, Clone)]
struct ParsedModel {
    name: String,
    fields: Vec<ParsedField>,
    relations: HashMap<String, ParsedRelation>,
    composite_ids: Vec<String>,
    indexes: Vec<(Vec<String>, bool)>,
}

/// Converts a Prisma `schema.prisma` source string into valid `.hpql` DDL.
#[must_use]
pub(crate) fn translate_prisma_schema(input: &str) -> PrismaImportReport {
    let mut enums: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut models: Vec<ParsedModel> = Vec::new();
    let mut lines = input.lines().peekable();

    while let Some(raw_line) = lines.next() {
        let line = strip_comment(raw_line).trim();
        if let Some(rest) = line.strip_prefix("enum ")
            && let Some(name) = rest.split_whitespace().next()
        {
            let mut variants = Vec::new();
            for inner in lines.by_ref() {
                let cleaned = strip_comment(inner).trim();
                if cleaned.starts_with('}') {
                    break;
                }
                if !cleaned.is_empty()
                    && !cleaned.starts_with("@@")
                    && let Some(v) = cleaned.split_whitespace().next()
                {
                    variants.push(v.to_owned());
                }
            }
            enums.insert(name.to_owned(), variants);
        } else if let Some(rest) = line.strip_prefix("model ")
            && let Some(name) = rest.split_whitespace().next()
        {
            models.push(parse_model_block(name, &mut lines));
        }
    }

    let model_names: std::collections::HashSet<&str> =
        models.iter().map(|m| m.name.as_str()).collect();
    let mut report = PrismaImportReport {
        models: models.len(),
        enums: enums.len(),
        indexes: 0,
        foreign_keys: 0,
        ddl: String::new(),
    };

    for model in &models {
        emit_model_ddl(model, &enums, &model_names, &mut report);
    }

    report
}

fn parse_model_block(
    name: &str,
    lines: &mut std::iter::Peekable<std::str::Lines<'_>>,
) -> ParsedModel {
    let mut fields = Vec::new();
    let mut relations = HashMap::new();
    let mut composite_ids = Vec::new();
    let mut indexes = Vec::new();

    for raw_line in lines.by_ref() {
        let line = strip_comment(raw_line).trim();
        if line.starts_with('}') {
            break;
        }
        if line.is_empty() {
            continue;
        }
        if line.starts_with("@@id(") {
            composite_ids = extract_bracket_idents(line);
            continue;
        }
        if line.starts_with("@@index(") {
            let cols = extract_bracket_idents(line);
            if !cols.is_empty() {
                indexes.push((cols, false));
            }
            continue;
        }
        if line.starts_with("@@unique(") {
            let cols = extract_bracket_idents(line);
            if !cols.is_empty() {
                indexes.push((cols, true));
            }
            continue;
        }
        if line.starts_with("@@") {
            continue;
        }

        let mut parts = line.split_whitespace();
        let Some(fname) = parts.next() else { continue };
        let Some(ftype) = parts.next() else { continue };
        let attrs = parts.collect::<Vec<_>>().join(" ");

        let is_list = ftype.ends_with("[]");
        let nullable = ftype.ends_with('?');
        let raw_type = ftype
            .trim_end_matches("[]")
            .trim_end_matches('?')
            .to_owned();

        if attrs.contains("@relation(")
            && attrs.contains("fields:")
            && attrs.contains("references:")
            && let Some(rel) = parse_relation_attr(&raw_type, &attrs)
        {
            relations.insert(rel.fk_field.clone(), rel);
        }

        fields.push(ParsedField {
            name: fname.to_owned(),
            raw_type,
            nullable,
            is_list,
            attrs,
        });
    }

    ParsedModel {
        name: name.to_owned(),
        fields,
        relations,
        composite_ids,
        indexes,
    }
}

fn is_valid_ident(ident: &str) -> bool {
    !ident.is_empty()
        && ident.len() <= 128
        && !ident
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '`' | '.' | ':' | ';'))
}

fn escape_hpql_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            other => out.push(other),
        }
    }
    out
}

fn emit_model_ddl(
    model: &ParsedModel,
    enums: &BTreeMap<String, Vec<String>>,
    model_names: &std::collections::HashSet<&str>,
    report: &mut PrismaImportReport,
) {
    if !is_valid_ident(&model.name) {
        return;
    }
    let _ = writeln!(report.ddl, "TABLE `{}` {{", model.name);
    let mut items = Vec::new();
    let mut has_pk = false;

    for field in &model.fields {
        // Skip virtual Prisma relation fields (model-typed navigation properties).
        if field.is_list || model_names.contains(field.raw_type.as_str()) {
            continue;
        }
        if !is_valid_ident(&field.name) {
            continue;
        }

        let hpql_type = map_prisma_type(field, enums);
        let null_suffix = if field.nullable { "?" } else { "" };
        let mut def = format!("  `{}` {hpql_type}{null_suffix}", field.name);

        let is_id = field.attrs.contains("@id");
        let is_unique = field.attrs.contains("@unique");
        let is_pk = is_id
            || (!has_pk
                && model
                    .composite_ids
                    .first()
                    .is_some_and(|c| c == &field.name));
        if is_pk {
            def.push_str(" PRIMARY KEY");
            has_pk = true;
        }
        if is_unique && !is_pk {
            def.push_str(" UNIQUE");
            report.indexes += 1;
        }
        if let Some(rel) = model.relations.get(&field.name)
            && is_valid_ident(&rel.target_model)
            && is_valid_ident(&rel.target_field)
        {
            let _ = write!(
                def,
                " REFERENCES `{}`(`{}`) ON DELETE {}",
                rel.target_model, rel.target_field, rel.on_delete
            );
            report.foreign_keys += 1;
        }
        items.push(def);
    }

    if !has_pk {
        items.insert(0, "  `_hpql_id` uuid7 PRIMARY KEY".to_owned());
    }

    if model.composite_ids.len() > 1 {
        let cols: Vec<String> = model
            .composite_ids
            .iter()
            .filter(|c| is_valid_ident(c))
            .map(|c| format!("`{c}`"))
            .collect();
        if cols.len() > 1 {
            items.push(format!("  UNIQUE `idx_pk_composite` ({})", cols.join(", ")));
            report.indexes += 1;
        }
    }

    for (idx_no, (cols, is_unique)) in model.indexes.iter().enumerate() {
        let clean_cols: Vec<String> = cols
            .iter()
            .map(|c| c.split('(').next().unwrap_or(c).trim().to_owned())
            .filter(|c| is_valid_ident(c))
            .map(|c| format!("`{c}`"))
            .collect();
        if clean_cols.is_empty() {
            continue;
        }
        let kw = if *is_unique { "UNIQUE" } else { "INDEX" };
        let idx_name = format!("idx_{}_{idx_no}", model.name.to_ascii_lowercase());
        items.push(format!("  {kw} `{idx_name}` ({})", clean_cols.join(", ")));
        report.indexes += 1;
    }

    report.ddl.push_str(&items.join(",\n"));
    report.ddl.push_str("\n};\n\n");
}

fn map_prisma_type(field: &ParsedField, enums: &BTreeMap<String, Vec<String>>) -> String {
    if let Some(variants) = enums.get(&field.raw_type) {
        let quoted: Vec<String> = variants
            .iter()
            .map(|v| format!("'{}'", escape_hpql_str(v)))
            .collect();
        return format!("enum({})", quoted.join(", "));
    }
    if field.attrs.contains("@db.Date") && !field.attrs.contains("@db.DateTime") {
        return "date".to_owned();
    }
    match field.raw_type.as_str() {
        "String" => {
            if field.attrs.contains("@default(uuid())") {
                "uuid".to_owned()
            } else {
                "str".to_owned()
            }
        }
        "Int" => "i32".to_owned(),
        "BigInt" => "i64".to_owned(),
        "Float" => "f64".to_owned(),
        "Decimal" => "decimal(18, 4)".to_owned(),
        "Boolean" => "bool".to_owned(),
        "DateTime" => "timestamp".to_owned(),
        "Json" => "json".to_owned(),
        "Bytes" => "bytes".to_owned(),
        _ => "str".to_owned(),
    }
}

fn parse_relation_attr(target_model: &str, attrs: &str) -> Option<ParsedRelation> {
    let fields_pos = attrs.find("fields:")?;
    let refs_pos = attrs.find("references:")?;
    let fk_fields = extract_bracket_idents(&attrs[fields_pos..]);
    let ref_fields = extract_bracket_idents(&attrs[refs_pos..]);
    let fk_field = fk_fields.into_iter().next()?;
    let target_field = ref_fields.into_iter().next()?;
    let on_delete = if attrs.contains("onDelete: Cascade") {
        "CASCADE"
    } else if attrs.contains("onDelete: SetNull") {
        "SET NULL"
    } else {
        "RESTRICT"
    };
    Some(ParsedRelation {
        fk_field,
        target_model: target_model.to_owned(),
        target_field,
        on_delete,
    })
}

fn extract_bracket_idents(s: &str) -> Vec<String> {
    let Some(start) = s.find('[') else {
        return Vec::new();
    };
    let rest = &s[start + 1..];
    let Some(end) = rest.find(']') else {
        return Vec::new();
    };
    rest[..end]
        .split(',')
        .map(|part| {
            let trimmed = part.trim();
            trimmed
                .split(['(', ':'])
                .next()
                .unwrap_or(trimmed)
                .trim()
                .to_owned()
        })
        .filter(|c| !c.is_empty())
        .collect()
}

fn strip_comment(line: &str) -> &str {
    line.split("//").next().unwrap_or(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn translates_prisma_schema_to_parseable_hpql() -> Result<(), hpql_core::HpqlError> {
        let prisma = r"
            enum Role {
              OWNER
              VIEWER
            }

            model User {
              id    String @id @default(uuid())
              email String @unique
              role  Role
              posts Post[]
            }

            model Post {
              id       String @id @default(uuid())
              authorId String
              author   User   @relation(fields: [authorId], references: [id], onDelete: Cascade)
              title    String

              @@index([authorId])
            }
        ";

        let report = translate_prisma_schema(prisma);
        assert_eq!(report.models, 2);
        assert_eq!(report.enums, 1);
        assert_eq!(report.foreign_keys, 1);

        let stmts = hpql_lang::parse_program(&report.ddl)?;
        assert_eq!(stmts.len(), 2);
        Ok(())
    }

    #[test]
    fn prisma_import_quotes_keywords_and_skips_unsafe_identifiers()
    -> Result<(), hpql_core::HpqlError> {
        let prisma = r"
            model Order {
              id     Int    @id
              select String
              group  String
            }
            model Bad`Name {
              id Int @id
            }
        ";
        let report = translate_prisma_schema(prisma);
        let stmts = hpql_lang::parse_program(&report.ddl)?;
        assert_eq!(stmts.len(), 1);
        Ok(())
    }
}
