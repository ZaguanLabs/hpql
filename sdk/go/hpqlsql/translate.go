package hpqlsql

import (
	"fmt"
	"regexp"
	"strings"
)

var (
	reSelect      = regexp.MustCompile(`(?is)^\s*SELECT\s+(DISTINCT\s+)?(.+?)\s+FROM\s+(.+?)\s*;?\s*$`)
	reInsert      = regexp.MustCompile(`(?is)^\s*INSERT\s+INTO\s+([` + "`" + `a-zA-Z0-9_]+)\s*\(([^)]+)\)\s*VALUES\s*\((.+)\)\s*;?\s*$`)
	reUpdate      = regexp.MustCompile(`(?is)^\s*UPDATE\s+([` + "`" + `a-zA-Z0-9_]+)\s+SET\s+(.+?)\s+WHERE\s+(.+?)\s*;?\s*$`)
	reDelete      = regexp.MustCompile(`(?is)^\s*DELETE\s+FROM\s+([` + "`" + `a-zA-Z0-9_]+)\s+WHERE\s+(.+?)\s*;?\s*$`)
	reCreateTable = regexp.MustCompile(`(?is)^\s*CREATE\s+TABLE\s+(IF\s+NOT\s+EXISTS\s+)?([` + "`" + `a-zA-Z0-9_]+)\s*\(`)
	reCreateIndex = regexp.MustCompile(`(?is)^\s*CREATE\s+(UNIQUE\s+)?INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?([` + "`" + `a-zA-Z0-9_]+)\s+ON\s+([` + "`" + `a-zA-Z0-9_]+)\s*\(([^)]+)\)\s*;?\s*$`)
	reInSubquery  = regexp.MustCompile(`(?is)\bIN\s*\(\s*SELECT\s+(.+?)\s+FROM\s+([^)]+)\)`)
	reInlineKey   = regexp.MustCompile(`(?is)^(?:UNIQUE\s+)?(?:KEY|INDEX)\s+([` + "`" + `a-zA-Z0-9_]+)\s*\(([^)]+)\)`)
)

// TranslateSQL converts Go `database/sql` and XORM SQL statements into native HPQL
// and rewrites `?` placeholders into `$p1, $p2, ...`.
// Native HPQL statements (`GET`, `PUT`, `TABLE`, `ALTER`, `CREATE DATABASE`, `SET`, etc.) pass through unchanged.
func TranslateSQL(query string) string {
	q := replacePlaceholders(strings.TrimSpace(query))
	q = translateInlineSubqueries(q)
	upper := strings.ToUpper(q)

	if strings.HasPrefix(upper, "SELECT ") {
		if m := reSelect.FindStringSubmatch(q); m != nil {
			distinct := strings.TrimSpace(m[1])
			cols := strings.TrimSpace(m[2])
			rest := strings.TrimSpace(m[3])
			if distinct != "" {
				return fmt.Sprintf("GET DISTINCT %s SELECT %s", rest, cols)
			}
			return fmt.Sprintf("GET %s SELECT %s", rest, cols)
		}
	}

	if strings.HasPrefix(upper, "INSERT ") {
		if m := reInsert.FindStringSubmatch(q); m != nil {
			tbl := m[1]
			cols := splitTopLevelCSV(m[2])
			vals := splitTopLevelCSV(m[3])
			if len(cols) == len(vals) {
				pairs := make([]string, len(cols))
				for i := range cols {
					pairs[i] = fmt.Sprintf("%s: %s", strings.TrimSpace(cols[i]), strings.TrimSpace(vals[i]))
				}
				return fmt.Sprintf("PUT %s { %s }", tbl, strings.Join(pairs, ", "))
			}
		}
	}

	if strings.HasPrefix(upper, "UPDATE ") {
		if m := reUpdate.FindStringSubmatch(q); m != nil {
			return fmt.Sprintf("UPDATE %s WHERE %s SET %s", m[1], strings.TrimSpace(m[3]), strings.TrimSpace(m[2]))
		}
	}

	if strings.HasPrefix(upper, "DELETE FROM ") {
		if m := reDelete.FindStringSubmatch(q); m != nil {
			return fmt.Sprintf("DELETE %s WHERE %s", m[1], strings.TrimSpace(m[2]))
		}
	}

	if strings.HasPrefix(upper, "CREATE TABLE ") {
		if translated, ok := translateCreateTable(q); ok {
			return translated
		}
	}

	if strings.HasPrefix(upper, "CREATE INDEX ") || strings.HasPrefix(upper, "CREATE UNIQUE INDEX ") {
		if m := reCreateIndex.FindStringSubmatch(q); m != nil {
			kw := "INDEX"
			if strings.TrimSpace(m[1]) != "" {
				kw = "UNIQUE"
			}
			return fmt.Sprintf("ALTER TABLE %s ADD %s %s (%s)", m[3], kw, m[2], strings.TrimSpace(m[4]))
		}
	}

	return q
}

func translateInlineSubqueries(q string) string {
	return reInSubquery.ReplaceAllStringFunc(q, func(match string) string {
		m := reInSubquery.FindStringSubmatch(match)
		if m == nil {
			return match
		}
		return fmt.Sprintf("IN (GET %s SELECT %s)", strings.TrimSpace(m[2]), strings.TrimSpace(m[1]))
	})
}

func extractBalancedBody(s string) (string, bool) {
	depth := 1
	inSingle := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\'':
			inSingle = !inSingle
		case '(':
			if !inSingle {
				depth++
			}
		case ')':
			if !inSingle {
				depth--
				if depth == 0 {
					return s[:i], true
				}
			}
		}
	}
	return "", false
}

func translateCreateTable(q string) (string, bool) {
	loc := reCreateTable.FindStringSubmatchIndex(q)
	if loc == nil {
		return "", false
	}
	ifNotExists := ""
	if loc[2] >= 0 {
		ifNotExists = strings.TrimSpace(q[loc[2]:loc[3]])
	}
	tbl := q[loc[4]:loc[5]]
	body, ok := extractBalancedBody(q[loc[1]:])
	if !ok {
		return "", false
	}

	rawItems := splitTopLevelCSV(body)
	var pkCols []string
	var hpqlItems []string
	var inlineIndexes []string
	type colSpec struct {
		name, ty string
		nullable bool
		autoInc  bool
		isPK     bool
		unique   bool
	}
	var cols []colSpec

	for _, raw := range rawItems {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		u := strings.ToUpper(item)
		if strings.HasPrefix(u, "PRIMARY KEY") {
			if start := strings.IndexByte(item, '('); start >= 0 {
				if end := strings.IndexByte(item[start+1:], ')'); end >= 0 {
					for _, c := range strings.Split(item[start+1:start+1+end], ",") {
						pkCols = append(pkCols, strings.Trim(strings.TrimSpace(c), "`"))
					}
				}
			}
			continue
		}
		if km := reInlineKey.FindStringSubmatch(item); km != nil {
			kw := "INDEX"
			if strings.HasPrefix(u, "UNIQUE") {
				kw = "UNIQUE"
			}
			inlineIndexes = append(inlineIndexes, fmt.Sprintf("%s %s (%s)", kw, km[1], strings.TrimSpace(km[2])))
			continue
		}
		if strings.HasPrefix(u, "KEY ") || strings.HasPrefix(u, "INDEX ") || strings.HasPrefix(u, "UNIQUE ") || strings.HasPrefix(u, "CONSTRAINT ") {
			continue
		}
		fields := strings.Fields(item)
		if len(fields) < 2 {
			continue
		}
		cname := strings.Trim(fields[0], "`")
		ctype := mapSQLType(fields[1])
		cols = append(cols, colSpec{
			name:     cname,
			ty:       ctype,
			nullable: !strings.Contains(u, "NOT NULL") && !strings.Contains(u, "PRIMARY KEY"),
			autoInc:  strings.Contains(u, "AUTO_INCREMENT") || strings.Contains(u, "AUTOINCREMENT"),
			isPK:     strings.Contains(u, "PRIMARY KEY"),
			unique:   strings.Contains(u, "UNIQUE"),
		})
	}

	for i := range cols {
		if len(pkCols) > 0 && cols[i].name == pkCols[0] {
			cols[i].isPK = true
			cols[i].nullable = false
		}
		nullMark := ""
		if cols[i].nullable {
			nullMark = "?"
		}
		line := fmt.Sprintf("`%s` %s%s", cols[i].name, cols[i].ty, nullMark)
		if cols[i].isPK {
			line += " PRIMARY KEY"
		}
		if cols[i].autoInc {
			line += " AUTO_INCREMENT"
		}
		if cols[i].unique && !cols[i].isPK {
			line += " UNIQUE"
		}
		hpqlItems = append(hpqlItems, line)
	}
	hpqlItems = append(hpqlItems, inlineIndexes...)

	prefix := "TABLE "
	if ifNotExists != "" {
		prefix = "TABLE IF NOT EXISTS "
	}
	return fmt.Sprintf("%s%s { %s }", prefix, tbl, strings.Join(hpqlItems, ", ")), true
}

func mapSQLType(raw string) string {
	low := strings.ToLower(raw)
	switch {
	case strings.HasPrefix(low, "tinyint(1)"), low == "bool", low == "boolean":
		return "bool"
	case strings.HasPrefix(low, "bigint"):
		return "i64"
	case strings.HasPrefix(low, "int"), strings.HasPrefix(low, "smallint"), strings.HasPrefix(low, "mediumint"), strings.HasPrefix(low, "tinyint"):
		return "i32"
	case strings.HasPrefix(low, "double"), strings.HasPrefix(low, "float"), strings.HasPrefix(low, "real"):
		return "f64"
	case strings.HasPrefix(low, "datetime"), strings.HasPrefix(low, "timestamp"):
		return "timestamp"
	case low == "date":
		return "date"
	case strings.Contains(low, "blob"), strings.HasPrefix(low, "varbinary"), strings.HasPrefix(low, "binary"):
		return "bytes"
	default:
		return "str"
	}
}

func replacePlaceholders(q string) string {
	var b strings.Builder
	b.Grow(len(q) + 16)
	inSingle := false
	idx := 1
	for i := 0; i < len(q); i++ {
		ch := q[i]
		if ch == '\'' {
			inSingle = !inSingle
			b.WriteByte(ch)
			continue
		}
		if !inSingle && ch == '?' {
			fmt.Fprintf(&b, "$p%d", idx)
			idx++
			continue
		}
		b.WriteByte(ch)
	}
	return b.String()
}

func splitTopLevelCSV(s string) []string {
	var parts []string
	depth := 0
	inSingle := false
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\'':
			inSingle = !inSingle
		case '(':
			if !inSingle {
				depth++
			}
		case ')':
			if !inSingle && depth > 0 {
				depth--
			}
		case ',':
			if !inSingle && depth == 0 {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	parts = append(parts, s[start:])
	return parts
}
