package hpqlsql

import (
	"fmt"
	"regexp"
	"strings"
)

var (
	reInsert      = regexp.MustCompile(`(?is)^\s*INSERT\s+INTO\s+([` + "`" + `a-zA-Z0-9_]+)\s*\(([^)]+)\)\s*VALUES\s*\((.+)\)\s*;?\s*$`)
	reUpdate      = regexp.MustCompile(`(?is)^\s*UPDATE\s+([` + "`" + `a-zA-Z0-9_]+)\s+SET\s+(.+?)\s+WHERE\s+(.+?)\s*;?\s*$`)
	reDelete      = regexp.MustCompile(`(?is)^\s*DELETE\s+FROM\s+([` + "`" + `a-zA-Z0-9_]+)\s+WHERE\s+(.+?)\s*;?\s*$`)
	reCreateTable = regexp.MustCompile(`(?is)^\s*CREATE\s+TABLE\s+(IF\s+NOT\s+EXISTS\s+)?([` + "`" + `a-zA-Z0-9_]+)\s*\(`)
	reCreateIndex = regexp.MustCompile(`(?is)^\s*CREATE\s+(UNIQUE\s+)?INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?([` + "`" + `a-zA-Z0-9_]+)\s+ON\s+([` + "`" + `a-zA-Z0-9_]+)\s*\(([^)]+)\)\s*;?\s*$`)
	reDropIndex   = regexp.MustCompile(`(?is)^\s*DROP\s+INDEX\s+([` + "`" + `a-zA-Z0-9_]+)\s+ON\s+([` + "`" + `a-zA-Z0-9_]+)\s*;?\s*$`)
	reInlineKey   = regexp.MustCompile(`(?is)^(?:UNIQUE\s+)?(?:KEY|INDEX)\s+([` + "`" + `a-zA-Z0-9_]+)\s*\(([^)]+)\)`)
)

// TranslateSQL converts Go `database/sql` and XORM SQL statements into native HPQL
// and rewrites `?` placeholders into `$p1, $p2, ...`.
// Native HPQL statements (`GET`, `PUT`, `TABLE`, `ALTER`, `CREATE DATABASE`, `SET`, etc.) pass through unchanged.
func TranslateSQL(query string) string {
	trimmed := strings.TrimSpace(query)
	q := replacePlaceholders(trimmed)
	q = translateInlineSubqueries(q)
	upper := strings.ToUpper(q)

	if strings.HasPrefix(upper, "SELECT ") {
		if hpql, ok := translateSelect(q); ok {
			return hpql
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

	if strings.HasPrefix(upper, "DROP INDEX ") {
		if m := reDropIndex.FindStringSubmatch(q); m != nil {
			return fmt.Sprintf("ALTER TABLE %s DROP INDEX %s", m[2], m[1])
		}
	}

	return q
}

func translateSelect(q string) (string, bool) {
	body := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(q), ";"))
	if len(body) < 7 || !strings.EqualFold(body[:7], "SELECT ") {
		return "", false
	}
	afterSelect := strings.TrimSpace(body[6:])
	distinct := false
	if len(afterSelect) >= 9 && strings.EqualFold(afterSelect[:9], "DISTINCT ") {
		distinct = true
		afterSelect = strings.TrimSpace(afterSelect[9:])
	}
	fromPos := findTopLevelKW(afterSelect, "FROM")
	if fromPos < 0 {
		return "", false
	}
	cols := normalizeSelectCols(strings.TrimSpace(afterSelect[:fromPos]))
	rest := normalizeFromRest(strings.TrimSpace(afterSelect[fromPos+4:]))
	if distinct {
		return fmt.Sprintf("GET DISTINCT %s SELECT %s", rest, cols), true
	}
	return fmt.Sprintf("GET %s SELECT %s", rest, cols), true
}

func normalizeSelectCols(cols string) string {
	return replaceCaseInsensitive(cols, "COUNT(1)", "COUNT(*)")
}

func normalizeFromRest(rest string) string {
	s := replaceCaseInsensitive(rest, "LEFT OUTER JOIN", "LEFT JOIN")
	s = rewriteImplicitCommaJoin(s)
	s = rewriteMySQLLimitComma(s)
	return s
}

func rewriteImplicitCommaJoin(rest string) string {
	stop := len(rest)
	for _, kw := range []string{"WHERE", "ORDER", "GROUP", "LIMIT", "INNER", "LEFT", "JOIN"} {
		if pos := findTopLevelKW(rest, kw); pos >= 0 && pos < stop {
			stop = pos
		}
	}
	fromPart := strings.TrimSpace(rest[:stop])
	if !strings.Contains(fromPart, ",") {
		return rest
	}
	rawTables := splitTopLevelCSV(fromPart)
	tables := make([]string, 0, len(rawTables))
	for _, t := range rawTables {
		if tt := strings.TrimSpace(t); tt != "" {
			tables = append(tables, tt)
		}
	}
	if len(tables) < 2 {
		return rest
	}
	var b strings.Builder
	b.WriteString(tables[0])
	for _, t := range tables[1:] {
		b.WriteString(" INNER JOIN ")
		b.WriteString(t)
		b.WriteString(" ON true")
	}
	if tail := strings.TrimSpace(rest[stop:]); tail != "" {
		b.WriteByte(' ')
		b.WriteString(tail)
	}
	return b.String()
}

func rewriteMySQLLimitComma(s string) string {
	pos := findTopLevelKW(s, "LIMIT")
	if pos < 0 {
		return s
	}
	before := s[:pos]
	after := strings.TrimSpace(s[pos+5:])
	tailSplit := len(after)
	if f := findTopLevelKW(after, "FOR"); f >= 0 {
		tailSplit = f
	}
	limitPart := strings.TrimSpace(after[:tailSplit])
	trailing := strings.TrimSpace(after[tailSplit:])
	idx := strings.IndexByte(limitPart, ',')
	if idx < 0 {
		return s
	}
	offsetExpr := strings.TrimSpace(limitPart[:idx])
	countExpr := strings.TrimSpace(limitPart[idx+1:])
	out := fmt.Sprintf("%sLIMIT %s OFFSET %s", before, countExpr, offsetExpr)
	if trailing != "" {
		out += " " + trailing
	}
	return out
}

// Recursively rewrites parenthesized `(SELECT ... FROM ...)` subqueries anywhere in `q`
// (`IN (SELECT ...)`, `!= (SELECT COUNT(*) ...)`, `EXISTS (SELECT ...)`, `JOIN (SELECT ...)`)
// into `(GET ... SELECT ...)`.
func translateInlineSubqueries(q string) string {
	current := q
	inSingle := false
	for i := 0; i < len(current); i++ {
		ch := current[i]
		if inSingle {
			if ch == '\\' {
				i++
				continue
			}
			if ch == '\'' {
				inSingle = false
			}
			continue
		}
		if ch == '\'' {
			inSingle = true
			continue
		}
		if ch == '(' {
			if inner, afterClose, ok := extractBalancedParens(current[i+1:]); ok {
				innerTrim := strings.TrimSpace(inner)
				if len(innerTrim) >= 7 && strings.EqualFold(innerTrim[:7], "SELECT ") {
					recursed := translateInlineSubqueries(innerTrim)
					if subHPQL, ok := translateSelect(recursed); ok {
						prefix := current[:i]
						current = prefix + "(" + subHPQL + ")" + afterClose
						i = len(prefix) + 1 + len(subHPQL)
					}
				}
			}
		}
	}
	return current
}

func extractBalancedParens(s string) (string, string, bool) {
	depth := 1
	inSingle := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inSingle {
			if ch == '\\' {
				i++
				continue
			}
			if ch == '\'' {
				inSingle = false
			}
			continue
		}
		switch ch {
		case '\'':
			inSingle = true
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return s[:i], s[i+1:], true
			}
		}
	}
	return "", "", false
}

func findTopLevelKW(s, kw string) int {
	upper := strings.ToUpper(s)
	kwUpper := strings.ToUpper(kw)
	kwLen := len(kwUpper)
	depth := 0
	inSingle := false
	inBacktick := false
	for i := 0; i+kwLen <= len(upper); i++ {
		ch := s[i]
		if inSingle {
			if ch == '\\' {
				i++
				continue
			}
			if ch == '\'' {
				inSingle = false
			}
			continue
		}
		if inBacktick {
			if ch == '`' {
				inBacktick = false
			}
			continue
		}
		switch ch {
		case '\'':
			inSingle = true
		case '`':
			inBacktick = true
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		default:
			if depth == 0 && upper[i:i+kwLen] == kwUpper {
				beforeOK := i == 0 || !isIdentByte(s[i-1])
				afterOK := i+kwLen == len(s) || !isIdentByte(s[i+kwLen])
				if beforeOK && afterOK {
					return i
				}
			}
		}
	}
	return -1
}

func isIdentByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func replaceCaseInsensitive(haystack, needle, replacement string) string {
	hUpper := strings.ToUpper(haystack)
	nUpper := strings.ToUpper(needle)
	var b strings.Builder
	b.Grow(len(haystack))
	cursor := 0
	for {
		idx := strings.Index(hUpper[cursor:], nUpper)
		if idx < 0 {
			b.WriteString(haystack[cursor:])
			return b.String()
		}
		abs := cursor + idx
		b.WriteString(haystack[cursor:abs])
		b.WriteString(replacement)
		cursor = abs + len(needle)
	}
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
	body, _, ok := extractBalancedParens(q[loc[1]:])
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
	inBacktick := false
	idx := 1
	for i := 0; i < len(q); i++ {
		ch := q[i]
		if inSingle {
			b.WriteByte(ch)
			if ch == '\\' && i+1 < len(q) {
				i++
				b.WriteByte(q[i])
				continue
			}
			if ch == '\'' {
				inSingle = false
			}
			continue
		}
		if inBacktick {
			b.WriteByte(ch)
			if ch == '`' {
				inBacktick = false
			}
			continue
		}
		if ch == '\'' {
			inSingle = true
			b.WriteByte(ch)
			continue
		}
		if ch == '`' {
			inBacktick = true
			b.WriteByte(ch)
			continue
		}
		if ch == '?' {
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
