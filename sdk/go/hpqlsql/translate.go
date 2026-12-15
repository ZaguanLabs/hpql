package hpqlsql

import (
	"fmt"
	"regexp"
	"strings"
)

var (
	reSelect = regexp.MustCompile(`(?is)^\s*SELECT\s+(DISTINCT\s+)?(.+?)\s+FROM\s+(.+?)\s*;?\s*$`)
	reInsert = regexp.MustCompile(`(?is)^\s*INSERT\s+INTO\s+([` + "`" + `a-zA-Z0-9_]+)\s*\(([^)]+)\)\s*VALUES\s*\((.+)\)\s*;?\s*$`)
	reUpdate = regexp.MustCompile(`(?is)^\s*UPDATE\s+([` + "`" + `a-zA-Z0-9_]+)\s+SET\s+(.+?)\s+WHERE\s+(.+?)\s*;?\s*$`)
	reDelete = regexp.MustCompile(`(?is)^\s*DELETE\s+FROM\s+([` + "`" + `a-zA-Z0-9_]+)\s+WHERE\s+(.+?)\s*;?\s*$`)
)

// TranslateSQL converts common Go `database/sql` / XORM SQL statements into native HPQL
// and rewrites `?` placeholders into `$p1, $p2, ...`.
// Native HPQL statements (`GET`, `PUT`, `TABLE`, `ALTER`, `CREATE`, `SET`, etc.) pass through unchanged.
func TranslateSQL(query string) string {
	q := replacePlaceholders(strings.TrimSpace(query))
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

	return q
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
