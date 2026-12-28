package hpqlsql

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

var (
	reCreateTable = regexp.MustCompile(`(?is)^\s*CREATE\s+TABLE\s+(IF\s+NOT\s+EXISTS\s+)?([` + "`" + `a-zA-Z0-9_]+)\s*\(`)
	reCreateIndex = regexp.MustCompile(`(?is)^\s*CREATE\s+(UNIQUE\s+)?INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?([` + "`" + `a-zA-Z0-9_]+)\s+ON\s+([` + "`" + `a-zA-Z0-9_]+)\s*\(([^)]+)\)\s*;?\s*$`)
	reDropIndex   = regexp.MustCompile(`(?is)^\s*DROP\s+INDEX\s+([` + "`" + `a-zA-Z0-9_]+)\s+ON\s+([` + "`" + `a-zA-Z0-9_]+)\s*;?\s*$`)
	reInlineKey   = regexp.MustCompile(`(?is)^(?:UNIQUE\s+)?(?:KEY|INDEX)\s+([` + "`" + `a-zA-Z0-9_]+)\s*\(([^)]+)\)`)
)

type segKind uint8

const (
	segCode segKind = iota
	segSingleQuoted
	segDoubleQuoted
	segBacktick
	segComment
)

type sqlSegment struct {
	kind  segKind
	start int
	end   int
}

// asciiUpper converts ASCII 'a'-'z' to 'A'-'Z' while preserving exact UTF-8 byte lengths.
func asciiUpper(s string) string {
	b := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		b[i] = c
	}
	return string(b)
}

func scanSQLSegments(sql string) []sqlSegment {
	var segs []sqlSegment
	n := len(sql)
	for i := 0; i < n; {
		start := i
		switch sql[i] {
		case '\'', '"':
			q := sql[i]
			i++
			for i < n {
				if sql[i] == '\\' {
					i++
					if i < n {
						_, size := utf8.DecodeRuneInString(sql[i:])
						i += size
					}
				} else if sql[i] == q {
					if i+1 < n && sql[i+1] == q {
						i += 2
					} else {
						i++
						break
					}
				} else {
					i++
				}
			}
			kind := segSingleQuoted
			if q == '"' {
				kind = segDoubleQuoted
			}
			segs = append(segs, sqlSegment{kind: kind, start: start, end: i})
		case '`':
			i++
			for i < n {
				if sql[i] == '`' {
					if i+1 < n && sql[i+1] == '`' {
						i += 2
					} else {
						i++
						break
					}
				} else {
					i++
				}
			}
			segs = append(segs, sqlSegment{kind: segBacktick, start: start, end: i})
		case '/':
			if i+1 < n && sql[i+1] == '*' {
				i += 2
				for i+1 < n && !(sql[i] == '*' && sql[i+1] == '/') {
					i++
				}
				if i+1 < n {
					i += 2
				} else {
					i = n
				}
				segs = append(segs, sqlSegment{kind: segComment, start: start, end: i})
				continue
			}
			i++
			for i < n && !startsSpecialSegment(sql, i) {
				i++
			}
			segs = append(segs, sqlSegment{kind: segCode, start: start, end: i})
		case '-':
			if i+1 < n && sql[i+1] == '-' {
				i += 2
				for i < n && sql[i] != '\n' {
					i++
				}
				if i < n {
					i++
				}
				segs = append(segs, sqlSegment{kind: segComment, start: start, end: i})
				continue
			}
			i++
			for i < n && !startsSpecialSegment(sql, i) {
				i++
			}
			segs = append(segs, sqlSegment{kind: segCode, start: start, end: i})
		default:
			i++
			for i < n && !startsSpecialSegment(sql, i) {
				i++
			}
			segs = append(segs, sqlSegment{kind: segCode, start: start, end: i})
		}
	}
	return segs
}

func startsSpecialSegment(sql string, i int) bool {
	c := sql[i]
	if c == '\'' || c == '"' || c == '`' {
		return true
	}
	if c == '/' && i+1 < len(sql) && sql[i+1] == '*' {
		return true
	}
	if c == '-' && i+1 < len(sql) && sql[i+1] == '-' {
		return true
	}
	return false
}

func stripLeadingComments(s string) string {
	for {
		s = strings.TrimSpace(s)
		if strings.HasPrefix(s, "/*") {
			end := strings.Index(s[2:], "*/")
			if end < 0 {
				return ""
			}
			s = s[2+end+2:]
			continue
		}
		if strings.HasPrefix(s, "--") {
			nl := strings.IndexByte(s[2:], '\n')
			if nl < 0 {
				return ""
			}
			s = s[2+nl+1:]
			continue
		}
		return s
	}
}

// TranslateSQL converts Go `database/sql` and XORM SQL statements into native HPQL
// and rewrites `?` placeholders into `$p1, $p2, ...`.
// Native HPQL statements (`GET`, `PUT`, `TABLE`, `ALTER`, `CREATE DATABASE`, `SET`, etc.) pass through unchanged.
func TranslateSQL(query string) string {
	trimmed := stripLeadingComments(query)
	upperTrimmed := asciiUpper(trimmed)

	// Native HPQL DDL uses `?` as nullable type suffix (`str?`, `vec<f32, 3>?`), never as a SQL placeholder.
	if strings.HasPrefix(upperTrimmed, "TABLE ") || strings.HasPrefix(upperTrimmed, "ALTER TABLE ") {
		return trimmed
	}

	q := replacePlaceholders(trimmed)
	q = translateInlineSubqueries(q)
	upper := asciiUpper(q)

	if strings.HasPrefix(upper, "SELECT ") {
		if hpql, ok := translateSelect(q); ok {
			return hpql
		}
	}

	if strings.HasPrefix(upper, "INSERT ") {
		if hpql, ok := translateInsert(q); ok {
			return hpql
		}
	}

	if strings.HasPrefix(upper, "UPDATE ") {
		if hpql, ok := translateUpdate(q); ok {
			return hpql
		}
	}

	if strings.HasPrefix(upper, "DELETE ") {
		if hpql, ok := translateDelete(q); ok {
			return hpql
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

func translateInsert(q string) (string, bool) {
	body := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(q), ";"))
	intoPos := findTopLevelKW(body, "INTO")
	if intoPos < 0 || !strings.EqualFold(strings.TrimSpace(body[:intoPos]), "INSERT") {
		return "", false
	}
	afterInto := strings.TrimSpace(body[intoPos+4:])
	openCols := firstCodeByte(afterInto, '(')
	if openCols < 0 {
		return "", false
	}
	tbl := strings.TrimSpace(afterInto[:openCols])
	colsBody, afterCols, ok := extractBalancedParens(afterInto[openCols+1:])
	if !ok {
		return "", false
	}
	valsPos := findTopLevelKW(afterCols, "VALUES")
	if valsPos < 0 || strings.TrimSpace(afterCols[:valsPos]) != "" {
		return "", false
	}
	valsTail := strings.TrimSpace(afterCols[valsPos+6:])
	if !strings.HasPrefix(valsTail, "(") {
		return "", false
	}
	tupleBody, rem, ok := extractBalancedParens(valsTail[1:])
	if !ok || strings.TrimSpace(rem) != "" {
		return "", false
	}
	cols := splitTopLevelCSV(colsBody)
	vals := splitTopLevelCSV(tupleBody)
	if len(cols) != len(vals) {
		return "", false
	}
	pairs := make([]string, len(cols))
	for i := range cols {
		pairs[i] = fmt.Sprintf("%s: %s", strings.TrimSpace(cols[i]), strings.TrimSpace(vals[i]))
	}
	return fmt.Sprintf("PUT %s { %s }", tbl, strings.Join(pairs, ", ")), true
}

func translateUpdate(q string) (string, bool) {
	body := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(q), ";"))
	if len(body) < 7 || !strings.EqualFold(body[:7], "UPDATE ") {
		return "", false
	}
	afterUpdate := strings.TrimSpace(body[6:])
	setPos := findTopLevelKW(afterUpdate, "SET")
	if setPos < 0 {
		return "", false
	}
	tbl := strings.TrimSpace(afterUpdate[:setPos])
	afterSet := strings.TrimSpace(afterUpdate[setPos+3:])
	wherePos := findTopLevelKW(afterSet, "WHERE")
	if wherePos < 0 {
		return fmt.Sprintf("UPDATE %s SCAN WHERE true SET %s", tbl, afterSet), true
	}
	setClause := strings.TrimSpace(afterSet[:wherePos])
	whereClause := strings.TrimSpace(afterSet[wherePos+5:])
	return fmt.Sprintf("UPDATE %s WHERE %s SET %s", tbl, whereClause, setClause), true
}

func translateDelete(q string) (string, bool) {
	body := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(q), ";"))
	fromPos := findTopLevelKW(body, "FROM")
	if fromPos < 0 || !strings.EqualFold(strings.TrimSpace(body[:fromPos]), "DELETE") {
		return "", false
	}
	afterFrom := strings.TrimSpace(body[fromPos+4:])
	wherePos := findTopLevelKW(afterFrom, "WHERE")
	if wherePos < 0 {
		return fmt.Sprintf("DELETE %s SCAN WHERE true", afterFrom), true
	}
	tbl := strings.TrimSpace(afterFrom[:wherePos])
	whereClause := strings.TrimSpace(afterFrom[wherePos+5:])
	return fmt.Sprintf("DELETE %s WHERE %s", tbl, whereClause), true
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
	return replaceCaseInsensitiveCode(cols, "COUNT(1)", "COUNT(*)")
}

func normalizeFromRest(rest string) string {
	s := replaceCaseInsensitiveCode(rest, "LEFT OUTER JOIN", "LEFT JOIN")
	s = rewriteImplicitCommaJoin(s)
	s = rewriteMySQLLimitComma(s)
	return s
}

func rewriteImplicitCommaJoin(rest string) string {
	stop := len(rest)
	for _, kw := range []string{"WHERE", "ORDER", "GROUP", "LIMIT", "INNER", "LEFT", "CROSS", "JOIN"} {
		if pos := findTopLevelKW(rest, kw); pos >= 0 && pos < stop {
			stop = pos
		}
	}
	fromPart := strings.TrimSpace(rest[:stop])
	if firstCodeByte(fromPart, ',') < 0 {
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
// into `(GET ... SELECT ...)`, ignoring strings, backticks, and comments.
func translateInlineSubqueries(q string) string {
	current := q
	scanFrom := 0
	for {
		openPos := -1
		for _, seg := range scanSQLSegments(current) {
			if seg.kind != segCode || seg.end <= scanFrom {
				continue
			}
			start := seg.start
			if start < scanFrom {
				start = scanFrom
			}
			for i := start; i < seg.end; i++ {
				if current[i] == '(' {
					inner, _, ok := extractBalancedParens(current[i+1:])
					if ok {
						innerTrim := strings.TrimSpace(inner)
						if len(innerTrim) >= 7 && strings.EqualFold(innerTrim[:7], "SELECT ") {
							openPos = i
							break
						}
					}
				}
			}
			if openPos >= 0 {
				break
			}
		}
		if openPos < 0 {
			return current
		}
		inner, afterClose, ok := extractBalancedParens(current[openPos+1:])
		if !ok {
			return current
		}
		recursed := translateInlineSubqueries(strings.TrimSpace(inner))
		if subHPQL, ok := translateSelect(recursed); ok {
			prefix := current[:openPos]
			current = prefix + "(" + subHPQL + ")" + afterClose
			scanFrom = len(prefix) + 1 + len(subHPQL) + 1
		} else {
			scanFrom = openPos + 1
		}
	}
}

func firstCodeByte(s string, target byte) int {
	for _, seg := range scanSQLSegments(s) {
		if seg.kind != segCode {
			continue
		}
		for i := seg.start; i < seg.end; i++ {
			if s[i] == target {
				return i
			}
		}
	}
	return -1
}

func extractBalancedParens(s string) (string, string, bool) {
	depth := 1
	for _, seg := range scanSQLSegments(s) {
		if seg.kind != segCode {
			continue
		}
		for i := seg.start; i < seg.end; i++ {
			switch s[i] {
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 {
					return s[:i], s[i+1:], true
				}
			}
		}
	}
	return "", "", false
}

func findTopLevelKW(s, kw string) int {
	upper := asciiUpper(s)
	kwUpper := asciiUpper(kw)
	kwLen := len(kwUpper)
	depth := 0
	for _, seg := range scanSQLSegments(s) {
		if seg.kind != segCode {
			continue
		}
		for i := seg.start; i < seg.end; i++ {
			switch s[i] {
			case '(':
				depth++
			case ')':
				if depth > 0 {
					depth--
				}
			default:
				if depth == 0 && i+kwLen <= seg.end && upper[i:i+kwLen] == kwUpper {
					beforeOK := i == 0 || (!isIdentByte(s[i-1]) && s[i-1] != '.')
					afterOK := i+kwLen == len(s) || !isIdentByte(s[i+kwLen])
					if beforeOK && afterOK {
						return i
					}
				}
			}
		}
	}
	return -1
}

func isIdentByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func replaceCaseInsensitiveCode(haystack, needle, replacement string) string {
	nUpper := asciiUpper(needle)
	var b strings.Builder
	b.Grow(len(haystack))
	for _, seg := range scanSQLSegments(haystack) {
		slice := haystack[seg.start:seg.end]
		if seg.kind != segCode {
			b.WriteString(slice)
			continue
		}
		hUpper := asciiUpper(slice)
		cursor := 0
		for {
			idx := strings.Index(hUpper[cursor:], nUpper)
			if idx < 0 {
				b.WriteString(slice[cursor:])
				break
			}
			abs := cursor + idx
			beforeOK := abs == 0 || !isIdentByte(slice[abs-1])
			end := abs + len(needle)
			afterOK := end == len(slice) || !isIdentByte(slice[end])
			if beforeOK && afterOK {
				b.WriteString(slice[cursor:abs])
				b.WriteString(replacement)
				cursor = end
			} else {
				b.WriteString(slice[cursor : abs+1])
				cursor = abs + 1
			}
		}
	}
	return b.String()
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
		u := asciiUpper(item)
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

	compositePK := len(pkCols) > 1
	pkSet := make(map[string]bool, len(pkCols))
	for _, c := range pkCols {
		pkSet[c] = true
	}
	for i := range cols {
		if !compositePK && len(pkCols) == 1 && cols[i].name == pkCols[0] {
			cols[i].isPK = true
			cols[i].nullable = false
		} else if compositePK && pkSet[cols[i].name] {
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
	if compositePK {
		quoted := make([]string, len(pkCols))
		for i, c := range pkCols {
			quoted[i] = "`" + c + "`"
		}
		hpqlItems = append(hpqlItems, fmt.Sprintf("PRIMARY KEY (%s)", strings.Join(quoted, ", ")))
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
	idx := 1
	for _, seg := range scanSQLSegments(q) {
		if seg.kind != segCode {
			b.WriteString(q[seg.start:seg.end])
			continue
		}
		for i := seg.start; i < seg.end; i++ {
			if q[i] == '?' && (i == 0 || !isIdentByte(q[i-1])) {
				fmt.Fprintf(&b, "$p%d", idx)
				idx++
			} else {
				b.WriteByte(q[i])
			}
		}
	}
	return b.String()
}

func splitTopLevelCSV(s string) []string {
	var parts []string
	depth := 0
	start := 0
	for _, seg := range scanSQLSegments(s) {
		if seg.kind != segCode {
			continue
		}
		for i := seg.start; i < seg.end; i++ {
			switch s[i] {
			case '(':
				depth++
			case ')':
				if depth > 0 {
					depth--
				}
			case ',':
				if depth == 0 {
					parts = append(parts, s[start:i])
					start = i + 1
				}
			}
		}
	}
	parts = append(parts, s[start:])
	return parts
}
