package logs

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/miekg/dns"
)

// Cond is one filter chip: field k is (or is not) one of vals, contains text, or for ms: op n.
type Cond struct {
	K    string   `json:"k"`
	Not  bool     `json:"not,omitempty"`
	Vals []string `json:"vals,omitempty"`
	Text string   `json:"text,omitempty"`
	Op   string   `json:"op,omitempty"`
	N    float64  `json:"n,omitempty"`
}

// Filter is what the Logs page sends: chips, free text and a time range (unix ms, 0 = open).
type Filter struct {
	F    []Cond `json:"f"`
	Text string `json:"text"`
	From int64  `json:"from"`
	To   int64  `json:"to"`
}

// Kind describes one log table family.
type kind struct {
	prefix string
	cols   string
	fields map[string]field
	text   []string // columns searched by free text
}

type field struct {
	col  string                   // column (or dictionary expression)
	dict string                   // dict table + column when the field is dictionary encoded
	conv func(string) (any, bool) // value as stored
	show func(any) string         // stored value back to the filter value
}

func str(v string) (any, bool)   { return v, true }
func upper(v string) (any, bool) { return strings.ToUpper(v), true }
func lower(v string) (any, bool) { return strings.ToLower(v), true }
func num(v string) (any, bool) {
	if v == "none" {
		return int64(0), true
	}
	n, err := strconv.ParseInt(v, 10, 64)
	return n, err == nil
}
func layer(v string) (any, bool) {
	switch strings.ToUpper(v) {
	case "L7":
		return L7, true
	case "L4":
		return L4, true
	case "DIRECT":
		return Direct, true
	}
	return nil, false
}
func qtype(v string) (any, bool) {
	t, ok := dns.StringToType[strings.ToUpper(v)]
	return int(t), ok
}
func rcode(v string) (any, bool) {
	r, ok := dns.StringToRcode[strings.ToUpper(v)]
	return r, ok
}
func cache(v string) (any, bool) {
	switch strings.ToLower(v) {
	case "hit":
		return 1, true
	case "miss":
		return 0, true
	}
	return nil, false
}

func showAny(v any) string { return fmt.Sprint(v) }
func showLayer(v any) string {
	n, _ := v.(int64)
	return LayerName(int(n))
}
func showType(v any) string {
	n, _ := v.(int64)
	if s, ok := dns.TypeToString[uint16(n)]; ok {
		return s
	}
	return fmt.Sprint(n)
}
func showRcode(v any) string {
	n, _ := v.(int64)
	if s, ok := dns.RcodeToString[int(n)]; ok {
		return s
	}
	return fmt.Sprint(n)
}
func showCache(v any) string {
	if n, _ := v.(int64); n == 1 {
		return "hit"
	}
	return "miss"
}

var dnsKind = kind{
	prefix: "dns",
	cols:   "t.id,t.ts,c.ip,t.cc,d.name,t.qtype,t.group_id,t.node_id,t.layer,t.rcode,t.cache,t.answer,t.ms,t.proto",
	fields: map[string]field{
		"cc":     {col: "t.cc", conv: upper, show: showAny},
		"client": {col: "t.client_id", dict: "dict_client.ip", conv: str, show: showAny},
		"qname":  {col: "t.domain_id", dict: "dict_domain.name", conv: lower, show: showAny},
		"group":  {col: "t.group_id", conv: num, show: showAny},
		"mode":   {col: "CASE WHEN t.layer IN (1,2) THEN t.layer ELSE 0 END", conv: layer, show: showLayer},
		"node":   {col: "t.node_id", conv: num, show: showAny},
		"type":   {col: "t.qtype", conv: qtype, show: showType},
		"rcode":  {col: "t.rcode", conv: rcode, show: showRcode},
		"cache":  {col: "t.cache", conv: cache, show: showCache},
		"proto":  {col: "t.proto", conv: lower, show: showAny},
	},
	text: []string{"d.name", "c.ip"},
}

var connKind = kind{
	prefix: "conn",
	cols:   "t.id,t.ts,t.end,t.layer,c.ip,t.cc,t.dest,t.port,t.proto,t.node_id,t.group_id,t.pool,t.up,t.down,t.result",
	fields: map[string]field{
		"cc":     {col: "t.cc", conv: upper, show: showAny},
		"client": {col: "t.client_id", dict: "dict_client.ip", conv: str, show: showAny},
		"dest":   {col: "t.dest", conv: lower, show: showAny},
		"layer":  {col: "CASE WHEN t.layer IN (1,2) THEN t.layer ELSE 0 END", conv: layer, show: showLayer},
		"node":   {col: "t.node_id", conv: num, show: showAny},
		"group":  {col: "t.group_id", conv: num, show: showAny},
		"result": {col: "t.result", conv: lower, show: showAny},
		"proto":  {col: "t.proto", conv: lower, show: showAny},
	},
	text: []string{"t.dest", "c.ip"},
}

func likeEsc(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return "%" + r.Replace(s) + "%"
}

// where builds the WHERE clause; skip leaves out the conditions on one field (value counts).
func (k kind) where(f Filter, skip string) (string, []any, error) {
	var parts []string
	var args []any
	if f.From > 0 {
		parts = append(parts, "t.id>=?")
		args = append(args, f.From*1000)
	}
	if f.To > 0 {
		parts = append(parts, "t.id<?")
		args = append(args, f.To*1000)
	}
	for _, c := range f.F {
		if c.K == skip {
			continue
		}
		if c.K == "ms" {
			if k.prefix != "dns" {
				continue
			}
			op := ">"
			if c.Op == "<" {
				op = "<"
			}
			parts = append(parts, "t.ms"+op+"?")
			args = append(args, c.N)
			continue
		}
		fd, ok := k.fields[c.K]
		if !ok {
			return "", nil, fmt.Errorf("unknown filter %q", c.K)
		}
		var expr string
		if c.Text != "" {
			if fd.dict != "" {
				tbl, col, _ := strings.Cut(fd.dict, ".")
				expr = fmt.Sprintf("%s IN (SELECT id FROM %s WHERE %s LIKE ? ESCAPE '\\')", fd.col, tbl, col)
			} else {
				expr = fd.col + ` LIKE ? ESCAPE '\'`
			}
			args = append(args, likeEsc(strings.ToLower(c.Text)))
		} else {
			var vals []any
			for _, v := range c.Vals {
				if x, ok := fd.conv(v); ok {
					vals = append(vals, x)
				}
			}
			if len(vals) == 0 {
				if c.Not {
					continue
				}
				expr = "0"
			} else {
				ph := strings.TrimSuffix(strings.Repeat("?,", len(vals)), ",")
				if fd.dict != "" {
					tbl, col, _ := strings.Cut(fd.dict, ".")
					expr = fmt.Sprintf("%s IN (SELECT id FROM %s WHERE %s IN (%s))", fd.col, tbl, col, ph)
				} else {
					expr = fd.col + " IN (" + ph + ")"
				}
				args = append(args, vals...)
			}
		}
		if c.Not {
			expr = "NOT (" + expr + ")"
		}
		parts = append(parts, expr)
	}
	if t := strings.TrimSpace(f.Text); t != "" {
		var or []string
		for _, col := range k.text {
			or = append(or, col+` LIKE ? ESCAPE '\'`)
			args = append(args, likeEsc(strings.ToLower(t)))
		}
		if len(t) == 2 {
			or = append(or, "t.cc=?")
			args = append(args, strings.ToUpper(t))
		}
		parts = append(parts, "("+strings.Join(or, " OR ")+")")
	}
	if len(parts) == 0 {
		return "1", nil, nil
	}
	return strings.Join(parts, " AND "), args, nil
}

func (k kind) from(table string) string {
	if k.prefix == "dns" {
		return table + " t JOIN dict_client c ON c.id=t.client_id JOIN dict_domain d ON d.id=t.domain_id"
	}
	return table + " t JOIN dict_client c ON c.id=t.client_id"
}

// tablesIn returns the day tables that can hold rows of the filter's time range below before.
func (l *Logs) tablesIn(k kind, f Filter, before int64) []string {
	var out []string
	for _, t := range l.Tables(k.prefix) {
		day := strings.TrimPrefix(t, k.prefix+"_")
		if before > 0 && day > Day(before/1000) {
			continue
		}
		if f.To > 0 && day > Day(f.To) {
			continue
		}
		if f.From > 0 && day < Day(f.From) {
			break
		}
		out = append(out, t)
	}
	return out
}

// ListDNS returns up to limit queries older than before (0 = newest), newest first, and the
// cursor for the next page (0 when there is none).
func (l *Logs) ListDNS(f Filter, before int64, offset, limit int) ([]Query, int64, error) {
	var out []Query
	next, err := l.list(dnsKind, f, before, offset, limit, func(sc scanner) error {
		var q Query
		var cache int
		if err := sc.Scan(&q.ID, &q.TS, &q.Client, &q.CC, &q.Name, &q.Type, &q.GroupID, &q.NodeID, &q.Layer, &q.Rcode, &cache, &q.Answer, &q.MS, &q.Proto); err != nil {
			return err
		}
		q.Cache = cache == 1
		out = append(out, q)
		return nil
	})
	return out, next, err
}

// ListConns is ListDNS for connections.
func (l *Logs) ListConns(f Filter, before int64, offset, limit int) ([]Conn, int64, error) {
	var out []Conn
	next, err := l.list(connKind, f, before, offset, limit, func(sc scanner) error {
		var c Conn
		if err := sc.Scan(&c.ID, &c.TS, &c.End, &c.Layer, &c.Client, &c.CC, &c.Dest, &c.Port, &c.Proto, &c.NodeID, &c.GroupID, &c.Pool, &c.Up, &c.Down, &c.Result); err != nil {
			return err
		}
		out = append(out, c)
		return nil
	})
	return out, next, err
}

type scanner interface{ Scan(...any) error }

func (l *Logs) list(k kind, f Filter, before int64, offset, limit int, row func(scanner) error) (int64, error) {
	if limit <= 0 || limit > 5000 {
		limit = 50
	}
	w, args, err := k.where(f, "")
	if err != nil {
		return 0, err
	}
	got := 0
	var last int64
	for _, t := range l.tablesIn(k, f, before) {
		cond := " WHERE " + w
		a := append([]any{}, args...)
		if before > 0 {
			cond += " AND t.id<?"
			a = append(a, before)
		}
		// page jumps: skip whole day tables first, then the rest inside one
		if offset > 0 {
			var n int
			cq := "SELECT COUNT(*) FROM (SELECT 1 FROM " + k.from(t) + cond + " LIMIT ?)"
			if err := l.db.R.QueryRow(cq, append(append([]any{}, a...), offset+1)...).Scan(&n); err != nil {
				return 0, err
			}
			if n <= offset {
				offset -= n
				continue
			}
		}
		q := "SELECT " + k.cols + " FROM " + k.from(t) + cond + " ORDER BY t.id DESC LIMIT ? OFFSET ?"
		a = append(a, limit+1-got, offset)
		offset = 0
		rows, err := l.db.R.Query(q, a...)
		if err != nil {
			return 0, err
		}
		for rows.Next() {
			if got == limit {
				rows.Close()
				return last, nil
			}
			var id int64
			if err := row(idScanner{rows, &id}); err != nil {
				rows.Close()
				return 0, err
			}
			last = id
			got++
		}
		rows.Close()
	}
	return 0, nil
}

// idScanner remembers the first column (the id) of every scanned row.
type idScanner struct {
	sc interface{ Scan(...any) error }
	id *int64
}

func (s idScanner) Scan(dst ...any) error {
	if err := s.sc.Scan(dst...); err != nil {
		return err
	}
	if p, ok := dst[0].(*int64); ok {
		*s.id = *p
	}
	return nil
}

// Count returns the number of matching rows, stopping at limit (capped=true then).
func (l *Logs) Count(kindName string, f Filter, limit int) (int, bool, error) {
	k, err := kindOf(kindName)
	if err != nil {
		return 0, false, err
	}
	w, args, err := k.where(f, "")
	if err != nil {
		return 0, false, err
	}
	total := 0
	for _, t := range l.tablesIn(k, f, 0) {
		var n int
		q := "SELECT COUNT(*) FROM (SELECT 1 FROM " + k.from(t) + " WHERE " + w + " LIMIT ?)"
		if err := l.db.R.QueryRow(q, append(append([]any{}, args...), limit-total+1)...).Scan(&n); err != nil {
			return 0, false, err
		}
		total += n
		if total > limit {
			return limit, true, nil
		}
	}
	return total, false, nil
}

// ValCount is one value of a field with the number of rows that have it.
type ValCount struct {
	V string `json:"v"`
	N int    `json:"n"`
}

// Values counts the values of field fk among the newest matching rows (at most scan rows),
// ignoring the conditions on fk itself, most common first.
func (l *Logs) Values(kindName, fk string, f Filter, scan int) ([]ValCount, error) {
	k, err := kindOf(kindName)
	if err != nil {
		return nil, err
	}
	var col string
	var show func(any) string
	switch {
	case fk == "client":
		col, show = "c.ip", showAny
	case fk == "qname" && k.prefix == "dns":
		col, show = "d.name", showAny
	default:
		fd, ok := k.fields[fk]
		if !ok {
			return nil, fmt.Errorf("unknown field %q", fk)
		}
		col, show = fd.col, fd.show
	}
	w, args, err := k.where(f, fk)
	if err != nil {
		return nil, err
	}
	counts := map[string]int{}
	left := scan
	for _, t := range l.tablesIn(k, f, 0) {
		q := "SELECT v, COUNT(*) FROM (SELECT " + col + " AS v FROM " + k.from(t) + " WHERE " + w + " ORDER BY t.id DESC LIMIT ?) GROUP BY v"
		rows, err := l.db.R.Query(q, append(append([]any{}, args...), left)...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var v any
			var n int
			rows.Scan(&v, &n)
			counts[show(v)] += n
			left -= n
		}
		rows.Close()
		if left <= 0 {
			break
		}
	}
	out := make([]ValCount, 0, len(counts))
	for v, n := range counts {
		out = append(out, ValCount{v, n})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].N > out[j].N || out[i].N == out[j].N && out[i].V < out[j].V })
	if len(out) > 100 {
		out = out[:100]
	}
	return out, nil
}

// Summary describes the matching DNS queries (over the newest scan rows).
type Summary struct {
	N         int   `json:"n"`
	Capped    bool  `json:"capped"`
	Proxied   int   `json:"proxied"`
	P95       int   `json:"p95"`
	Countries int   `json:"countries"`
	Open      int   `json:"open"`  // connections
	Bytes     int64 `json:"bytes"` // connections
}

// SummaryOf returns the numbers shown under the filters.
func (l *Logs) SummaryOf(kindName string, f Filter, scan int) (Summary, error) {
	k, err := kindOf(kindName)
	if err != nil {
		return Summary{}, err
	}
	w, args, err := k.where(f, "")
	if err != nil {
		return Summary{}, err
	}
	var s Summary
	ccs := map[string]bool{}
	var ms []int
	left := scan
	for _, t := range l.tablesIn(k, f, 0) {
		var q string
		if k.prefix == "dns" {
			q = "SELECT t.layer, t.ms, t.cc FROM " + k.from(t) + " WHERE " + w + " ORDER BY t.id DESC LIMIT ?"
		} else {
			q = "SELECT t.result, t.up+t.down, t.cc FROM " + k.from(t) + " WHERE " + w + " ORDER BY t.id DESC LIMIT ?"
		}
		rows, err := l.db.R.Query(q, append(append([]any{}, args...), left)...)
		if err != nil {
			return s, err
		}
		for rows.Next() {
			var a any
			var b int64
			var cc string
			rows.Scan(&a, &b, &cc)
			s.N++
			ccs[cc] = true
			if k.prefix == "dns" {
				if n, _ := a.(int64); n != Direct {
					s.Proxied++
				}
				ms = append(ms, int(b))
			} else {
				if r, _ := a.(string); r == "open" {
					s.Open++
				}
				s.Bytes += b
			}
		}
		rows.Close()
		left = scan - s.N
		if left <= 0 {
			s.Capped = true
			break
		}
	}
	if len(ms) > 0 {
		sort.Ints(ms)
		s.P95 = ms[len(ms)*95/100]
	}
	delete(ccs, "")
	s.Countries = len(ccs)
	return s, nil
}

func kindOf(name string) (kind, error) {
	switch name {
	case "dns":
		return dnsKind, nil
	case "conn":
		return connKind, nil
	}
	return kind{}, errors.New("unknown log kind")
}
