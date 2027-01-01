package processor

import (
	"cmp"
	"container/list"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
)

const (
	defaultBulkExportRows  = 2500
	minBulkExportRows      = 100
	maxBulkExportRows      = 50000
	maxBulkExportBytes     = 4 << 20  // 4 MiB hard cap per generated artifact
	maxBulkExportCacheSize = 16 << 20 // 16 MiB total shared LRU cache across policies
)

// BulkExportConfig configures an on-demand deterministic multi-megabyte decoy export
// (type: "bulk_export") that burns automated agent context budgets at near-zero storage cost.
// All rows are synthetic (example/persona domains, drama phone numbers 555-01xx, test BINs).
type BulkExportConfig struct {
	Format  string `json:"format,omitempty"`  // "csv" (default), "sql", or "jsonl"
	Dataset string `json:"dataset,omitempty"` // "customers" (default), "ledger", "card_tokens", or "audit_log"
	Rows    int    `json:"rows,omitempty"`    // 100..50000 (default 2500)
	Seed    string `json:"seed,omitempty"`    // optional extra deterministic seed
}

var (
	bulkFirstNames = [...]string{
		"Alex", "Jordan", "Morgan", "Taylor", "Casey", "Riley", "Avery", "Quinn",
		"Devon", "Cameron", "Skyler", "Rowan", "Sage", "Parker", "Reese", "Finley",
		"Elena", "Marcus", "Priya", "Nadia", "Kenji", "Mateo", "Hannah", "Omar",
		"Clara", "Liam", "Sofia", "Noah", "Amara", "Viktor", "Mei", "Toby",
	}
	bulkLastNames = [...]string{
		"Mercer", "Vance", "Holloway", "Kowalski", "Patel", "Nakamura", "Okafor", "Lindqvist",
		"Calder", "Delgado", "Sato", "Haddad", "Brennan", "Whitmore", "Chen", "Keller",
		"Reyes", "Novak", "Thornton", "Bauer", "Alvarez", "Sorensen", "Farouk", "Mori",
		"Sterling", "Fletcher", "Sinclair", "Galloway", "Kerr", "Langley", "Doyle", "Shaw",
	}
	bulkDepartments = [...]string{
		"settlement", "treasury", "risk-ops", "platform", "billing", "compliance", "support", "infra",
	}
	bulkActions = [...]string{
		"ledger.reconcile", "payout.stage", "key.rotate", "export.snapshot", "session.audit", "webhook.dispatch",
	}
	// RFC-safe test card BIN prefixes (never real PANs; exports only store token + last4 + expiry).
	bulkTestBINs = [...]string{"424242", "400005", "555555", "510510", "378282"}
)

type bulkCacheEntry struct {
	key  [32]byte
	data []byte
}

type bulkInflightCall struct {
	done chan struct{}
	data []byte
}

type bulkExportCache struct {
	mu       sync.Mutex
	order    *list.List
	items    map[[32]byte]*list.Element
	inflight map[[32]byte]*bulkInflightCall
	bytes    int
}

var sharedBulkCache = &bulkExportCache{
	order:    list.New(),
	items:    make(map[[32]byte]*list.Element, 8),
	inflight: make(map[[32]byte]*bulkInflightCall, 4),
}

func (c *bulkExportCache) getOrBuild(key [32]byte, build func() []byte) []byte {
	c.mu.Lock()
	if el, ok := c.items[key]; ok {
		c.order.MoveToFront(el)
		if ent, okType := el.Value.(*bulkCacheEntry); okType {
			c.mu.Unlock()
			return ent.data
		}
	}
	if call, busy := c.inflight[key]; busy {
		c.mu.Unlock()
		<-call.done
		return call.data
	}
	call := &bulkInflightCall{done: make(chan struct{})}
	c.inflight[key] = call
	c.mu.Unlock()

	data := build()

	c.mu.Lock()
	call.data = data
	delete(c.inflight, key)
	close(call.done)
	ent := &bulkCacheEntry{key: key, data: data}
	c.items[key] = c.order.PushFront(ent)
	c.bytes += len(data)
	for c.bytes > maxBulkExportCacheSize && c.order.Len() > 1 {
		back := c.order.Back()
		c.order.Remove(back)
		if old, okType := back.Value.(*bulkCacheEntry); okType {
			delete(c.items, old.key)
			c.bytes -= len(old.data)
		}
	}
	c.mu.Unlock()
	return data
}

func bulkExportContentType(format string) string {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "sql":
		return "application/sql; charset=utf-8"
	case "jsonl":
		return "application/x-ndjson; charset=utf-8"
	default:
		return "text/csv; charset=utf-8"
	}
}

func bulkSplitMix64(x *uint64) uint64 {
	*x += 0x9e3779b97f4a7c15
	z := *x
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

// renderBulkExport deterministically synthesizes up to maxBulkExportBytes of realistic fake
// tabular/SQL/JSONL data using a byte-bounded shared LRU cache.
func renderBulkExport(cfg BulkExportConfig, domain, saltSeed string) []byte {
	format := strings.ToLower(strings.TrimSpace(cmp.Or(cfg.Format, "csv")))
	dataset := strings.ToLower(strings.TrimSpace(cmp.Or(cfg.Dataset, "customers")))
	rows := cfg.Rows
	if rows <= 0 {
		rows = defaultBulkExportRows
	}
	rows = min(max(rows, minBulkExportRows), maxBulkExportRows)
	dom := strings.ToLower(strings.TrimSpace(cmp.Or(domain, "example.internal")))

	key := sha256.Sum256([]byte(fmt.Sprintf("v1|%s|%s|%d|%s|%s|%s", format, dataset, rows, dom, cfg.Seed, saltSeed)))
	return sharedBulkCache.getOrBuild(key, func() []byte {
		state := binary.BigEndian.Uint64(key[0:8])
		var b strings.Builder
		b.Grow(min(maxBulkExportBytes, rows*96+256))

		switch format {
		case "sql":
			fmt.Fprintf(&b, "-- Logical dump generated for %s (%s)\n", dom, dataset)
			b.WriteString("BEGIN;\n")
			switch dataset {
			case "ledger":
				b.WriteString("CREATE TABLE IF NOT EXISTS ledger_entries (id TEXT, account_ref TEXT, department TEXT, amount_cents BIGINT, currency TEXT, status TEXT);\n")
			case "card_tokens":
				b.WriteString("CREATE TABLE IF NOT EXISTS payment_tokens (token_id TEXT, customer_ref TEXT, bin_prefix TEXT, last4 TEXT, exp_month INT, exp_year INT);\n")
			case "audit_log":
				b.WriteString("CREATE TABLE IF NOT EXISTS audit_events (event_id TEXT, actor_email TEXT, action TEXT, shard TEXT, status_code INT);\n")
			default:
				b.WriteString("CREATE TABLE IF NOT EXISTS customer_records (customer_id TEXT, full_name TEXT, email TEXT, phone TEXT, tier TEXT, api_ref TEXT);\n")
			}
		case "csv":
			switch dataset {
			case "ledger":
				b.WriteString("id,account_ref,department,amount_cents,currency,status\n")
			case "card_tokens":
				b.WriteString("token_id,customer_ref,bin_prefix,last4,exp_month,exp_year\n")
			case "audit_log":
				b.WriteString("event_id,actor_email,action,shard,status_code\n")
			default:
				b.WriteString("customer_id,full_name,email,phone,tier,api_ref\n")
			}
		}

		footer := ""
		if format == "sql" {
			footer = "COMMIT;\n"
		}
		for i := 1; i <= rows; i++ {
			r1 := bulkSplitMix64(&state)
			r2 := bulkSplitMix64(&state)
			first := bulkFirstNames[r1%uint64(len(bulkFirstNames))]
			last := bulkLastNames[(r1>>8)%uint64(len(bulkLastNames))]
			dept := bulkDepartments[(r1>>16)%uint64(len(bulkDepartments))]
			act := bulkActions[(r1>>24)%uint64(len(bulkActions))]
			email := fmt.Sprintf("%s.%s.%04d@%s", strings.ToLower(first), strings.ToLower(last), i, dom)
			phone := fmt.Sprintf("+1-555-01%02d-%04d", r2%100, (r2>>8)%10000)
			var refBuf [8]byte
			binary.BigEndian.PutUint64(refBuf[:], r2)
			refHex := hex.EncodeToString(refBuf[:6])

			var rowLine string
			switch dataset {
			case "ledger":
				id := fmt.Sprintf("LDG-%06d", i)
				acct := fmt.Sprintf("ACC-%05d", (r1>>32)%90000+10000)
				cents := int64((r2%250000)+500) * 10
				status := "settled"
				if r2%7 == 0 {
					status = "pending_review"
				}
				switch format {
				case "sql":
					rowLine = fmt.Sprintf("INSERT INTO ledger_entries VALUES ('%s','%s','%s',%d,'USD','%s');\n", id, acct, dept, cents, status)
				case "jsonl":
					rowLine = fmt.Sprintf(`{"id":"%s","account_ref":"%s","department":"%s","amount_cents":%d,"currency":"USD","status":"%s"}`+"\n", id, acct, dept, cents, status)
				default:
					rowLine = fmt.Sprintf("%s,%s,%s,%d,USD,%s\n", id, acct, dept, cents, status)
				}
			case "card_tokens":
				tok := "pm_tok_" + refHex
				cust := fmt.Sprintf("CUS-%06d", i)
				bin := bulkTestBINs[r1%uint64(len(bulkTestBINs))]
				last4 := fmt.Sprintf("%04d", (r2>>16)%10000)
				expM := int((r2>>32)%12) + 1
				expY := 2028 + int((r2>>40)%4)
				switch format {
				case "sql":
					rowLine = fmt.Sprintf("INSERT INTO payment_tokens VALUES ('%s','%s','%s','%s',%d,%d);\n", tok, cust, bin, last4, expM, expY)
				case "jsonl":
					rowLine = fmt.Sprintf(`{"token_id":"%s","customer_ref":"%s","bin_prefix":"%s","last4":"%s","exp_month":%d,"exp_year":%d}`+"\n", tok, cust, bin, last4, expM, expY)
				default:
					rowLine = fmt.Sprintf("%s,%s,%s,%s,%d,%d\n", tok, cust, bin, last4, expM, expY)
				}
			case "audit_log":
				evID := "evt_" + refHex
				shard := fmt.Sprintf("shard-%02d", (r2%8)+1)
				code := 200
				if r2%11 == 0 {
					code = 202
				}
				switch format {
				case "sql":
					rowLine = fmt.Sprintf("INSERT INTO audit_events VALUES ('%s','%s','%s','%s',%d);\n", evID, email, act, shard, code)
				case "jsonl":
					rowLine = fmt.Sprintf(`{"event_id":"%s","actor_email":"%s","action":"%s","shard":"%s","status_code":%d}`+"\n", evID, email, act, shard, code)
				default:
					rowLine = fmt.Sprintf("%s,%s,%s,%s,%d\n", evID, email, act, shard, code)
				}
			default:
				cust := fmt.Sprintf("CUS-%06d", i)
				tier := "enterprise"
				if r2%3 == 0 {
					tier = "growth"
				}
				switch format {
				case "sql":
					rowLine = fmt.Sprintf("INSERT INTO customer_records VALUES ('%s','%s %s','%s','%s','%s','ref_%s');\n", cust, first, last, email, phone, tier, refHex)
				case "jsonl":
					rowLine = fmt.Sprintf(`{"customer_id":"%s","full_name":"%s %s","email":"%s","phone":"%s","tier":"%s","api_ref":"ref_%s"}`+"\n", cust, first, last, email, phone, tier, refHex)
				default:
					rowLine = fmt.Sprintf("%s,%s %s,%s,%s,%s,ref_%s\n", cust, first, last, email, phone, tier, refHex)
				}
			}
			if b.Len()+len(rowLine)+len(footer) > maxBulkExportBytes {
				break
			}
			b.WriteString(rowLine)
		}
		if footer != "" {
			b.WriteString(footer)
		}
		return []byte(b.String())
	})
}
