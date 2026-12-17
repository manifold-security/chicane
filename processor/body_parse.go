package processor

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"mime"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

type parsedBodyResult struct {
	fields        map[string]any
	format        BodyFormat
	parsed        bool
	tooManyKeys   bool
	duplicateKey  bool
	tooDeep       bool
	malformedForm bool
}

const maxInspectJSONDepth = 32

var (
	errDuplicateJSONKey = errors.New("duplicate JSON object key")
	errJSONTooManyKeys  = errors.New("JSON object exceeds key limit")
	errJSONTooDeep      = errors.New("JSON nesting depth exceeds limit")
)

// decodeStrictJSONObject parses a single JSON object while rejecting duplicate object keys at
// any nesting level (closing the Go last-key-wins vs. upstream first-key-wins parser differential),
// preserving exact numeric precision via json.Number, and bounding depth and key count.
func decodeStrictJSONObject(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, errors.New("expected JSON object")
	}
	root, err := decodeStrictJSONObjectBody(dec, 1, true)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("unexpected trailing JSON token")
	}
	return root, nil
}

func decodeStrictJSONObjectBody(dec *json.Decoder, depth int, isRoot bool) (map[string]any, error) {
	if depth > maxInspectJSONDepth {
		return nil, errJSONTooDeep
	}
	out := make(map[string]any)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, errors.New("expected string JSON object key")
		}
		if _, dup := out[key]; dup {
			return nil, errDuplicateJSONKey
		}
		if isRoot && len(out) >= maxInspectJSONKeys {
			return nil, errJSONTooManyKeys
		}
		val, err := decodeStrictJSONValue(dec, depth)
		if err != nil {
			return nil, err
		}
		out[key] = val
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if delim, ok := endTok.(json.Delim); !ok || delim != '}' {
		return nil, errors.New("expected closing JSON brace")
	}
	return out, nil
}

func decodeStrictJSONValue(dec *json.Decoder, depth int) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return tok, nil
	}
	switch delim {
	case '{':
		return decodeStrictJSONObjectBody(dec, depth+1, false)
	case '[':
		if depth+1 > maxInspectJSONDepth {
			return nil, errJSONTooDeep
		}
		arr := make([]any, 0)
		for dec.More() {
			item, err := decodeStrictJSONValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, item)
		}
		endTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if endDelim, ok := endTok.(json.Delim); !ok || endDelim != ']' {
			return nil, errors.New("expected closing JSON bracket")
		}
		return arr, nil
	default:
		return nil, errors.New("unexpected JSON delimiter")
	}
}

// parseInspectableBody decodes a bounded protected write payload into a flat inspection map.
// Supports JSON objects (default, preserving exact numeric precision via json.Number) and
// application/x-www-form-urlencoded form submissions, distinguishing field-count limit
// violations from unsupported/malformed body formats.
func parseInspectableBody(contentType string, raw []byte) parsedBodyResult {
	if len(raw) == 0 {
		return parsedBodyResult{}
	}

	mediaType := ""
	if ct := strings.TrimSpace(contentType); ct != "" {
		if mt, _, err := mime.ParseMediaType(ct); err == nil {
			mediaType = mt
		} else {
			mediaType, _, _ = strings.Cut(ct, ";")
			mediaType = strings.TrimSpace(mediaType)
		}
	}

	if strings.EqualFold(mediaType, "application/x-www-form-urlencoded") {
		vals, err := url.ParseQuery(string(raw))
		if len(vals) > maxInspectJSONKeys {
			return parsedBodyResult{format: BodyFormatFormURLEncoded, tooManyKeys: true}
		}
		var parsed map[string]any
		if len(vals) > 0 {
			parsed = make(map[string]any, len(vals))
			for k, v := range vals {
				if len(v) == 1 {
					parsed[k] = v[0]
				} else {
					parsed[k] = slices.Clone(v)
				}
			}
		}
		if err != nil {
			return parsedBodyResult{fields: parsed, format: BodyFormatFormURLEncoded, malformedForm: true}
		}
		if len(parsed) == 0 {
			return parsedBodyResult{}
		}
		return parsedBodyResult{fields: parsed, format: BodyFormatFormURLEncoded, parsed: true}
	}

	parsed, err := decodeStrictJSONObject(raw)
	if err != nil {
		if errors.Is(err, errJSONTooManyKeys) {
			return parsedBodyResult{format: BodyFormatJSON, tooManyKeys: true}
		}
		if errors.Is(err, errDuplicateJSONKey) {
			return parsedBodyResult{format: BodyFormatJSON, duplicateKey: true}
		}
		if errors.Is(err, errJSONTooDeep) {
			return parsedBodyResult{format: BodyFormatJSON, tooDeep: true}
		}
		return parsedBodyResult{}
	}
	return parsedBodyResult{fields: parsed, format: BodyFormatJSON, parsed: true}
}

// encodeFormBody re-serializes a normalized form map back to application/x-www-form-urlencoded
// after polymorphic watermark alias canonicalization.
func encodeFormBody(fields map[string]any) []byte {
	vals := make(url.Values, len(fields))
	for k, v := range fields {
		switch tv := v.(type) {
		case string:
			vals.Set(k, tv)
		case []string:
			vals[k] = slices.Clone(tv)
		case json.Number:
			vals.Set(k, tv.String())
		case nil:
			vals.Set(k, "")
		default:
			vals.Set(k, fmt.Sprint(tv))
		}
	}
	return []byte(vals.Encode())
}

type graphqlClassification int

const (
	graphqlUnknown graphqlClassification = iota
	graphqlReadOnly
	graphqlMutation
)

type gqlOp struct {
	kind string // "query", "mutation", "subscription"
	name string
}

// classifyGraphQLBody positively classifies a parsed GraphQL-over-HTTP JSON body.
// Only a positively parsed read-only query/subscription returns graphqlReadOnly; any missing,
// unparseable, ambiguous, or unmatched operation returns graphqlUnknown so callers fail closed
// and retain write-stage protection.
func classifyGraphQLBody(bodyMap map[string]any) graphqlClassification {
	if bodyMap == nil {
		return graphqlUnknown
	}
	// Fail closed on case-folded duplicate keys (e.g. {"query":"query{a}","QUERY":"mutation{b}"})
	// to eliminate parser differentials against case-insensitive JSON struct decoders upstream.
	for k := range bodyMap {
		if k != "query" && strings.EqualFold(k, "query") {
			return graphqlUnknown
		}
		if k != "operationName" && strings.EqualFold(k, "operationName") {
			return graphqlUnknown
		}
	}
	query, ok := bodyMap["query"].(string)
	if !ok || strings.TrimSpace(query) == "" {
		return graphqlUnknown
	}
	var opName string
	if rawOp, hasOp := bodyMap["operationName"]; hasOp && rawOp != nil {
		s, isStr := rawOp.(string)
		if !isStr {
			return graphqlUnknown
		}
		opName = s
	}

	ops := scanGraphQLTopLevelOps(query)
	if len(ops) == 0 {
		return graphqlUnknown
	}
	seenNames := make(map[string]struct{}, len(ops))
	for i := range ops {
		if ops[i].name != "" {
			if _, dup := seenNames[ops[i].name]; dup {
				return graphqlUnknown
			}
			seenNames[ops[i].name] = struct{}{}
		}
	}

	switch {
	case opName != "":
		for i := range ops {
			if ops[i].name == opName {
				if ops[i].kind == "mutation" {
					return graphqlMutation
				}
				return graphqlReadOnly
			}
		}
		return graphqlUnknown
	case len(ops) == 1:
		if ops[0].kind == "mutation" {
			return graphqlMutation
		}
		return graphqlReadOnly
	default:
		for i := range ops {
			if ops[i].kind == "mutation" {
				return graphqlMutation
			}
		}
		return graphqlReadOnly
	}
}

// scanGraphQLTopLevelOps extracts top-level GraphQL operations while skipping # comments
// (terminated by LF or CR per GraphQL spec §2.1.3), quoted/block strings, parentheses, and
// nested selection sets.
func scanGraphQLTopLevelOps(src string) []gqlOp {
	var ops []gqlOp
	n := len(src)
	braceDepth := 0
	parenDepth := 0
	expectOpSelectionSet := false

	for i := 0; i < n; {
		if next := skipGraphQLTrivia(src, i); next != i {
			i = next
			continue
		}
		c := src[i]
		// Skip triple-quoted block strings (""" ... """) and regular strings (" ... ").
		if c == '"' {
			if i+2 < n && src[i+1] == '"' && src[i+2] == '"' {
				i += 3
				for i < n {
					if src[i] == '\\' && i+3 < n && src[i+1] == '"' && src[i+2] == '"' && src[i+3] == '"' {
						i += 4
						continue
					}
					if i+2 < n && src[i] == '"' && src[i+1] == '"' && src[i+2] == '"' {
						i += 3
						break
					}
					i++
				}
			} else {
				i++
				for i < n {
					if src[i] == '\\' {
						i += 2
						continue
					}
					if src[i] == '"' {
						i++
						break
					}
					i++
				}
			}
			continue
		}
		if c == '{' {
			if braceDepth == 0 && parenDepth == 0 {
				if expectOpSelectionSet {
					expectOpSelectionSet = false
				} else {
					// Anonymous shorthand query `{ viewer { id } }`.
					ops = append(ops, gqlOp{kind: "query"})
				}
			}
			braceDepth++
			i++
			continue
		}
		if c == '}' {
			if braceDepth > 0 {
				braceDepth--
			}
			i++
			continue
		}
		if c == '(' {
			parenDepth++
			i++
			continue
		}
		if c == ')' {
			if parenDepth > 0 {
				parenDepth--
			}
			i++
			continue
		}
		if braceDepth == 0 && parenDepth == 0 && !expectOpSelectionSet && isGraphQLNameStart(c) {
			start := i
			for i < n && isGraphQLNameContinue(src[i]) {
				i++
			}
			word := src[start:i]
			switch word {
			case "query", "mutation", "subscription":
				// Peek ahead for an optional operation name before `(` / `@` / `{`.
				j := skipGraphQLTrivia(src, i)
				name := ""
				if j < n && isGraphQLNameStart(src[j]) {
					nameStart := j
					for j < n && isGraphQLNameContinue(src[j]) {
						j++
					}
					name = src[nameStart:j]
					i = j
				}
				ops = append(ops, gqlOp{kind: word, name: name})
				expectOpSelectionSet = true
			case "fragment":
				// Fragment definitions also open a top-level `{ ... }` that is NOT an anonymous query.
				expectOpSelectionSet = true
			}
			continue
		}
		i++
	}
	return ops
}

type gqlDocValidation uint8

const (
	gqlDocValid gqlDocValidation = iota
	gqlDocSyntaxError
	gqlDocIntrospection
	gqlDocUnknownOperation
)

const (
	maxGQLParseDepth       = 64
	maxGQLCapturedFields   = 64
	maxGQLResolveNodeSteps = 1024
	maxGQLTrapCaptureDepth = 20
)

type gqlSelField struct {
	responseKey        string
	fieldName          string
	rootTypeName       string
	hasNameArg         bool
	nameArgInvalid     bool
	mergeConflict      bool
	hasArgs            bool
	nameArg            string
	nameArgVar         string
	argsDigest         [sha256.Size]byte
	selectionTruncated bool
	children           []gqlSelField
	rawChildNodes      []gqlSelNode
	rawChildGroups     [][]gqlSelNode
}

type gqlParsedArgs struct {
	hasNameArg     bool
	nameArgInvalid bool
	hasArgs        bool
	nameArg        string
	nameArgVar     string
	argsDigest     [sha256.Size]byte
}

type gqlSelNode struct {
	field        *gqlSelField
	spreadName   string
	inlineSpread []gqlSelNode
	truncated    bool
}

type gqlParsedFrag struct {
	selections []gqlSelNode
	truncated  bool
}

type gqlParsedOp struct {
	kind       string
	name       string
	selections []gqlSelNode
	truncated  bool
}

type gqlDocParser struct {
	src              string
	pos              int
	depth            int
	maxCaptureDepth  int
	captureArgs      bool
	sawIntrospection bool
	operations       []gqlParsedOp
	seenOpNames      map[string]struct{}
	fragments        map[string]gqlParsedFrag
}

func (p *gqlDocParser) captureLimit() int {
	if p.maxCaptureDepth > 0 {
		return p.maxCaptureDepth
	}
	return 2
}

// validateGraphQLDocument parses a GraphQL ExecutableDocument (spec §2.2–§2.10) to reject stray
// top-level tokens, malformed headers/arguments/values, empty selection sets, and non-aliased
// __schema/__type introspection selection fields while accepting legal keyword operation/type/directive
// names (`mutation query { save }`, `fragment F on query { a }`, `query Q @query { a }`) and empty
// input objects (`input: {}`).
func validateGraphQLDocument(src string) gqlDocValidation {
	status, _ := validateAndInspectGraphQLDocument(src, "")
	return status
}

// validateAndInspectGraphQLDocument validates src and resolves the ordered root selection fields
// (with direct child aliases, including inline/named fragment spreads) for the operation selected
// by operationName (or the single/first mutation operation when operationName is empty), enforcing
// single-visit per-scope fragment expansion and a bounded traversal step budget to prevent DAG DoS.
func validateAndInspectGraphQLDocument(src, operationName string) (gqlDocValidation, []gqlSelField) {
	status, fields, _ := validateAndInspectGraphQLDocumentFull(src, operationName)
	return status, fields
}

func validateAndInspectGraphQLDocumentFull(src, operationName string) (gqlDocValidation, []gqlSelField, bool) {
	p := gqlDocParser{src: src}
	if !p.parseDocument() {
		return gqlDocSyntaxError, nil, false
	}
	if p.sawIntrospection {
		return gqlDocIntrospection, nil, false
	}
	_, fields, truncated, ok := p.resolveOperationFields(operationName, 2)
	if !ok {
		return gqlDocUnknownOperation, nil, false
	}
	return gqlDocValid, fields, truncated || hasTruncatedGraphQLSelection(fields)
}

// parseGraphQLTrapOperation parses a synthetic GraphQL trap document (bounded to
// maxGQLTrapCaptureDepth levels of selection capture) so introspection and query responses project
// strictly to the caller's requested fields and reject unknown or over-deep/truncated selections
// with spec-compliant validation errors.
func parseGraphQLTrapOperation(src, operationName string) (gqlDocValidation, string, []gqlSelField, bool) {
	opName := strings.TrimSpace(operationName)
	p := gqlDocParser{src: src, maxCaptureDepth: maxGQLTrapCaptureDepth, captureArgs: true}
	if !p.parseDocument() {
		return gqlDocSyntaxError, "", nil, false
	}
	opKind, fields, truncated, ok := p.resolveOperationFields(opName, maxGQLTrapCaptureDepth)
	if !ok {
		return gqlDocUnknownOperation, "", nil, false
	}
	truncated = truncated || hasTruncatedGraphQLSelection(fields)
	if p.sawIntrospection {
		return gqlDocIntrospection, opKind, fields, truncated
	}
	return gqlDocValid, opKind, fields, truncated
}

func gqlRootTypeForKind(kind string) string {
	switch kind {
	case "mutation":
		return "Mutation"
	case "subscription":
		return "Subscription"
	default:
		return "Query"
	}
}

func (p *gqlDocParser) expandSelectionGroups(groups [][]gqlSelNode, rootType string, stepsRemaining *int, truncated *bool) []gqlSelField {
	var out []gqlSelField
	seenKey := make(map[string]int, 4)
	// Track each named fragment once per selection scope (never unmarking on return) so diamond
	// fragment DAGs run in strict O(N) time rather than O(2^d).
	visitedFrags := make(map[string]bool)
	var walk func(cur []gqlSelNode)
	walk = func(cur []gqlSelNode) {
		for _, node := range cur {
			if node.truncated {
				*truncated = true
			}
			if *stepsRemaining <= 0 {
				*truncated = true
				return
			}
			*stepsRemaining--
			switch {
			case node.field != nil:
				f := *node.field
				f.rootTypeName = rootType
				if idx, dup := seenKey[f.responseKey]; dup {
					if out[idx].fieldName != f.fieldName ||
						out[idx].hasNameArg != f.hasNameArg ||
						out[idx].nameArg != f.nameArg ||
						out[idx].nameArgVar != f.nameArgVar ||
						out[idx].hasArgs != f.hasArgs ||
						out[idx].argsDigest != f.argsDigest {
						out[idx].mergeConflict = true
					}
					if f.selectionTruncated {
						out[idx].selectionTruncated = true
					}
					if f.nameArgInvalid {
						out[idx].nameArgInvalid = true
					}
					if len(f.rawChildNodes) > 0 {
						if len(out[idx].rawChildGroups) < maxGQLCapturedFields {
							// Keep merged child slices separate without mutating parser-owned backing arrays
							// or truncating children prior to alias deduplication.
							out[idx].rawChildGroups = append(out[idx].rawChildGroups, f.rawChildNodes)
						} else {
							out[idx].selectionTruncated = true
						}
					}
					continue
				}
				if len(out) >= maxGQLCapturedFields {
					*truncated = true
					continue
				}
				if len(f.rawChildNodes) > 0 {
					f.rawChildGroups = [][]gqlSelNode{f.rawChildNodes}
					f.rawChildNodes = nil
				}
				seenKey[f.responseKey] = len(out)
				out = append(out, f)
			case node.spreadName != "":
				if visitedFrags[node.spreadName] {
					continue
				}
				visitedFrags[node.spreadName] = true
				if frag, ok := p.fragments[node.spreadName]; ok {
					if frag.truncated {
						*truncated = true
					}
					walk(frag.selections)
				}
			case len(node.inlineSpread) > 0:
				walk(node.inlineSpread)
			}
		}
	}
	for _, g := range groups {
		walk(g)
	}
	return out
}

func (p *gqlDocParser) resolveRootFields(operationName string) ([]gqlSelField, bool) {
	_, fields, _, ok := p.resolveOperationFields(operationName, 2)
	return fields, ok
}

func (p *gqlDocParser) resolveOperationFields(operationName string, maxDepth int) (string, []gqlSelField, bool, bool) {
	if len(p.operations) == 0 {
		return "", nil, false, operationName == ""
	}
	var selected *gqlParsedOp
	if operationName != "" {
		for i := range p.operations {
			if p.operations[i].name == operationName {
				selected = &p.operations[i]
				break
			}
		}
		if selected == nil {
			return "", nil, false, false
		}
	} else {
		if len(p.operations) > 1 {
			// Multiple operations require an explicit operationName per GraphQL spec §6.1.
			return "", nil, false, false
		}
		selected = &p.operations[0]
	}

	steps := maxGQLResolveNodeSteps
	truncated := selected.truncated
	rootType := gqlRootTypeForKind(selected.kind)
	roots := p.expandSelectionGroups([][]gqlSelNode{selected.selections}, rootType, &steps, &truncated)
	p.expandChildrenRecursive(roots, maxDepth-1, &steps, &truncated)
	return selected.kind, roots, truncated, true
}

func (p *gqlDocParser) expandChildrenRecursive(fields []gqlSelField, remainingDepth int, steps *int, truncated *bool) {
	for i := range fields {
		if len(fields[i].rawChildGroups) == 0 {
			continue
		}
		if remainingDepth <= 0 || *steps <= 0 {
			fields[i].selectionTruncated = true
			fields[i].rawChildGroups = nil
			continue
		}
		fields[i].children = p.expandSelectionGroups(fields[i].rawChildGroups, "", steps, truncated)
		fields[i].rawChildGroups = nil
		p.expandChildrenRecursive(fields[i].children, remainingDepth-1, steps, truncated)
	}
}

func (p *gqlDocParser) skipTrivia() {
	p.pos = skipGraphQLTrivia(p.src, p.pos)
}

func (p *gqlDocParser) peek() (byte, bool) {
	p.skipTrivia()
	if p.pos >= len(p.src) {
		return 0, false
	}
	return p.src[p.pos], true
}

func (p *gqlDocParser) consume(ch byte) bool {
	c, ok := p.peek()
	if !ok || c != ch {
		return false
	}
	p.pos++
	return true
}

func (p *gqlDocParser) parseName() (string, bool) {
	c, ok := p.peek()
	if !ok || !isGraphQLNameStart(c) {
		return "", false
	}
	start := p.pos
	p.pos++
	for p.pos < len(p.src) && isGraphQLNameContinue(p.src[p.pos]) {
		p.pos++
	}
	return p.src[start:p.pos], true
}

func (p *gqlDocParser) parseDocument() bool {
	count := 0
	for {
		p.skipTrivia()
		if p.pos >= len(p.src) {
			return count > 0
		}
		if !p.parseDefinition() {
			return false
		}
		count++
	}
}

func (p *gqlDocParser) parseDefinition() bool {
	c, ok := p.peek()
	if !ok {
		return false
	}
	if c == '{' {
		if len(p.operations) >= maxGQLCapturedFields {
			return false
		}
		sels, trunc, parsed := p.parseSelectionSetCaptured(p.captureLimit())
		if !parsed {
			return false
		}
		p.operations = append(p.operations, gqlParsedOp{kind: "query", selections: sels, truncated: trunc})
		return true
	}
	kw, ok := p.parseName()
	if !ok {
		return false
	}
	switch kw {
	case "query", "mutation", "subscription":
		if len(p.operations) >= maxGQLCapturedFields {
			return false
		}
		opName := ""
		if next, hasNext := p.peek(); hasNext && isGraphQLNameStart(next) {
			name, nameOK := p.parseName()
			if !nameOK {
				return false
			}
			if _, dup := p.seenOpNames[name]; dup {
				return false
			}
			if p.seenOpNames == nil {
				p.seenOpNames = make(map[string]struct{}, 4)
			}
			p.seenOpNames[name] = struct{}{}
			opName = name
		}
		if next, hasNext := p.peek(); hasNext && next == '(' {
			if !p.parseVariableDefinitions() {
				return false
			}
		}
		if !p.parseDirectives(false) {
			return false
		}
		sels, trunc, parsed := p.parseSelectionSetCaptured(p.captureLimit())
		if !parsed {
			return false
		}
		// GraphQL spec §5.2.1.1 (Operation Name Uniqueness): reject duplicate operation names across
		// all callers (both shadow validation and synthetic GraphQL trap) to prevent operation-name
		// smuggling.
		if opName != "" {
			for i := range p.operations {
				if p.operations[i].name == opName {
					return false
				}
			}
		}
		p.operations = append(p.operations, gqlParsedOp{kind: kw, name: opName, selections: sels, truncated: trunc})
		return true
	case "fragment":
		if len(p.fragments) >= maxGQLCapturedFields {
			return false
		}
		fragName, ok := p.parseName()
		if !ok || fragName == "on" {
			return false
		}
		if _, dup := p.fragments[fragName]; dup {
			return false
		}
		onKw, ok := p.parseName()
		if !ok || onKw != "on" {
			return false
		}
		if _, typeOK := p.parseName(); !typeOK {
			return false
		}
		if !p.parseDirectives(false) {
			return false
		}
		sels, trunc, parsed := p.parseSelectionSetCaptured(p.captureLimit())
		if !parsed {
			return false
		}
		if p.fragments == nil {
			p.fragments = make(map[string]gqlParsedFrag, 4)
		}
		p.fragments[fragName] = gqlParsedFrag{selections: sels, truncated: trunc}
		return true
	default:
		return false
	}
}

func (p *gqlDocParser) parseSelectionSet() bool {
	_, _, ok := p.parseSelectionSetCaptured(0)
	return ok
}

// parseSelectionSetCaptured parses a GraphQL selection set and captures at most captureDepth
// levels of field selections (2 = root fields + their direct children, which is all
// resolveRootFields reads). Once captureDepth reaches 0, deeper subtrees parse without
// allocating gqlSelField/gqlSelNode entries.
func (p *gqlDocParser) parseSelectionSetCaptured(captureDepth int) ([]gqlSelNode, bool, bool) {
	if p.depth >= maxGQLParseDepth || !p.consume('{') {
		return nil, false, false
	}
	p.depth++
	defer func() { p.depth-- }()
	count := 0
	truncated := false
	var nodes []gqlSelNode
	for {
		c, ok := p.peek()
		if !ok {
			return nil, false, false
		}
		if c == '}' {
			p.pos++
			return nodes, truncated, count > 0
		}
		selDepth := captureDepth
		if len(nodes) >= maxGQLCapturedFields {
			selDepth = 0
			if captureDepth > 0 {
				truncated = true
			}
		}
		node, selOK := p.parseSelectionCaptured(selDepth)
		if !selOK {
			return nil, false, false
		}
		if selDepth > 0 && (node.field != nil || node.spreadName != "" || len(node.inlineSpread) > 0 || node.truncated) {
			nodes = append(nodes, node)
		}
		count++
	}
}

func (p *gqlDocParser) parseSelectionCaptured(captureDepth int) (gqlSelNode, bool) {
	c, ok := p.peek()
	if !ok {
		return gqlSelNode{}, false
	}
	if c == '.' {
		if p.pos+2 >= len(p.src) || p.src[p.pos:p.pos+3] != "..." {
			return gqlSelNode{}, false
		}
		p.pos += 3
		next, hasNext := p.peek()
		if !hasNext {
			return gqlSelNode{}, false
		}
		if isGraphQLNameStart(next) {
			name, nameOK := p.parseName()
			if !nameOK {
				return gqlSelNode{}, false
			}
			if name == "on" {
				if _, typeOK := p.parseName(); !typeOK {
					return gqlSelNode{}, false
				}
				if !p.parseDirectives(false) {
					return gqlSelNode{}, false
				}
				inlineNodes, inlineTrunc, parsed := p.parseSelectionSetCaptured(captureDepth)
				if !parsed {
					return gqlSelNode{}, false
				}
				if captureDepth <= 0 {
					return gqlSelNode{}, true
				}
				return gqlSelNode{inlineSpread: inlineNodes, truncated: inlineTrunc}, true
			}
			if !p.parseDirectives(false) {
				return gqlSelNode{}, false
			}
			if captureDepth <= 0 {
				return gqlSelNode{}, true
			}
			return gqlSelNode{spreadName: name}, true
		}
		if !p.parseDirectives(false) {
			return gqlSelNode{}, false
		}
		inlineNodes, inlineTrunc, parsed := p.parseSelectionSetCaptured(captureDepth)
		if !parsed {
			return gqlSelNode{}, false
		}
		if captureDepth <= 0 {
			return gqlSelNode{}, true
		}
		return gqlSelNode{inlineSpread: inlineNodes, truncated: inlineTrunc}, true
	}
	firstName, ok := p.parseName()
	if !ok {
		return gqlSelNode{}, false
	}
	fieldName := firstName
	if p.consume(':') {
		realName, ok := p.parseName()
		if !ok {
			return gqlSelNode{}, false
		}
		fieldName = realName
	}
	if fieldName == "__schema" || fieldName == "__type" {
		p.sawIntrospection = true
	}
	var parsedArgs gqlParsedArgs
	if next, hasNext := p.peek(); hasNext && next == '(' {
		var okArgs bool
		parsedArgs, okArgs = p.parseArgumentsCaptured(false, p.captureArgs && captureDepth > 0)
		if !okArgs {
			return gqlSelNode{}, false
		}
	}
	if !p.parseDirectives(false) {
		return gqlSelNode{}, false
	}
	var (
		rawChildren []gqlSelNode
		truncated   bool
	)
	if next, hasNext := p.peek(); hasNext && next == '{' {
		// Capture only up to captureDepth levels of child selection nodes; deeper sub-selections
		// still validate syntactically via the non-capturing path and mark selectionTruncated so
		// callers never serve unprojected objects beyond the capture boundary.
		if captureDepth > 1 {
			childNodes, childTrunc, parsed := p.parseSelectionSetCaptured(captureDepth - 1)
			if !parsed {
				return gqlSelNode{}, false
			}
			rawChildren = childNodes
			truncated = childTrunc
		} else {
			if !p.parseSelectionSet() {
				return gqlSelNode{}, false
			}
			truncated = true
		}
	}
	if captureDepth > 0 {
		return gqlSelNode{
			field: &gqlSelField{
				responseKey:        firstName,
				fieldName:          fieldName,
				hasNameArg:         parsedArgs.hasNameArg,
				nameArgInvalid:     parsedArgs.nameArgInvalid,
				hasArgs:            parsedArgs.hasArgs,
				nameArg:            parsedArgs.nameArg,
				nameArgVar:         parsedArgs.nameArgVar,
				argsDigest:         parsedArgs.argsDigest,
				selectionTruncated: truncated,
				rawChildNodes:      rawChildren,
			},
		}, true
	}
	return gqlSelNode{}, true
}

type gqlNamedDigest struct {
	name   string
	digest [sha256.Size]byte
}

func hashGraphQLLeaf(tag byte, data string) [sha256.Size]byte {
	h := sha256.New()
	var hdr [9]byte
	hdr[0] = tag
	binary.BigEndian.PutUint64(hdr[1:], uint64(len(data)))
	_, _ = h.Write(hdr[:])
	_, _ = h.Write([]byte(data))
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out
}

func hashGraphQLNamedDigests(tag byte, items []gqlNamedDigest) [sha256.Size]byte {
	slices.SortFunc(items, func(a, b gqlNamedDigest) int {
		if c := strings.Compare(a.name, b.name); c != 0 {
			return c
		}
		return bytes.Compare(a.digest[:], b.digest[:])
	})
	h := sha256.New()
	var hdr [9]byte
	hdr[0] = tag
	binary.BigEndian.PutUint64(hdr[1:], uint64(len(items)))
	_, _ = h.Write(hdr[:])
	var lenBuf [8]byte
	for _, it := range items {
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(it.name)))
		_, _ = h.Write(lenBuf[:])
		_, _ = h.Write([]byte(it.name))
		_, _ = h.Write(it.digest[:])
	}
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out
}

func (p *gqlDocParser) parseArguments(constOnly bool) bool {
	_, ok := p.parseArgumentsCaptured(constOnly, false)
	return ok
}

func (p *gqlDocParser) parseArgumentsCaptured(constOnly, captureDigest bool) (gqlParsedArgs, bool) {
	if p.depth >= maxGQLParseDepth || !p.consume('(') {
		return gqlParsedArgs{}, false
	}
	p.depth++
	defer func() { p.depth-- }()
	var (
		count    int
		res      gqlParsedArgs
		argItems []gqlNamedDigest
	)
	for {
		c, ok := p.peek()
		if !ok {
			return gqlParsedArgs{}, false
		}
		if c == ')' {
			p.pos++
			if captureDigest && len(argItems) > 0 {
				res.hasArgs = true
				res.argsDigest = hashGraphQLNamedDigests('A', argItems)
			}
			return res, count > 0
		}
		argName, ok := p.parseName()
		if !ok || !p.consume(':') {
			return gqlParsedArgs{}, false
		}
		valCh, hasVal := p.peek()
		if !hasVal {
			return gqlParsedArgs{}, false
		}
		var valDigest [sha256.Size]byte
		if argName == "name" {
			if res.hasNameArg {
				res.nameArgInvalid = true
			}
			res.hasNameArg = true
			switch valCh {
			case '$':
				if constOnly {
					return gqlParsedArgs{}, false
				}
				p.pos++
				v, vok := p.parseName()
				if !vok {
					return gqlParsedArgs{}, false
				}
				res.nameArgVar = v
				if captureDigest {
					valDigest = hashGraphQLLeaf('$', v)
				}
			case '"':
				decoded, okStr := p.parseStringValueDecoded()
				if !okStr {
					return gqlParsedArgs{}, false
				}
				res.nameArg = decoded
				if captureDigest {
					valDigest = hashGraphQLLeaf('s', decoded)
				}
			default:
				res.nameArgInvalid = true
				var okVal bool
				valDigest, okVal = p.parseValueCaptured(constOnly, captureDigest)
				if !okVal {
					return gqlParsedArgs{}, false
				}
			}
		} else {
			var okVal bool
			valDigest, okVal = p.parseValueCaptured(constOnly, captureDigest)
			if !okVal {
				return gqlParsedArgs{}, false
			}
		}
		if captureDigest {
			argItems = append(argItems, gqlNamedDigest{name: argName, digest: valDigest})
		}
		count++
	}
}

// decodeGraphQLStringLiteral decodes a GraphQL single-line or block string literal per GraphQL
// spec §2.9.4 (including braced `\u{...}` Unicode escapes, UTF-16 surrogate pairs, and block-string
// common-indentation stripping + leading/trailing blank-line removal). Returns ok=false on any
// malformed escape or invalid Unicode scalar value.
func decodeGraphQLStringLiteral(raw string) (string, bool) {
	if !utf8.ValidString(raw) {
		return "", false
	}
	if strings.HasPrefix(raw, `"""`) && strings.HasSuffix(raw, `"""`) && len(raw) >= 6 {
		return decodeGraphQLBlockString(raw[3 : len(raw)-3]), true
	}
	if len(raw) < 2 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return "", false
	}
	inner := raw[1 : len(raw)-1]
	var b strings.Builder
	b.Grow(len(inner))
	for i := 0; i < len(inner); {
		c := inner[i]
		if c != '\\' {
			b.WriteByte(c)
			i++
			continue
		}
		if i+1 >= len(inner) {
			return "", false
		}
		switch inner[i+1] {
		case '"', '\\', '/':
			b.WriteByte(inner[i+1])
			i += 2
		case 'b':
			b.WriteByte('\b')
			i += 2
		case 'f':
			b.WriteByte('\f')
			i += 2
		case 'n':
			b.WriteByte('\n')
			i += 2
		case 'r':
			b.WriteByte('\r')
			i += 2
		case 't':
			b.WriteByte('\t')
			i += 2
		case 'u':
			if i+2 < len(inner) && inner[i+2] == '{' {
				end := strings.IndexByte(inner[i+3:], '}')
				if end <= 0 || end > 8 {
					return "", false
				}
				hexDigits := inner[i+3 : i+3+end]
				cp, err := strconv.ParseUint(hexDigits, 16, 32)
				if err != nil || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF) {
					return "", false
				}
				b.WriteRune(rune(cp))
				i += 3 + end + 1
				continue
			}
			if i+6 > len(inner) {
				return "", false
			}
			u1, err := strconv.ParseUint(inner[i+2:i+6], 16, 16)
			if err != nil {
				return "", false
			}
			if u1 >= 0xD800 && u1 <= 0xDBFF {
				// High surrogate must be immediately followed by a valid low surrogate `\uXXXX`.
				if i+12 > len(inner) || inner[i+6] != '\\' || inner[i+7] != 'u' {
					return "", false
				}
				u2, err2 := strconv.ParseUint(inner[i+8:i+12], 16, 16)
				if err2 != nil || u2 < 0xDC00 || u2 > 0xDFFF {
					return "", false
				}
				b.WriteRune(utf16.DecodeRune(rune(u1), rune(u2)))
				i += 12
				continue
			}
			if u1 >= 0xDC00 && u1 <= 0xDFFF {
				return "", false
			}
			b.WriteRune(rune(u1))
			i += 6
		default:
			return "", false
		}
	}
	return b.String(), true
}

func decodeGraphQLBlockString(raw string) string {
	// Per GraphQL spec §2.9.4 BlockStringValue: unescape `\"""`, normalize line terminators,
	// strip common indentation from lines[1:], and trim leading/trailing blank lines.
	s := strings.ReplaceAll(raw, `\"""`, `"""`)
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	lines := strings.Split(s, "\n")

	commonIndent := -1
	for _, line := range lines[1:] {
		indent := 0
		for indent < len(line) && (line[indent] == ' ' || line[indent] == '\t') {
			indent++
		}
		if indent < len(line) {
			if commonIndent < 0 || indent < commonIndent {
				commonIndent = indent
			}
		}
	}
	if commonIndent > 0 {
		for i := 1; i < len(lines); i++ {
			if len(lines[i]) >= commonIndent {
				lines[i] = lines[i][commonIndent:]
			} else {
				lines[i] = ""
			}
		}
	}
	isBlank := func(line string) bool {
		for i := 0; i < len(line); i++ {
			if line[i] != ' ' && line[i] != '\t' {
				return false
			}
		}
		return true
	}
	start := 0
	for start < len(lines) && isBlank(lines[start]) {
		start++
	}
	end := len(lines)
	for end > start && isBlank(lines[end-1]) {
		end--
	}
	return strings.Join(lines[start:end], "\n")
}

func (p *gqlDocParser) parseDirectives(constOnly bool) bool {
	for {
		c, ok := p.peek()
		if !ok || c != '@' {
			return true
		}
		p.pos++
		if _, ok := p.parseName(); !ok {
			return false
		}
		if next, hasNext := p.peek(); hasNext && next == '(' {
			if !p.parseArguments(constOnly) {
				return false
			}
		}
	}
}

func (p *gqlDocParser) parseVariableDefinitions() bool {
	if p.depth >= maxGQLParseDepth || !p.consume('(') {
		return false
	}
	p.depth++
	defer func() { p.depth-- }()
	count := 0
	for {
		c, ok := p.peek()
		if !ok {
			return false
		}
		if c == ')' {
			p.pos++
			return count > 0
		}
		if !p.consume('$') {
			return false
		}
		if _, ok := p.parseName(); !ok || !p.consume(':') || !p.parseType() {
			return false
		}
		if p.consume('=') {
			if !p.parseValue(true) {
				return false
			}
		}
		if !p.parseDirectives(true) {
			return false
		}
		count++
	}
}

func (p *gqlDocParser) parseType() bool {
	if p.depth >= maxGQLParseDepth {
		return false
	}
	c, ok := p.peek()
	if !ok {
		return false
	}
	if c == '[' {
		p.pos++
		p.depth++
		okType := p.parseType()
		p.depth--
		if !okType || !p.consume(']') {
			return false
		}
	} else {
		if _, ok := p.parseName(); !ok {
			return false
		}
	}
	_ = p.consume('!')
	return true
}

func (p *gqlDocParser) parseValue(constOnly bool) bool {
	_, ok := p.parseValueCaptured(constOnly, false)
	return ok
}

func (p *gqlDocParser) parseValueCaptured(constOnly, capture bool) ([sha256.Size]byte, bool) {
	var zero [sha256.Size]byte
	if p.depth >= maxGQLParseDepth {
		return zero, false
	}
	c, ok := p.peek()
	if !ok {
		return zero, false
	}
	switch {
	case c == '$':
		if constOnly {
			return zero, false
		}
		p.pos++
		name, ok := p.parseName()
		if !ok {
			return zero, false
		}
		if capture {
			return hashGraphQLLeaf('$', name), true
		}
		return zero, true
	case c == '"':
		start := p.pos
		if !p.parseStringValue() {
			return zero, false
		}
		if !capture {
			return zero, true
		}
		raw := p.src[start:p.pos]
		if decoded, okDecode := decodeGraphQLStringLiteral(raw); okDecode {
			return hashGraphQLLeaf('s', decoded), true
		}
		return hashGraphQLLeaf('r', raw), true
	case c == '-' || (c >= '0' && c <= '9'):
		start := p.pos
		if !p.parseNumberValue() {
			return zero, false
		}
		if capture {
			return hashGraphQLLeaf('n', p.src[start:p.pos]), true
		}
		return zero, true
	case c == '[':
		p.pos++
		p.depth++
		defer func() { p.depth-- }()
		var (
			h         hash.Hash
			elemCount uint64
		)
		if capture {
			h = sha256.New()
			_, _ = h.Write([]byte{'['})
		}
		for {
			next, hasNext := p.peek()
			if !hasNext {
				return zero, false
			}
			if next == ']' {
				p.pos++
				if !capture {
					return zero, true
				}
				var lenBuf [8]byte
				binary.BigEndian.PutUint64(lenBuf[:], elemCount)
				_, _ = h.Write(lenBuf[:])
				var out [sha256.Size]byte
				h.Sum(out[:0])
				return out, true
			}
			elem, okElem := p.parseValueCaptured(constOnly, capture)
			if !okElem {
				return zero, false
			}
			if capture {
				_, _ = h.Write(elem[:])
				elemCount++
			}
		}
	case c == '{':
		p.pos++
		p.depth++
		defer func() { p.depth-- }()
		var entries []gqlNamedDigest
		for {
			next, hasNext := p.peek()
			if !hasNext {
				return zero, false
			}
			if next == '}' {
				p.pos++
				if !capture {
					return zero, true
				}
				return hashGraphQLNamedDigests('{', entries), true
			}
			k, okKey := p.parseName()
			if !okKey || !p.consume(':') {
				return zero, false
			}
			v, okVal := p.parseValueCaptured(constOnly, capture)
			if !okVal {
				return zero, false
			}
			if capture {
				entries = append(entries, gqlNamedDigest{name: k, digest: v})
			}
		}
	case isGraphQLNameStart(c):
		name, ok := p.parseName()
		if !ok {
			return zero, false
		}
		if capture {
			return hashGraphQLLeaf('k', name), true
		}
		return zero, true
	default:
		return zero, false
	}
}

func isASCIIHex(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func (p *gqlDocParser) parseStringValue() bool {
	_, ok := p.scanStringValue(false)
	return ok
}

func (p *gqlDocParser) parseStringValueDecoded() (string, bool) {
	return p.scanStringValue(true)
}

func (p *gqlDocParser) scanStringValue(wantDecoded bool) (string, bool) {
	start := p.pos
	n := len(p.src)
	if p.pos+2 < n && p.src[p.pos:p.pos+3] == `"""` {
		p.pos += 3
		for p.pos < n {
			if p.src[p.pos] == '\\' && p.pos+3 < n && p.src[p.pos+1:p.pos+4] == `"""` {
				p.pos += 4
				continue
			}
			if p.pos+2 < n && p.src[p.pos:p.pos+3] == `"""` {
				p.pos += 3
				raw := p.src[start:p.pos]
				if !utf8.ValidString(raw) {
					return "", false
				}
				if !wantDecoded {
					return "", true
				}
				return decodeGraphQLBlockString(raw[3 : len(raw)-3]), true
			}
			p.pos++
		}
		return "", false
	}
	p.pos++
	for p.pos < n {
		c := p.src[p.pos]
		if c == '\\' {
			if p.pos+1 >= n {
				return "", false
			}
			esc := p.src[p.pos+1]
			switch esc {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
				p.pos += 2
			case 'u':
				if p.pos+2 < n && p.src[p.pos+2] == '{' {
					j := p.pos + 3
					digits := 0
					for j < n && isASCIIHex(p.src[j]) && digits < 8 {
						j++
						digits++
					}
					if digits == 0 || j >= n || p.src[j] != '}' {
						return "", false
					}
					p.pos = j + 1
				} else {
					if p.pos+6 > n {
						return "", false
					}
					for k := p.pos + 2; k < p.pos+6; k++ {
						if !isASCIIHex(p.src[k]) {
							return "", false
						}
					}
					p.pos += 6
				}
			default:
				return "", false
			}
			continue
		}
		if c == '"' {
			p.pos++
			return decodeGraphQLStringLiteral(p.src[start:p.pos])
		}
		if c == '\n' || c == '\r' {
			return "", false
		}
		p.pos++
	}
	return "", false
}

func (p *gqlDocParser) parseNumberValue() bool {
	n := len(p.src)
	if p.pos < n && p.src[p.pos] == '-' {
		p.pos++
	}
	if p.pos >= n || p.src[p.pos] < '0' || p.src[p.pos] > '9' {
		return false
	}
	if p.src[p.pos] == '0' {
		p.pos++
		if p.pos < n && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
			return false
		}
	} else {
		for p.pos < n && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
			p.pos++
		}
	}
	if p.pos < n && p.src[p.pos] == '.' {
		p.pos++
		if p.pos >= n || p.src[p.pos] < '0' || p.src[p.pos] > '9' {
			return false
		}
		for p.pos < n && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
			p.pos++
		}
	}
	if p.pos < n && (p.src[p.pos] == 'e' || p.src[p.pos] == 'E') {
		p.pos++
		if p.pos < n && (p.src[p.pos] == '+' || p.src[p.pos] == '-') {
			p.pos++
		}
		if p.pos >= n || p.src[p.pos] < '0' || p.src[p.pos] > '9' {
			return false
		}
		for p.pos < n && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
			p.pos++
		}
	}
	// GraphQL spec §2.9.1/§2.9.2 forbids a NameStart or '.' immediately following a number token.
	if p.pos < n && (p.src[p.pos] == '.' || isGraphQLNameStart(p.src[p.pos])) {
		return false
	}
	return true
}

// skipGraphQLTrivia skips UTF-8 BOM (U+FEFF), whitespace, commas, and `#` comments terminated by LF or CR (GraphQL spec §2.1.3).
func skipGraphQLTrivia(src string, i int) int {
	n := len(src)
	for i < n {
		if i+2 < n && src[i] == 0xef && src[i+1] == 0xbb && src[i+2] == 0xbf {
			i += 3
			continue
		}
		c := src[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ',' {
			i++
			continue
		}
		if c == '#' {
			for i < n && src[i] != '\n' && src[i] != '\r' {
				i++
			}
			continue
		}
		break
	}
	return i
}

func isGraphQLNameStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

func isGraphQLNameContinue(c byte) bool {
	return isGraphQLNameStart(c) || (c >= '0' && c <= '9')
}
