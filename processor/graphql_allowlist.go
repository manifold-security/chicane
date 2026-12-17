package processor

import "strings"

const (
	maxGQLAllowlistDefinitions = 128
	maxGQLAllowlistPerSetCap   = 256
	maxGQLAllowlistTotalNodes  = 2048
)

type gqlAllowlistNode struct {
	responseKey  string
	fieldName    string
	spreadName   string
	inlineSpread []gqlAllowlistNode
	overflow     bool
}

type gqlAllowlistOp struct {
	kind       string
	name       string
	selections []gqlAllowlistNode
}

// validateGraphQLRootFieldAllowlist validates every root field selected by the target operation
// (including inline and named fragment spreads, prior to any responseKey alias merging) without
// silently truncating large selection sets. Oversized selection sets inside fragments that are
// never spread at the mutation root do not cause false rejection; if the selected mutation's root
// walk hits a fragment cycle, an overflowed selection set, or >maxGQLCapturedFields distinct root
// response keys, valid is false so callers fail closed with 400.
func validateGraphQLRootFieldAllowlist(src, operationName string, allowed map[string]struct{}) (badField string, valid bool) {
	opName := strings.TrimSpace(operationName)
	p := gqlDocParser{src: src}
	var ops []gqlAllowlistOp
	frags := make(map[string][]gqlAllowlistNode, 4)
	totalNodes := 0

	parseRootSet := func() ([]gqlAllowlistNode, bool) {
		var parseNodes func() ([]gqlAllowlistNode, bool)
		parseNodes = func() ([]gqlAllowlistNode, bool) {
			if p.depth >= maxGQLParseDepth || !p.consume('{') {
				return nil, false
			}
			p.depth++
			defer func() { p.depth-- }()
			var nodes []gqlAllowlistNode
			overflowMarked := false
			countInSet := 0
			for {
				c, ok := p.peek()
				if !ok {
					return nil, false
				}
				if c == '}' {
					p.pos++
					return nodes, countInSet > 0
				}
				totalNodes++
				if totalNodes > maxGQLAllowlistTotalNodes {
					return nil, false
				}
				countInSet++
				capture := countInSet <= maxGQLAllowlistPerSetCap
				if !capture && !overflowMarked {
					nodes = append(nodes, gqlAllowlistNode{overflow: true})
					overflowMarked = true
				}
				if c == '.' {
					if p.pos+2 >= len(p.src) || p.src[p.pos:p.pos+3] != "..." {
						return nil, false
					}
					p.pos += 3
					next, hasNext := p.peek()
					if !hasNext {
						return nil, false
					}
					if isGraphQLNameStart(next) {
						name, nameOK := p.parseName()
						if !nameOK {
							return nil, false
						}
						if name == "on" {
							if _, typeOK := p.parseName(); !typeOK || !p.parseDirectives(false) {
								return nil, false
							}
							if capture {
								inlineNodes, parsed := parseNodes()
								if !parsed {
									return nil, false
								}
								nodes = append(nodes, gqlAllowlistNode{inlineSpread: inlineNodes})
							} else if !p.parseSelectionSet() {
								return nil, false
							}
							continue
						}
						if !p.parseDirectives(false) {
							return nil, false
						}
						if capture {
							nodes = append(nodes, gqlAllowlistNode{spreadName: name})
						}
						continue
					}
					if !p.parseDirectives(false) {
						return nil, false
					}
					if capture {
						inlineNodes, parsed := parseNodes()
						if !parsed {
							return nil, false
						}
						nodes = append(nodes, gqlAllowlistNode{inlineSpread: inlineNodes})
					} else if !p.parseSelectionSet() {
						return nil, false
					}
					continue
				}
				firstName, ok := p.parseName()
				if !ok {
					return nil, false
				}
				fieldName := firstName
				if p.consume(':') {
					realName, nameOK := p.parseName()
					if !nameOK {
						return nil, false
					}
					fieldName = realName
				}
				if next, hasNext := p.peek(); hasNext && next == '(' {
					if !p.parseArguments(false) {
						return nil, false
					}
				}
				if !p.parseDirectives(false) {
					return nil, false
				}
				if next, hasNext := p.peek(); hasNext && next == '{' {
					if !p.parseSelectionSet() {
						return nil, false
					}
				}
				if capture {
					nodes = append(nodes, gqlAllowlistNode{responseKey: firstName, fieldName: fieldName})
				}
			}
		}
		return parseNodes()
	}

	defCount := 0
	for {
		p.skipTrivia()
		if p.pos >= len(p.src) {
			break
		}
		if defCount >= maxGQLAllowlistDefinitions {
			return "", false
		}
		c, ok := p.peek()
		if !ok {
			return "", false
		}
		if c == '{' {
			sels, parsed := parseRootSet()
			if !parsed {
				return "", false
			}
			ops = append(ops, gqlAllowlistOp{kind: "query", selections: sels})
			defCount++
			continue
		}
		kw, ok := p.parseName()
		if !ok {
			return "", false
		}
		switch kw {
		case "query", "mutation", "subscription":
			name := ""
			if next, hasNext := p.peek(); hasNext && isGraphQLNameStart(next) {
				parsedName, nameOK := p.parseName()
				if !nameOK {
					return "", false
				}
				name = parsedName
			}
			if next, hasNext := p.peek(); hasNext && next == '(' {
				if !p.parseVariableDefinitions() {
					return "", false
				}
			}
			if !p.parseDirectives(false) {
				return "", false
			}
			sels, parsed := parseRootSet()
			if !parsed {
				return "", false
			}
			if name != "" {
				for i := range ops {
					if ops[i].name == name {
						return "", false
					}
				}
			}
			ops = append(ops, gqlAllowlistOp{kind: kw, name: name, selections: sels})
		case "fragment":
			fragName, nameOK := p.parseName()
			if !nameOK || fragName == "on" {
				return "", false
			}
			if _, dup := frags[fragName]; dup {
				return "", false
			}
			onKw, onOK := p.parseName()
			if !onOK || onKw != "on" {
				return "", false
			}
			if _, typeOK := p.parseName(); !typeOK || !p.parseDirectives(false) {
				return "", false
			}
			sels, parsed := parseRootSet()
			if !parsed {
				return "", false
			}
			frags[fragName] = sels
		default:
			return "", false
		}
		defCount++
	}

	if len(ops) == 0 {
		return "", false
	}
	var selected *gqlAllowlistOp
	if opName != "" {
		for i := range ops {
			if ops[i].name == opName {
				selected = &ops[i]
				break
			}
		}
		if selected == nil {
			return "", false
		}
	} else {
		if len(ops) > 1 {
			return "", false
		}
		selected = &ops[0]
	}

	if selected.kind != "mutation" {
		return "", false
	}

	steps := maxGQLResolveNodeSteps
	activeFrags := make(map[string]bool, len(frags))
	completedFrags := make(map[string]bool, len(frags))
	seenResponseKeys := make(map[string]struct{}, 8)
	leafCount := 0
	firstBadField := ""
	var walk func(nodes []gqlAllowlistNode) bool
	walk = func(nodes []gqlAllowlistNode) bool {
		for _, node := range nodes {
			if steps <= 0 || node.overflow {
				return false
			}
			steps--
			switch {
			case node.fieldName != "":
				leafCount++
				if _, seen := seenResponseKeys[node.responseKey]; !seen {
					if len(seenResponseKeys) >= maxGQLCapturedFields {
						return false
					}
					seenResponseKeys[node.responseKey] = struct{}{}
				}
				if node.fieldName == "__typename" {
					continue
				}
				if _, ok := allowed[node.fieldName]; !ok && firstBadField == "" {
					firstBadField = node.fieldName
				}
			case node.spreadName != "":
				fragNodes, exists := frags[node.spreadName]
				if !exists || activeFrags[node.spreadName] {
					return false
				}
				if completedFrags[node.spreadName] {
					continue
				}
				activeFrags[node.spreadName] = true
				ok := walk(fragNodes)
				delete(activeFrags, node.spreadName)
				if !ok {
					return false
				}
				completedFrags[node.spreadName] = true
			case len(node.inlineSpread) > 0:
				if !walk(node.inlineSpread) {
					return false
				}
			}
		}
		return true
	}

	if !walk(selected.selections) || leafCount == 0 {
		return "", false
	}
	return firstBadField, true
}
