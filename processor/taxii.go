package processor

import (
	"cmp"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	taxiiMediaType        = "application/taxii+json;version=2.1"
	stixMediaType         = "application/stix+json;version=2.1"
	taxiiCollectionAll    = "attackers"
	taxiiCollectionLured  = "attackers-lured"
	taxiiDefaultPageLimit = 100
	taxiiMaxPageLimit     = 500
)

type taxiiObjectRecord struct {
	id      string
	added   time.Time
	version string
	objType string
	raw     map[string]any
}

// TAXIIDiscoveryPayload returns the TAXII 2.1 discovery document advertising Chicane's read-only API root.
func TAXIIDiscoveryPayload() map[string]any {
	return map[string]any{
		"title":       "Chicane Threat Intelligence TAXII 2.1 Server",
		"description": "Read-only STIX 2.1 threat intelligence feed of confirmed decoy, canary, and payload-IOC adversaries.",
		"default":     "/taxii2/api/",
		"api_roots":   []string{"/taxii2/api/"},
	}
}

// TAXIIAPIRootPayload returns the TAXII 2.1 API root document.
func TAXIIAPIRootPayload() map[string]any {
	return map[string]any{
		"title":              "Chicane Threat Intelligence",
		"description":        "Confirmed attacker IP and payload indicators exported as STIX 2.1.",
		"versions":           []string{taxiiMediaType},
		"max_content_length": 10 * 1024 * 1024,
	}
}

// TAXIICollections returns the read-only TAXII 2.1 collections served by Chicane.
func TAXIICollections() []map[string]any {
	return []map[string]any{
		{
			"id":          taxiiCollectionAll,
			"title":       "Confirmed Attackers (All)",
			"description": "All confirmed decoy, replay, upload, and payload-IOC STIX 2.1 indicators.",
			"can_read":    true,
			"can_write":   false,
			"media_types": []string{stixMediaType},
		},
		{
			"id":          taxiiCollectionLured,
			"title":       "Confirmed Lured Attackers (Targeted Only)",
			"description": "High-precision subset containing only adversaries who interacted with planted lures, watermarked canaries, or cross-session replays (x_chicane_lured=true).",
			"can_read":    true,
			"can_write":   false,
			"media_types": []string{stixMediaType},
		},
	}
}

// TAXIICollectionByID returns the metadata object for a known TAXII 2.1 collection.
func TAXIICollectionByID(id string) (map[string]any, bool) {
	for _, col := range TAXIICollections() {
		if col["id"] == id {
			return col, true
		}
	}
	return nil, false
}

// BuildTAXIIObjectsEnvelope builds a paginated TAXII 2.1 objects or manifest envelope from snap.
func BuildTAXIIObjectsEnvelope(
	snap AttackerIntelSnapshot,
	payloadIOCs []PayloadIOCReport,
	r *http.Request,
	manifest bool,
) (envelope map[string]any, firstAdded, lastAdded string, statusCode int, errMsg string) {
	q := r.URL.Query()
	var addedAfter time.Time
	if rawAfter := strings.TrimSpace(q.Get("added_after")); rawAfter != "" {
		parsed, err := time.Parse(time.RFC3339Nano, rawAfter)
		if err != nil {
			return nil, "", "", http.StatusBadRequest, "added_after must be an RFC3339 timestamp"
		}
		addedAfter = parsed.UTC()
	}
	limit := taxiiDefaultPageLimit
	if rawLimit := strings.TrimSpace(q.Get("limit")); rawLimit != "" {
		n, err := strconv.Atoi(rawLimit)
		if err != nil || n < 1 {
			return nil, "", "", http.StatusBadRequest, "limit must be a positive integer"
		}
		limit = min(n, taxiiMaxPageLimit)
	}
	var hasCursor bool
	var cursorAdded time.Time
	var cursorID string
	legacyOffset := 0
	if rawNext := strings.TrimSpace(q.Get("next")); rawNext != "" {
		if decTS, decID, ok := decodeTAXIICursor(rawNext); ok {
			hasCursor = true
			cursorAdded = decTS
			cursorID = decID
		} else if n, intErr := strconv.Atoi(rawNext); intErr == nil && n >= 0 {
			// Accept legacy non-negative integer cursors during rolling upgrades.
			legacyOffset = n
		} else {
			return nil, "", "", http.StatusBadRequest, "next cursor is invalid"
		}
	}
	matchType := strings.TrimSpace(q.Get("match[type]"))

	_, stixBytes, err := FormatAttackerIntelWithIOCs(snap, payloadIOCs, "stix")
	if err != nil {
		return nil, "", "", http.StatusServiceUnavailable, err.Error()
	}
	var bundle struct {
		Objects []map[string]any `json:"objects"`
	}
	if err := json.Unmarshal(stixBytes, &bundle); err != nil {
		return nil, "", "", http.StatusInternalServerError, "failed to decode STIX bundle"
	}

	records := make([]taxiiObjectRecord, 0, len(bundle.Objects))
	for _, obj := range bundle.Objects {
		id, _ := obj["id"].(string)
		objType, _ := obj["type"].(string)
		modStr, _ := obj["modified"].(string)
		createdStr, _ := obj["created"].(string)
		// Prefer immutable created timestamp as date_added so repeat hits updating STIX modified
		// do not move already-paged indicators forward and cause pagination loops.
		tsStr := cmp.Or(createdStr, modStr)
		ts, parseErr := time.Parse(time.RFC3339Nano, tsStr)
		if parseErr != nil {
			ts = snap.GeneratedAt.UTC()
		}
		ts = ts.UTC()
		if !addedAfter.IsZero() && !ts.After(addedAfter) {
			continue
		}
		if hasCursor {
			cmpTS := ts.Compare(cursorAdded)
			if cmpTS < 0 || (cmpTS == 0 && id <= cursorID) {
				continue
			}
		}
		if matchType != "" && objType != matchType {
			continue
		}
		records = append(records, taxiiObjectRecord{
			id:      id,
			added:   ts,
			version: cmp.Or(modStr, createdStr, ts.Format(stixTimestampLayout)),
			objType: objType,
			raw:     obj,
		})
	}
	slices.SortFunc(records, func(a, b taxiiObjectRecord) int {
		if c := a.added.Compare(b.added); c != 0 {
			return c
		}
		return strings.Compare(a.id, b.id)
	})

	if legacyOffset >= len(records) {
		return map[string]any{"more": false}, "", "", http.StatusOK, ""
	}
	records = records[legacyOffset:]
	end := min(limit, len(records))
	page := records[:end]
	more := end < len(records)
	env := map[string]any{"more": more}
	if more {
		lastRec := page[len(page)-1]
		env["next"] = encodeTAXIICursor(lastRec.added, lastRec.id)
	}
	items := make([]any, 0, len(page))
	for _, rec := range page {
		if manifest {
			items = append(items, map[string]any{
				"id":         rec.id,
				"date_added": rec.added.Format(stixTimestampLayout),
				"version":    rec.version,
				"media_type": stixMediaType,
			})
		} else {
			items = append(items, rec.raw)
		}
	}
	env["objects"] = items
	if len(page) > 0 {
		firstAdded = page[0].added.Format(stixTimestampLayout)
		lastAdded = page[len(page)-1].added.Format(stixTimestampLayout)
	}
	return env, firstAdded, lastAdded, http.StatusOK, ""
}

// TAXIIMediaType returns the TAXII 2.1 Content-Type header value.
func TAXIIMediaType() string {
	return taxiiMediaType
}

func encodeTAXIICursor(added time.Time, id string) string {
	raw := added.UTC().Format(time.RFC3339Nano) + "|" + id
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

func decodeTAXIICursor(cur string) (time.Time, string, bool) {
	if len(cur) == 0 || len(cur) > 512 {
		return time.Time{}, "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(cur)
	if err != nil {
		return time.Time{}, "", false
	}
	tsPart, idPart, ok := strings.Cut(string(raw), "|")
	if !ok || idPart == "" {
		return time.Time{}, "", false
	}
	ts, err := time.Parse(time.RFC3339Nano, tsPart)
	if err != nil {
		return time.Time{}, "", false
	}
	return ts.UTC(), idPart, true
}

// WriteTAXIIError writes a TAXII 2.1 JSON error object.
func WriteTAXIIError(w http.ResponseWriter, status int, title, description string) {
	w.Header().Set("Content-Type", taxiiMediaType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"title":       title,
		"description": description,
		"http_status": fmt.Sprintf("%d", status),
	})
}

func killChainStageLabel(stage int) string {
	switch stage {
	case 0:
		return "recon"
	case 1:
		return "probe"
	case 2:
		return "exploit"
	case 3:
		return "harvest"
	case 4:
		return "pivot"
	case 5:
		return "contained"
	default:
		return "recon"
	}
}

func killChainStageForLiveEvent(ev LiveActivityEvent) int {
	switch ev.Category {
	case "shadow":
		return 5
	case "labyrinth":
		if ev.Depth >= 3 {
			return 5
		}
		return 4
	case "replay":
		if ev.CrossSession {
			return 4
		}
		return 3
	case "decoy":
		return 3
	case "vhost":
		return 3
	case "probe", "block":
		act := strings.ToLower(ev.Action)
		if strings.Contains(act, "upload") || strings.Contains(act, "ssrf") || strings.Contains(act, "cel") {
			return 2
		}
		return 1
	default:
		return 0
	}
}

// isLuredAttackerRecord reports whether an attacker intel record reflects targeted interaction
// with a planted lure, watermarked canary, cross-session replay, or decoy vhost rather than
// generic opportunistic internet scanning.
func isLuredAttackerRecord(rec AttackerIntelRecord) bool {
	if len(rec.LurePlacements) > 0 || len(rec.PlantIDs) > 0 || rec.CredentialConfirmed {
		return true
	}
	for _, r := range rec.Reasons {
		low := strings.ToLower(r)
		if strings.Contains(low, "canary") ||
			strings.Contains(low, "lure") ||
			strings.Contains(low, "watermark") ||
			strings.Contains(low, "decoy_vhost") ||
			strings.Contains(low, "cross_policy") ||
			strings.Contains(low, "synthetic_") ||
			strings.Contains(low, "labyrinth") ||
			strings.Contains(low, "shadow") {
			return true
		}
	}
	return false
}

func computeIntelKillChainStage(rec AttackerIntelRecord) int {
	stage := 0
	if rec.TrapDepth >= 3 {
		stage = 5
	}
	for _, r := range rec.Reasons {
		low := strings.ToLower(r)
		switch {
		case strings.Contains(low, "shadow") || strings.Contains(low, "phantom"):
			stage = max(stage, 5)
		case strings.Contains(low, "canary_token_replay") || strings.Contains(low, "watermark") || strings.Contains(low, "cross_policy"):
			stage = max(stage, 4)
		case strings.Contains(low, "canary") || strings.Contains(low, "decoy") || strings.Contains(low, "synthetic_"):
			stage = max(stage, 3)
		case strings.Contains(low, "upload") || strings.Contains(low, "ssrf") || strings.Contains(low, "exploit") || strings.Contains(low, "cel"):
			stage = max(stage, 2)
		default:
			stage = max(stage, 1)
		}
	}
	return stage
}
