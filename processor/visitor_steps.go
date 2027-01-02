package processor

import (
	"slices"
	"strings"
)

// VisitorStep is one thing a visitor did. The dashboard turns the list into a sentence, such as
// "Looked for passwords, then tried to change data".
type VisitorStep string

const (
	StepSecrets     VisitorStep = "secrets"      // asked for a decoy file that usually holds passwords
	StepDecoy       VisitorStep = "decoy"        // asked for any other decoy
	StepEndless     VisitorStep = "endless"      // followed labyrinth pages
	StepFakeSite    VisitorStep = "fake_site"    // opened a decoy vhost
	StepReplay      VisitorStep = "replay"       // used a planted password
	StepWrite       VisitorStep = "write"        // sent a write that got a fake receipt
	StepFakePage    VisitorStep = "fake_page"    // got a fake answer to a read
	StepOriginWrite VisitorStep = "origin_write" // sent a write that reached the app, after being flagged
	StepBlocked     VisitorStep = "blocked"      // got an error page
)

// ponytail: matched by name. A decoy with an unusual file name counts as a plain decoy.
var secretFileHints = []string{
	".env", ".git/", ".aws", ".ssh", ".npmrc", ".pypirc", ".key", "id_rsa", "actuator/env", "credential",
	"database.yml", "password", "secret", "settings.py", "web.config", "wp-config",
}

const canaryReplayAction = "canary_token_replay"

// AddStep records what a request says about the visitor. Each step is kept once, in the order it
// first happened: GET /.env, GET /.git/config, POST /orders gives secrets, write.
func (s *LiveSessionSummary) AddStep(ev LiveActivityEvent) {
	step := s.stepFor(ev)
	if step == "" || slices.Contains(s.Steps, step) {
		return
	}
	s.Steps = append(s.Steps, step)
}

func (s *LiveSessionSummary) stepFor(ev LiveActivityEvent) VisitorStep {
	switch ev.Category {
	case "origin_pass":
		// Normal visitors send forms too, so a write only counts after a flag.
		if s.Tainted && isShadowWriteMethod(ev.Method) {
			return StepOriginWrite
		}
		return ""
	case "decoy", "probe":
		return decoyStep(ev.Path)
	case "labyrinth":
		// Observe mode notes the request but serves no page to follow.
		if isServedLabyrinthHopAction(ev.Action) {
			return StepEndless
		}
		return decoyStep(ev.Path)
	case "vhost":
		return StepFakeSite
	case "replay", "shadow":
		// The other replay actions are writes with a copied or padded body, without a planted password.
		if ev.Action == canaryReplayAction {
			return StepReplay
		}
		// Observe mode passes it on, and origin_pass tells that part.
		if ev.Mode == string(ModeObserve) {
			return ""
		}
		if isShadowWriteMethod(ev.Method) {
			return StepWrite
		}
		return StepFakePage
	case "block":
		return StepBlocked
	default:
		return ""
	}
}

func decoyStep(path string) VisitorStep {
	path = strings.ToLower(path)
	if slices.ContainsFunc(secretFileHints, func(hint string) bool { return strings.Contains(path, hint) }) {
		return StepSecrets
	}
	return StepDecoy
}
