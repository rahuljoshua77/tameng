package api

import (
	"github.com/rahuljoshua77/tameng/internal/soc/event"
	"github.com/rahuljoshua77/tameng/internal/soc/rules"
	"github.com/rahuljoshua77/tameng/internal/soc/store"
	"github.com/rahuljoshua77/tameng/internal/soc/wire"
)

var (
	holeQ  = []string{"q: text in the identifier, package or machine", "host: one machine", "priority: now, soon, planned or low", "status: open (without it), accepted, resolved or all"}
	paging = []string{"limit: at most 500, 50 without it", "offset: how many to skip"}
	times  = []string{"range: for example 24h or 7d, ending now", "from: RFC 3339", "to: RFC 3339"}
	eventQ = append([]string{"source", "agent", "host", "dataset", "category", "action", "outcome", "src: source address", "dst: destination address", "ip: either of them", "user", "q: text", "field.NAME: value of any other field, * at the end as wildcard"}, times...)
)

func join(l ...[]string) (out []string) {
	for _, x := range l {
		out = append(out, x...)
	}
	return out
}

func (a *API) routes() []route {
	return []route{
		// People and sessions
		{"POST", "/login", everybody, "Log in and get a session cookie", loginIn{}, meOut{}, (*call).login, nil},
		{"POST", "/logout", viewers, "End the session", nil, nil, (*call).logout, nil},
		{"GET", "/me", viewers | Ingest | Enforcer | Agent, "Who the credentials belong to", nil, meOut{}, (*call).me, nil},
		{"POST", "/me/password", viewers, "Change the own password", passwordIn{}, nil, (*call).setPassword, nil},
		{"POST", "/me/totp", viewers, "Propose a secret for the second factor", nil, totpOut{}, (*call).newTOTP, nil},
		{"PUT", "/me/totp", viewers, "Confirm the second factor with a code", totpIn{}, nil, (*call).setTOTP, nil},
		{"DELETE", "/me/totp", viewers, "Remove the second factor", totpIn{}, nil, (*call).setTOTP, nil},
		{"GET", "/users", Admin, "List users", nil, List[store.User]{}, (*call).users, nil},
		{"POST", "/users", Admin, "Create a user with a first password", userIn{}, userOut{}, (*call).addUser, nil},
		{"PUT", "/users/{id}", Admin, "Change the role, or lock out; what is not sent stays as it is", userChange{}, keysOut{}, (*call).setUser, nil},
		{"POST", "/users/{id}/password", Admin, "Set a new first password", nil, userOut{}, (*call).resetPassword, nil},
		{"DELETE", "/users/{id}/totp", Admin, "Remove the second factor of somebody who has lost it", nil, nil, (*call).resetTOTP, nil},
		{"DELETE", "/users/{id}", Admin, "Remove a user", nil, keysOut{}, (*call).dropUser, []string{"revoke_keys: 1 also revokes the API keys that the user has made"}},
		{"GET", "/keys", Admin, "List API keys", nil, List[store.Key]{}, (*call).keys, nil},
		{"POST", "/keys", Admin, "Create an API key; it is shown once", keyIn{}, tokenOut{}, (*call).addKey, nil},
		{"DELETE", "/keys/{id}", Admin, "Revoke an API key", nil, nil, (*call).dropKey, nil},

		// Overview
		{"GET", "/overview", viewers, "The state of everything at a glance", nil, overviewOut{}, (*call).overview, times},
		{"GET", "/series", viewers, "A counter over time", nil, map[string][]store.Point{}, (*call).series, join([]string{"name: events, dataset, source, country, intel, login, network, http, web_attack, alerts, failed", "lines: how many labels"}, times)},
		{"GET", "/sums", viewers, "A counter added up for each label", nil, List[store.Count]{}, (*call).sums, times},

		// Events
		{"GET", "/events", viewers, "Search events, newest first", nil, eventsOut{}, (*call).events, join(eventQ, []string{"limit", "cursor: from the previous answer"})},
		{"GET", "/events/top", viewers, "The most frequent values of a field", nil, List[store.Count]{}, (*call).topEvents, join([]string{"field", "limit"}, eventQ)},
		{"GET", "/events/histogram", viewers, "Matching events over time", nil, List[store.Point]{}, (*call).histogram, eventQ},
		{"GET", "/events/live", viewers, "New events as server-sent events", nil, nil, (*call).live, eventQ[:13]},
		{"GET", "/events/{id}", viewers, "One event with all fields and the original record", nil, event.Event{}, (*call).event, nil},

		// Alerts and incidents
		{"GET", "/alerts", viewers, "List alerts", nil, List[store.Alert]{}, (*call).alerts, join([]string{"rule: identifiers with commas, * at the end as wildcard", "level: the lowest", "q", "src", "user", "host"}, times, paging)},
		{"GET", "/alerts/{id}", viewers, "One alert with its events", nil, alertOut{}, (*call).alert, nil},
		{"GET", "/incidents", viewers, "List incidents, the most urgent first", nil, List[store.Incident]{}, (*call).incidents, join([]string{"status: open, or one or more of new, investigating, contained and closed, with commas", "assignee: a name, or nobody", "verdict", "level: the lowest", "q", "entity", "kind: of the entity", "order: risk or newest"}, paging)},
		{"GET", "/incidents/{id}", viewers, "Everything about one incident", nil, incidentOut{}, (*call).incident, nil},
		{"PATCH", "/incidents/{id}", analysts, "Assign, judge, escalate or close", store.Change{}, store.Incident{}, (*call).changeIncident, nil},
		{"POST", "/incidents/{id}/notes", analysts, "Add a note", noteIn{}, nil, (*call).addNote, nil},
		{"GET", "/incidents/{id}/report", viewers, "Export a report", nil, nil, (*call).report, []string{"format: markdown or json"}},

		// Rules
		{"GET", "/rules", viewers, "List rules with their results", nil, List[ruleOut]{}, (*call).rules, nil},
		{"GET", "/rules/{id}", viewers, "One rule with text, versions and tests", nil, ruleFull{}, (*call).rule, nil},
		{"POST", "/rules/check", analysts, "Check rules and run their tests without saving", sourceIn{}, rules.Report{}, (*call).checkRule, nil},
		{"POST", "/rules/replay", analysts, "Try rules on stored events", replayIn{}, rules.Replay{}, (*call).replay, nil},
		{"POST", "/rules", analysts, "Save own rules, in the Sigma format", sourceIn{}, rules.Report{}, (*call).saveRule, nil},
		{"PUT", "/rules/{id}/enabled", analysts, "Switch a rule on or off", onIn{}, nil, (*call).enableRule, nil},
		{"DELETE", "/rules/{id}", analysts, "Remove an own rule", nil, nil, (*call).dropRule, nil},
		{"GET", "/coverage", viewers, "ATT&CK techniques with rules and alerts", nil, coverageOut{}, (*call).coverage, nil},
		{"GET", "/exceptions", viewers, "List exceptions from rules", nil, List[store.Exception]{}, (*call).exceptions, nil},
		{"POST", "/exceptions", analysts, "Keep a rule quiet for something harmless", exceptionIn{}, idOut{}, (*call).addException, nil},
		{"DELETE", "/exceptions/{id}", analysts, "Remove an exception", nil, nil, (*call).dropException, nil},
		{"GET", "/decoders", viewers, "List built-in and own decoders", nil, decodersOut{}, (*call).decoders, nil},
		{"POST", "/decoders", analysts, "Save an own decoder", decoderIn{}, nil, (*call).saveDecoder, nil},
		{"POST", "/decoders/try", analysts, "See what becomes of a line", tryIn{}, event.Event{}, (*call).try, nil},
		{"DELETE", "/decoders/{id}", analysts, "Remove an own decoder", nil, nil, (*call).dropDecoder, nil},

		// Response
		{"GET", "/actions", viewers, "List measures", nil, List[store.Action]{}, (*call).actions, join([]string{"status: one or more, with commas", "kind", "q", "incident"}, paging)},
		{"GET", "/actions/kinds", viewers, "Which measures exist", nil, nil, (*call).kinds, nil},
		{"POST", "/actions", analysts, "Propose a measure, or carry it out with the right role", actionIn{}, store.Action{}, (*call).addAction, nil},
		{"POST", "/actions/{id}/approve", responders, "Let a proposal run, with a note if you like", reasonIn{}, store.Action{}, (*call).approve, nil},
		{"POST", "/actions/{id}/reject", responders, "Refuse a proposal", reasonIn{}, store.Action{}, (*call).reject, nil},
		{"POST", "/actions/{id}/undo", responders, "Take a measure back", nil, store.Action{}, (*call).undo, nil},
		{"GET", "/policies", viewers, "List response policies", nil, List[store.Policy]{}, (*call).policies, nil},
		{"POST", "/policies", Admin, "Create or change a response policy", store.Policy{}, idOut{}, (*call).savePolicy, nil},
		{"DELETE", "/policies/{id}", Admin, "Remove a response policy", nil, nil, (*call).dropPolicy, nil},
		{"GET", "/allowlist", viewers, "List what may never be hit", nil, List[store.Allowed]{}, (*call).allowlist, nil},
		{"POST", "/allowlist", responders, "Protect a network, user or machine, and take back what hits it now", store.Allowed{}, allowOut{}, (*call).allow, nil},
		{"DELETE", "/allowlist/{id}", responders, "Remove a protection", nil, nil, (*call).disallow, nil},
		{"GET", "/decisions", viewers, "List what enforcers refuse", nil, List[store.Decision]{}, (*call).decisions, join([]string{"all: 1 also shows what has ended", "q"}, paging)},
		{"GET", "/channels", viewers, "List notification channels", nil, List[store.Channel]{}, (*call).channels, nil},
		{"POST", "/channels", Admin, "Create or change a notification channel", channelIn{}, idOut{}, (*call).saveChannel, nil},
		{"POST", "/channels/{id}/test", Admin, "Send a test message", nil, nil, (*call).testChannel, nil},
		{"DELETE", "/channels/{id}", Admin, "Remove a notification channel", nil, nil, (*call).dropChannel, nil},

		// Holes of installed packages
		{"GET", "/vulnerabilities", viewers, "Holes of installed packages, the most urgent first", nil, List[store.Vulnerability]{}, (*call).vulnerabilities, join(holeQ, paging)},
		{"GET", "/vulnerabilities/summary", viewers, "How many holes are open, where, and how fresh the lists are", nil, vulnerabilitySummary{}, (*call).vulnerabilityCounts, nil},
		{"GET", "/vulnerabilities/export", viewers, "The same list as CSV, at most 10,000 rows", nil, nil, (*call).exportVulnerabilities, holeQ},
		{"POST", "/vulnerabilities/{id}/accept", analysts, "Accept the risk of a hole for a while, with a reason", acceptIn{}, nil, (*call).acceptVulnerability, nil},
		{"DELETE", "/vulnerabilities/{id}/accept", analysts, "Take the acceptance back", nil, nil, (*call).unacceptVulnerability, nil},

		// Intelligence
		{"GET", "/feeds", viewers, "List intelligence feeds and their state", nil, feedsOut{}, (*call).feeds, nil},
		{"POST", "/feeds", Admin, "Create or change a feed", feedIn{}, idOut{}, (*call).saveFeed, nil},
		{"POST", "/feeds/{id}/sync", analysts, "Fetch a feed now", nil, syncOut{}, (*call).sync, nil},
		{"DELETE", "/feeds/{id}", Admin, "Remove a feed with its indicators", nil, nil, (*call).dropFeed, nil},
		{"GET", "/indicators", viewers, "Search indicators", nil, List[store.Indicator]{}, (*call).indicators, join([]string{"kind: ip, network, domain, url or hash", "q", "feed"}, paging)},
		{"GET", "/reputation", viewers, "What is known here about an address, domain or checksum", nil, reputationOut{}, (*call).reputation, []string{"value"}},
		{"POST", "/reputation/ask", analysts, "Ask the configured reputation services", valueIn{}, nil, (*call).ask, nil},

		// Machines
		{"GET", "/agents", viewers, "List agents", nil, List[agentOut]{}, (*call).agents, nil},
		{"PUT", "/agents/{id}/enabled", Admin, "Accept or refuse an agent", onIn{}, nil, (*call).enableAgent, nil},
		{"DELETE", "/agents/{id}", Admin, "Forget an agent that is refused", nil, nil, (*call).dropAgent, nil},
		{"GET", "/enrollments", Admin, "List tokens with which agents can join", nil, List[store.Enrollment]{}, (*call).enrollments, nil},
		{"POST", "/enrollments", Admin, "Create a token with which agents can join; it is shown once", enrollmentIn{}, tokenOut{}, (*call).addEnrollment, nil},
		{"DELETE", "/enrollments/{id}", Admin, "Make a token useless", nil, nil, (*call).dropEnrollment, nil},
		{"GET", "/assets", viewers, "List machines and services", nil, List[store.Asset]{}, (*call).assets, join([]string{"q"}, paging)},
		{"GET", "/assets/{id}", viewers, "One machine with its inventory", nil, store.Asset{}, (*call).asset, nil},
		{"POST", "/assets", analysts, "Add a machine, or change its importance and owner", assetIn{}, idOut{}, (*call).saveAsset, nil},
		{"DELETE", "/assets/{id}", Admin, "Remove a machine from the inventory", nil, nil, (*call).dropAsset, nil},
		{"GET", "/sources", viewers, "List what delivers events", nil, List[store.Source]{}, (*call).sources, nil},
		{"PUT", "/sources", analysts, "Say after what silence somebody wants to know", silenceIn{}, nil, (*call).silence, nil},

		// The platform itself
		{"GET", "/system", viewers, "Health, throughput and problems", nil, nil, (*call).system, nil},
		{"GET", "/system/config", Admin, "The configuration in use, without secrets", nil, nil, (*call).config, nil},
		{"GET", "/system/settings", viewers, "Settings that can be changed here", nil, settingsOut{}, (*call).settings, nil},
		{"PUT", "/system/settings", Admin, "Change settings, except the pause of automatic measures", settingsIn{}, nil, (*call).changeSettings, nil},
		{"POST", "/system/pause", responders, "Stop all automatic measures at once, or allow them again", onIn{}, nil, (*call).pause, nil},
		{"POST", "/system/backup", Admin, "Write a backup on the server", nil, nil, (*call).backup, nil},
		{"GET", "/audit", Admin, "Who has done what", nil, List[store.Entry]{}, (*call).auditLog, join([]string{"actor", "action", "q"}, paging)},
		{"GET", "/audit/check", Admin, "Check that nobody has changed the audit log", nil, store.AuditState{}, (*call).checkAudit, nil},
		{"GET", "/dead-letters", analysts, "Records that could not be understood", nil, List[store.DeadLetter]{}, (*call).deadLetters, join([]string{"source", "q"}, paging)},
		{"POST", "/dead-letters/retry", analysts, "Process them again, for example with a new decoder", retryIn{}, nil, (*call).retry, nil},
		{"DELETE", "/dead-letters", Admin, "Remove all of them", nil, nil, (*call).dropDead, nil},
		{"GET", "/openapi.json", everybody, "This interface as an OpenAPI document", nil, nil, (*call).openapi, nil},

		// Programs
		{"POST", "/ingest", Ingest | Admin, "Deliver events, one record on each line; JSON arrays are accepted too", nil, ingestOut{}, (*call).ingest, []string{"format: a decoder, otherwise it is recognised", "host: the machine that the records are about", "zone: the time zone of times that do not say it, such as Asia/Jakarta or +07:00; otherwise UTC", "source: a name for this delivery"}},
		{"GET", "/enforce/decisions", Enforcer | Agent | Admin, "What to refuse, or what has changed since a number", nil, wire.Decisions{}, (*call).enforce, []string{"since: the number from the last answer"}},
		{"GET", "/enforce/blocklist", Enforcer | Admin, "Blocked addresses and networks as text, one on each line", nil, nil, (*call).blocklist, []string{"format: plain, nginx, haproxy or nftables"}},
		{"POST", "/agent/enroll", everybody, "Join with an enrollment token", wire.Enroll{}, wire.Enrolled{}, (*call).enroll, nil},
		{"POST", "/agent/events", Agent, "Deliver observations, one JSON object on each line", nil, ingestOut{}, (*call).agentEvents, nil},
		{"POST", "/agent/hello", Agent, "Report the state and fetch work", wire.Hello{}, wire.Orders{}, (*call).hello, nil},
		{"POST", "/agent/actions/{id}", Agent, "Report what became of a measure", wire.Result{}, nil, (*call).result, nil},
		{"POST", "/agent/vulnerabilities", Agent, "Report all holes of the installed packages", wire.Vulnerabilities{}, nil, (*call).agentVulnerabilities, nil},
	}
}

type idOut struct {
	ID int64 `json:"id"`
}

type onIn struct {
	On *bool `json:"on"`
}

type ingestOut struct {
	Accepted int `json:"accepted"`
}

// Entry is a route as others may see it.
type Entry struct {
	Method, Path string
	Roles        []string // empty = no login needed
	About        string
}

// Table lists all routes, for the documentation and for tests.
func Table() []Entry {
	var out []Entry
	for _, r := range (&API{}).routes() {
		e := Entry{Method: r.method, Path: r.path, About: r.about}
		for _, n := range []string{"viewer", "analyst", "responder", "admin", "ingest", "enforcer", "gateway", "agent"} {
			if r.need&roleNames[n] != 0 {
				e.Roles = append(e.Roles, n)
			}
		}
		out = append(out, e)
	}
	return out
}
