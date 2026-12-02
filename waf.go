package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	coreset "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/debuglog"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/fsnotify/fsnotify"
)

// wafHolder lets the rules watcher swap the WAF while requests are using it. It holds nil when
// the WAF is off.
type wafHolder struct {
	p atomic.Pointer[wafBox]
}

type wafBox struct{ waf coraza.WAF }

func newWAFHolder(waf coraza.WAF) *wafHolder {
	h := &wafHolder{}
	h.Store(waf)
	return h
}

func (h *wafHolder) Load() coraza.WAF {
	if b := h.p.Load(); b != nil {
		return b.waf
	}
	return nil
}

func (h *wafHolder) Store(waf coraza.WAF) { h.p.Store(&wafBox{waf}) }

// initializeWAF sets up the Coraza WAF with the OWASP Core Rule Set and any custom rules.
//
// maxBody is the request body limit the WAF enforces in its own right (when blocking); it should
// match lugh's, so the two don't disagree about what is too large. Responses aren't inspected.
func initializeWAF(settings WAFSettings, maxBody int64) (coraza.WAF, error) {
	return initializeWAFWithSetup(settings, maxBody, "")
}

// initializeWAFWithSetup is initializeWAF with extra directives placed after lugh's own Core Rule
// Set settings and before the rules: the rule set's regression tests need some.
func initializeWAFWithSetup(settings WAFSettings, maxBody int64, setup string) (coraza.WAF, error) {
	if settings.ParanoiaLevel == 0 {
		settings.ParanoiaLevel = 1
	}
	if settings.AnomalyThreshold == 0 {
		settings.AnomalyThreshold = 5
	}
	if len(settings.AllowedMethods) == 0 {
		settings.AllowedMethods = defaultAllowedMethods
	}
	for _, m := range settings.AllowedMethods {
		if !validMethod(m) {
			return nil, fmt.Errorf("waf: %q is not an HTTP method", m)
		}
	}
	wafConfig := coraza.NewWAFConfig().
		// Errors only: at its default level the Core Rule Set logs several warnings for
		// every ordinary request, which would bury everything else in the journal.
		WithDebugLogger(debuglog.Default().WithLevel(debuglog.LevelError)).
		WithRequestBodyAccess()
	// One byte over lugh's own cap: Coraza refuses a body that reaches its limit, and a body of
	// exactly max_body_bytes is allowed.
	if maxBody > 0 && maxBody < int64(^uint32(0)>>1) {
		wafConfig = wafConfig.WithRequestBodyLimit(int(maxBody + 1))
	}

	// The recommended configuration sets SecRuleEngine DetectionOnly; block mode turns it on
	// after that, so a custom rules file can still decide otherwise.
	engine := "DetectionOnly"
	if settings.Mode == "block" {
		engine = "On"
	}
	directives := fmt.Sprintf(`
	Include @coraza.conf-recommended
	SecRuleEngine %s
	Include @crs-setup.conf.example
	SecAction "id:900000,phase:1,pass,nolog,setvar:tx.blocking_paranoia_level=%d"
	SecAction "id:900110,phase:1,pass,nolog,setvar:tx.inbound_anomaly_score_threshold=%d"
	SecAction "id:900200,phase:1,pass,nolog,setvar:'tx.allowed_methods=%s'"
	%s
	Include @owasp_crs/*.conf
	`, engine, settings.ParanoiaLevel, settings.AnomalyThreshold, strings.Join(settings.AllowedMethods, " "), setup)
	for _, r := range settings.ExcludeRules {
		directives += "SecRuleRemoveById " + r.String() + "\n"
	}
	wafConfig = wafConfig.WithDirectives(directives).WithRootFS(coreset.FS)

	// The custom rules are read here and handed over as text, not Included: the WAF's root
	// filesystem is the embedded Core Rule Set (WithRootFS above), and an Include of a path on disk
	// is opened in it and fails ("failed to readfile: … invalid argument"), so any rules file at all
	// stopped lugh starting.
	if settings.CustomRulesPath != "" {
		files, err := filepath.Glob(filepath.Join(settings.CustomRulesPath, "*.conf"))
		if err != nil {
			return nil, fmt.Errorf("custom rules: %w", err)
		}
		for _, file := range files {
			text, err := os.ReadFile(file)
			if err != nil {
				return nil, fmt.Errorf("custom rules: %w", err)
			}
			wafConfig = wafConfig.WithDirectives(string(text))
		}
	}

	waf, err := coraza.NewWAF(wafConfig)
	if err != nil {
		return nil, fmt.Errorf("error initializing WAF: %w", err)
	}
	return waf, nil
}

// watchRules reloads the WAF when a .conf file in the custom rules directory changes, until ctx
// ends. Changes are debounced: an editor saving a file fires several events, and each rebuild
// compiles the whole rule set.
func watchRules(ctx context.Context, dir string, rebuild func() (coraza.WAF, error), holder *wafHolder) {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		slog.Error("rules watcher", "err", err)
		return
	}
	defer watcher.Close()

	if err := watcher.Add(dir); err != nil {
		slog.Error("rules watcher", "dir", dir, "err", err)
		return
	}
	slog.Info("watching custom rules", "dir", dir)

	const settle = 500 * time.Millisecond
	timer := time.NewTimer(settle)
	timer.Stop()
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case event, ok := <-watcher.Events:
			if !ok {
				return
			}
			if filepath.Ext(event.Name) == ".conf" &&
				event.Op&(fsnotify.Write|fsnotify.Create|fsnotify.Remove|fsnotify.Rename) != 0 {
				timer.Reset(settle)
			}
		case <-timer.C:
			waf, err := rebuild()
			if err != nil {
				slog.Error("WAF rules not reloaded; keeping the previous rules", "err", err)
				continue
			}
			holder.Store(waf)
			slog.Info("WAF rules reloaded")
		case err, ok := <-watcher.Errors:
			if !ok {
				return
			}
			slog.Warn("rules watcher", "err", err)
		}
	}
}

// ruleRemover is what lets a location turn rules off for its own requests. Coraza's transaction
// has these methods but its public interface doesn't list them; a test checks they are there.
type ruleRemover interface {
	RemoveRuleByID(id int)
	RemoveRuleByIDRange(start, end int)
}

// detectionOnly reports whether rules would have blocked a request had the engine been on.
type detectionOnly interface {
	IsDetectionOnlyInterrupted() bool
}

// inspect runs the request's headers and body past the WAF. It answers the request and returns
// blocked=true if the WAF stops it. finish must be called once the request has been served: the
// body the backend reads may be the WAF's buffered copy, which finish releases. exclusions are
// rules skipped for this request's location; body is whether the WAF reads the request body.
// onBlock is called when a rule interrupts the request.
//
// The transaction is closed as soon as nothing needs it, rather than when the response ends: lugh
// never inspects responses, and an event stream or a long poll would otherwise hold a transaction,
// and every value its rules cached, for as long as the connection stays open. A room of phones
// holding streams all night held hundreds of megabytes that way. Only a request whose body the
// backend reads from the WAF's buffer keeps its transaction until finish.
func inspect(waf coraza.WAF, w http.ResponseWriter, r *http.Request, clientIP string, exclusions []ruleRange, body bool, onBlock func()) (blocked bool, finish func()) {
	tx := waf.NewTransaction()
	var interruption *types.Interruption
	var once sync.Once
	finish = func() {
		once.Do(func() {
			tx.ProcessLogging()
			logMatches(tx, interruption, r, clientIP)
			if err := tx.Close(); err != nil {
				slog.Warn("WAF transaction close", "err", err)
			}
		})
	}

	if len(exclusions) > 0 {
		remover, ok := tx.(ruleRemover)
		if !ok {
			// Fail closed: the location gets every rule, rather than none.
			slog.Error("WAF: this Coraza version can't exclude rules per location; applying all rules")
		} else {
			for _, e := range exclusions {
				if e.start == e.end {
					remover.RemoveRuleByID(e.start)
				} else {
					remover.RemoveRuleByIDRange(e.start, e.end)
				}
			}
		}
	}

	block := func(it *types.Interruption) (bool, func()) {
		interruption = it
		onBlock()
		status := it.Status
		if status == 0 {
			status = http.StatusForbidden
		}
		http.Error(w, "Request blocked by WAF", status)
		return true, finish
	}

	serverHost, serverPort, err := net.SplitHostPort(r.Host)
	if err != nil {
		serverHost, serverPort = r.Host, "80"
		if r.TLS != nil {
			serverPort = "443"
		}
	}
	_, clientPort, _ := net.SplitHostPort(r.RemoteAddr)
	cPort, _ := strconv.Atoi(clientPort)
	sPort, _ := strconv.Atoi(serverPort)

	// The real client, not a load balancer in front, so rules and logs see who it is.
	tx.ProcessConnection(clientIP, cPort, serverHost, sPort)
	tx.ProcessURI(r.URL.String(), r.Method, r.Proto)
	// Go moves Host out of the header map; the rule set expects to find it there.
	if r.Host != "" {
		tx.AddRequestHeader("Host", r.Host)
		tx.SetServerName(serverHost)
	}
	for name, values := range r.Header {
		for _, value := range values {
			tx.AddRequestHeader(name, value)
		}
	}
	// Go moves Transfer-Encoding out too, and rules check it (a GET with a chunked body, say).
	if len(r.TransferEncoding) > 0 {
		tx.AddRequestHeader("Transfer-Encoding", strings.Join(r.TransferEncoding, ", "))
	}
	if it := tx.ProcessRequestHeaders(); it != nil {
		return block(it)
	}

	// Every body, chunked ones included: skipping bodies without a Content-Length would let
	// anything through the WAF by leaving it off.
	buffered := false
	if body && hasBody(r) && tx.IsRequestBodyAccessible() {
		it, _, err := tx.ReadRequestBodyFrom(r.Body)
		if err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				http.Error(w, "Request body too large", http.StatusRequestEntityTooLarge)
			} else {
				http.Error(w, "Error reading request body", http.StatusBadRequest)
			}
			return true, finish
		}
		if it != nil {
			return block(it)
		}
		held, err := tx.RequestBodyReader()
		if err != nil {
			slog.Error("WAF body buffer", "err", err)
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return true, finish
		}
		// What the WAF buffered, then anything it didn't read, closing the original.
		r.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(held, r.Body), r.Body}
		buffered = true
	}

	// Phase 2 runs here, with or without a body; most of the rule set lives in it.
	it, err := tx.ProcessRequestBody()
	if err != nil {
		slog.Warn("WAF request body", "err", err)
	}
	if it != nil {
		return block(it)
	}
	if !buffered {
		// Nothing the backend reads belongs to the transaction: release it now.
		finish()
	}
	return false, finish
}

// maxLoggedData caps how much of the matched input a log line quotes.
const maxLoggedData = 120

// logMatches logs the rules a request matched, so false positives can be found and excluded: a
// warning when it was blocked (or would have been, in detect mode), and at info level when rules
// matched but the score stayed under the threshold. The rule set's bookkeeping (rules without a
// message, and its initialisation rules) is left out.
func logMatches(tx types.Transaction, it *types.Interruption, r *http.Request, clientIP string) {
	var matched []string
	var ids []int
	for _, m := range tx.MatchedRules() {
		id := m.Rule().ID()
		if m.Message() == "" || crsSetupRule(id) {
			continue
		}
		ids = append(ids, id)
		line := strconv.Itoa(id) + " " + m.Message()
		if data := m.Data(); data != "" {
			if len(data) > maxLoggedData {
				data = data[:maxLoggedData] + "…"
			}
			line += " [" + data + "]"
		}
		matched = append(matched, line)
	}

	wouldBlock := false
	if d, ok := tx.(detectionOnly); ok && it == nil {
		wouldBlock = d.IsDetectionOnlyInterrupted()
	}
	if it == nil && !wouldBlock && len(matched) == 0 {
		return
	}

	attrs := []any{"client", clientIP, "method", r.Method, "host", r.Host, "path", r.URL.Path,
		"rules", ruleIDs(ids), "matched", strings.Join(matched, "; ")}
	switch {
	case it != nil:
		slog.Warn("WAF blocked request", append(attrs, "status", it.Status, "by_rule", it.RuleID)...)
	case wouldBlock:
		slog.Warn("WAF would block request (detect mode)", attrs...)
	default:
		slog.Info("WAF rules matched below the blocking threshold", attrs...)
	}
}

// crsSetupRule says whether id is one of the Core Rule Set's initialisation rules (900000-901999),
// which match on every request to set things up and say nothing about the request.
func crsSetupRule(id int) bool { return id >= 900000 && id < 902000 }

func ruleIDs(ids []int) string {
	s := make([]string, len(ids))
	for i, id := range ids {
		s[i] = strconv.Itoa(id)
	}
	return strings.Join(s, ",")
}
