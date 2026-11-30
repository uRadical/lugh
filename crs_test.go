package main

// The OWASP Core Rule Set's own regression tests, replayed through lugh: each test's raw request
// goes over TCP to a real lugh server (so Go's HTTP parsing applies, as in production) and the
// rules the WAF matched are checked against what the test expects.
//
// The tests aren't vendored. To run them:
//
//	curl -sL https://github.com/coreruleset/coreruleset/archive/refs/tags/v4.16.0.tar.gz | tar xz
//	LUGH_CRS_TESTS=$PWD/coreruleset-4.16.0/tests/regression go test -run TestCoreRuleSet -v
//
// Use the release matching the coraza-coreruleset module in go.mod. Tests that fail for known
// reasons are listed in testdata/crs-known-failures.txt; anything else failing fails the run.
// LUGH_CRS_WRITE_KNOWN=1 rewrites that list from the current results.

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
	"gopkg.in/yaml.v3"
)

const crsKnownFailures = "testdata/crs-known-failures.txt"

// The configuration the rule set's tests are written for (tests/regression/README.md).
const crsTestSetup = `SecAction "id:900005,phase:1,nolog,pass,ctl:ruleEngine=DetectionOnly,ctl:ruleRemoveById=910000,` +
	`setvar:tx.blocking_paranoia_level=4,setvar:tx.crs_validate_utf8_encoding=1,setvar:tx.arg_name_length=100,` +
	`setvar:tx.arg_length=400,setvar:tx.total_arg_length=64000,setvar:tx.max_num_args=255,` +
	`setvar:tx.max_file_size=64100,setvar:tx.combined_file_sizes=65535"`

type crsFile struct {
	RuleID int       `yaml:"rule_id"`
	Tests  []crsTest `yaml:"tests"`
}

type crsTest struct {
	TestID int        `yaml:"test_id"`
	Stages []crsStage `yaml:"stages"`
}

type crsStage struct {
	Input  crsInput  `yaml:"input"`
	Output crsOutput `yaml:"output"`
}

type crsInput struct {
	Method              *string           `yaml:"method"`
	URI                 *string           `yaml:"uri"`
	Version             *string           `yaml:"version"`
	Headers             map[string]string `yaml:"headers"`
	Data                string            `yaml:"data"`
	EncodedRequest      string            `yaml:"encoded_request"`
	AutocompleteHeaders *bool             `yaml:"autocomplete_headers"`
}

type crsOutput struct {
	Status int    `yaml:"status"`
	Log    crsLog `yaml:"log"`
	// Older tests put these at the top level.
	ExpectIDs   []int `yaml:"expect_ids"`
	NoExpectIDs []int `yaml:"no_expect_ids"`
}

type crsLog struct {
	ExpectIDs   []int `yaml:"expect_ids"`
	NoExpectIDs []int `yaml:"no_expect_ids"`
}

func (o crsOutput) expect() []int   { return append(slices.Clone(o.Log.ExpectIDs), o.ExpectIDs...) }
func (o crsOutput) noExpect() []int { return append(slices.Clone(o.Log.NoExpectIDs), o.NoExpectIDs...) }

type crsOverrides struct {
	TestOverrides []struct {
		RuleID  int       `yaml:"rule_id"`
		TestIDs []int     `yaml:"test_ids"`
		Output  crsOutput `yaml:"output"`
	} `yaml:"test_overrides"`
}

// recordingWAF passes every transaction's matched rule IDs to record when it closes.
type recordingWAF struct {
	coraza.WAF
	record chan []int
}

func (w recordingWAF) NewTransaction() types.Transaction {
	return recordingTx{w.WAF.NewTransaction(), w.record}
}

func (w recordingWAF) NewTransactionWithID(id string) types.Transaction {
	return recordingTx{w.WAF.NewTransactionWithID(id), w.record}
}

type recordingTx struct {
	types.Transaction
	record chan []int
}

func (tx recordingTx) Close() error {
	var ids []int
	for _, m := range tx.MatchedRules() {
		ids = append(ids, m.Rule().ID())
	}
	tx.record <- ids
	return tx.Transaction.Close()
}

func TestCoreRuleSet(t *testing.T) {
	dir := os.Getenv("LUGH_CRS_TESTS")
	if dir == "" {
		t.Skip("set LUGH_CRS_TESTS to the rule set's tests/regression directory (see crs_test.go)")
	}

	captureLogs(t) // every test request is logged as a match; keep that out of the output

	// The rule set's own method policy, which its tests are written against (lugh's default adds
	// PUT, PATCH and DELETE).
	settings := WAFSettings{Enabled: true, Mode: "detect", ParanoiaLevel: 4, AllowedMethods: []string{"GET", "HEAD", "POST", "OPTIONS"}}
	waf, err := initializeWAFWithSetup(settings, defaultMaxBodyBytes, crsTestSetup)
	if err != nil {
		t.Fatal(err)
	}
	record := make(chan []int, 16)
	backend := echoBackend(t)
	config := Config{Locations: []LocationConfig{{Path: "/", ProxyPass: backend.URL}}}
	config.applyDefaults()
	p, err := newProxy(config, newWAFHolder(recordingWAF{waf, record}), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	server := httptest.NewServer(p)
	defer server.Close()
	addr := strings.TrimPrefix(server.URL, "http://")

	overrides := loadCRSOverrides(t, filepath.Join(dir, "coraza-overrides.yaml"))

	files, err := filepath.Glob(filepath.Join(dir, "tests", "REQUEST-*", "*.yaml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no tests under %s: %v", dir, err)
	}

	var failed, passed []string
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var f crsFile
		if err := yaml.Unmarshal(data, &f); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		for _, test := range f.Tests {
			name := fmt.Sprintf("%d-%d", f.RuleID, test.TestID)
			ok := true
			for _, stage := range test.Stages {
				out := stage.Output
				if o, found := overrides[name]; found {
					out = o
				}
				if msg := runCRSStage(addr, stage.Input, out, record); msg != "" {
					ok = false
					if os.Getenv("LUGH_CRS_VERBOSE") != "" {
						t.Logf("%s: %s", name, msg)
					}
				}
			}
			if ok {
				passed = append(passed, name)
			} else {
				failed = append(failed, name)
			}
		}
	}

	total := len(passed) + len(failed)
	t.Logf("Core Rule Set regression tests: %d of %d pass (%.1f%%)", len(passed), total, 100*float64(len(passed))/float64(total))

	if os.Getenv("LUGH_CRS_WRITE_KNOWN") != "" {
		sort.Strings(failed)
		content := "# Core Rule Set regression tests that fail through lugh, as rule-test. Regenerate with\n" +
			"# LUGH_CRS_WRITE_KNOWN=1 (see crs_test.go). Each one should have a reason it can't pass.\n" +
			strings.Join(failed, "\n") + "\n"
		if err := os.WriteFile(crsKnownFailures, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}

	known := make(map[string]bool)
	if data, err := os.ReadFile(crsKnownFailures); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			line, _, _ = strings.Cut(line, "#") // a reason follows #
			if line = strings.TrimSpace(line); line != "" {
				known[line] = true
			}
		}
	}
	for _, name := range failed {
		if !known[name] {
			t.Errorf("regression: %s fails (run with LUGH_CRS_VERBOSE=1 for why)", name)
		}
	}
	for _, name := range passed {
		if known[name] {
			t.Logf("now passes, remove from %s: %s", crsKnownFailures, name)
		}
	}
}

func loadCRSOverrides(t *testing.T, path string) map[string]crsOutput {
	t.Helper()
	out := make(map[string]crsOutput)
	data, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	var o crsOverrides
	if err := yaml.Unmarshal(data, &o); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	for _, ov := range o.TestOverrides {
		for _, id := range ov.TestIDs {
			out[fmt.Sprintf("%d-%d", ov.RuleID, id)] = ov.Output
		}
	}
	return out
}

// runCRSStage sends one request and returns why it failed, or "".
func runCRSStage(addr string, in crsInput, out crsOutput, record chan []int) string {
	for len(record) > 0 { // anything left from a request that timed out
		<-record
	}

	raw, err := crsRawRequest(in)
	if err != nil {
		return err.Error()
	}
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		return err.Error()
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(raw); err != nil {
		return err.Error()
	}
	status := 0
	if resp, err := http.ReadResponse(bufio.NewReader(conn), nil); err == nil {
		status = resp.StatusCode
		resp.Body.Close()
	}

	// The WAF never saw a request net/http refused (400, 505 and such); wait briefly for it.
	wait := 2 * time.Second
	if status == 0 || status >= 400 && status != http.StatusForbidden {
		wait = 100 * time.Millisecond
	}
	var matched []int
	reached := false
	select {
	case matched = <-record:
		reached = true
	case <-time.After(wait):
	}

	expect, noExpect := out.expect(), out.noExpect()
	if !reached {
		// Refused before the WAF: the request never got to the backend, which is what a test
		// expecting a detection wants, and a test expecting none can't have wanted it refused.
		if len(expect) > 0 || out.Status == status {
			return ""
		}
		return fmt.Sprintf("answered %d by net/http without reaching the WAF", status)
	}
	for _, id := range expect {
		if !slices.Contains(matched, id) {
			return fmt.Sprintf("expected rule %d; matched %v (status %d)", id, matched, status)
		}
	}
	for _, id := range noExpect {
		if slices.Contains(matched, id) {
			return fmt.Sprintf("rule %d matched but shouldn't have", id)
		}
	}
	if len(expect) == 0 && len(noExpect) == 0 && out.Status != 0 && out.Status != status {
		return fmt.Sprintf("status %d, want %d", status, out.Status)
	}
	return ""
}

func crsRawRequest(in crsInput) ([]byte, error) {
	if in.EncodedRequest != "" {
		return base64.StdEncoding.DecodeString(in.EncodedRequest)
	}
	str := func(p *string, def string) string {
		if p == nil {
			return def
		}
		return *p
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s %s\r\n", str(in.Method, "GET"), str(in.URI, "/"), str(in.Version, "HTTP/1.1"))

	names := make([]string, 0, len(in.Headers))
	for name := range in.Headers {
		names = append(names, name)
	}
	sort.Strings(names)
	has := func(h string) bool {
		for _, n := range names {
			if strings.EqualFold(n, h) {
				return true
			}
		}
		return false
	}
	for _, name := range names {
		fmt.Fprintf(&b, "%s: %s\r\n", name, in.Headers[name])
	}
	if in.AutocompleteHeaders == nil || *in.AutocompleteHeaders {
		if in.Data != "" && !has("Content-Length") && !has("Transfer-Encoding") {
			fmt.Fprintf(&b, "Content-Length: %d\r\n", len(in.Data))
		}
		if !has("Connection") {
			b.WriteString("Connection: close\r\n")
		}
	}
	b.WriteString("\r\n")
	b.WriteString(in.Data)
	return []byte(b.String()), nil
}
