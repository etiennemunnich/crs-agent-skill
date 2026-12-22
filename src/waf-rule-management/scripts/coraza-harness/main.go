// coraza-harness loads SecLang rules into OWASP Coraza, replays test requests and
// measures per-request evaluation time with and without the rules. Run by
// scripts/waf_probe.py (moved here from cve-rule-triage's tools/coraza-harness).
//
// Input (stdin, JSON): {"rules": "...", "requests": [{"name","method","uri","headers":{},"body"}], "iterations": 2000}
// Output (stdout, JSON): load error, per-request matched rule IDs and interruption, and timings.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime/debug"
	"sort"
	"strings"
	"time"

	"github.com/corazawaf/coraza/v3"
)

type Request struct {
	Name    string            `json:"name"`
	Method  string            `json:"method"`
	URI     string            `json:"uri"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
}

type Input struct {
	Rules      string    `json:"rules"`
	Requests   []Request `json:"requests"`
	Iterations int       `json:"iterations"`
}

type Result struct {
	Name        string `json:"name"`
	MatchedIDs  []int  `json:"matched_ids"`
	Interrupted bool   `json:"interrupted"`
	Status      int    `json:"status"`
}

type Output struct {
	CorazaVersion string    `json:"coraza_version"`
	LoadError     string    `json:"load_error,omitempty"`
	Results       []Result  `json:"results"`
	BaselineNsOp  float64   `json:"baseline_ns_per_request"`
	RulesNsOp     float64   `json:"with_rules_ns_per_request"`
	BaselineRuns  []float64 `json:"baseline_runs_ns"`
	RulesRuns     []float64 `json:"with_rules_runs_ns"`
	Iterations    int       `json:"iterations"`
	Rounds        int       `json:"rounds"`
}

const base = "SecRuleEngine On\nSecRequestBodyAccess On\n"

func newWAF(rules string) (coraza.WAF, error) {
	return coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(base + rules))
}

func run(waf coraza.WAF, r Request) Result {
	tx := waf.NewTransaction()
	defer tx.Close()
	tx.ProcessConnection("192.0.2.10", 40000, "198.51.100.1", 80)
	tx.ProcessURI(r.URI, r.Method, "HTTP/1.1")
	tx.AddRequestHeader("Host", "example.test")
	for k, v := range r.Headers {
		tx.AddRequestHeader(k, v)
	}
	it := tx.ProcessRequestHeaders()
	if it == nil && r.Body != "" {
		if _, _, err := tx.WriteRequestBody([]byte(r.Body)); err == nil {
			it, _ = tx.ProcessRequestBody()
		}
	} else if it == nil {
		it, _ = tx.ProcessRequestBody()
	}
	res := Result{Name: r.Name, MatchedIDs: []int{}}
	for _, m := range tx.MatchedRules() {
		res.MatchedIDs = append(res.MatchedIDs, m.Rule().ID())
	}
	sort.Ints(res.MatchedIDs)
	if it != nil {
		res.Interrupted, res.Status = true, it.Status
	}
	return res
}

func timeIt(waf coraza.WAF, reqs []Request, n int) float64 {
	start := time.Now()
	for i := 0; i < n; i++ {
		for _, r := range reqs {
			run(waf, r)
		}
	}
	return float64(time.Since(start).Nanoseconds()) / float64(n*len(reqs))
}

func median(xs []float64) float64 {
	c := append([]float64(nil), xs...)
	sort.Float64s(c)
	return c[len(c)/2]
}

func corazaVersion() string {
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, d := range bi.Deps {
			if d.Path == "github.com/corazawaf/coraza/v3" {
				return d.Version
			}
		}
	}
	return "unknown"
}

func main() {
	var in Input
	if err := json.NewDecoder(os.Stdin).Decode(&in); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if in.Iterations <= 0 {
		in.Iterations = 2000
	}
	out := Output{CorazaVersion: corazaVersion(), Iterations: in.Iterations, Rounds: 7, Results: []Result{}}
	waf, err := newWAF(in.Rules)
	if err != nil {
		out.LoadError = strings.TrimSpace(err.Error())
		json.NewEncoder(os.Stdout).Encode(out)
		return
	}
	empty, _ := newWAF("")
	for _, r := range in.Requests {
		out.Results = append(out.Results, run(waf, r))
	}
	if len(in.Requests) > 0 {
		timeIt(empty, in.Requests, 200) // warm up
		timeIt(waf, in.Requests, 200)
		// interleave rounds so drift affects both sides; report medians and every round
		for i := 0; i < out.Rounds; i++ {
			out.BaselineRuns = append(out.BaselineRuns, timeIt(empty, in.Requests, in.Iterations))
			out.RulesRuns = append(out.RulesRuns, timeIt(waf, in.Requests, in.Iterations))
		}
		out.BaselineNsOp, out.RulesNsOp = median(out.BaselineRuns), median(out.RulesRuns)
	}
	json.NewEncoder(os.Stdout).Encode(out)
}
