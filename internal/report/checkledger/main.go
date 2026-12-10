// Command checkledger verifies report.json and ledger.json invariants in CI
// gate jobs.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/Gobbuwu/SiegeKit/internal/report"
)

func main() {
	reportPath := flag.String("report", "", "path to report.json")
	ledgerPath := flag.String("ledger", "", "path to ledger.json")
	forbidEnv := flag.String("forbid-env", "", "comma-separated env var names whose non-empty line values must not appear in ledger.json")
	flag.Parse()

	if *reportPath == "" || *ledgerPath == "" {
		fmt.Fprintln(os.Stderr, "checkledger: -report and -ledger are required")
		os.Exit(2)
	}
	rb, err := os.ReadFile(*reportPath) // #nosec G304 -- CI helper flag
	if err != nil {
		fmt.Fprintf(os.Stderr, "checkledger: read report: %v\n", err)
		os.Exit(1)
	}
	lb, err := os.ReadFile(*ledgerPath) // #nosec G304 -- CI helper flag
	if err != nil {
		fmt.Fprintf(os.Stderr, "checkledger: read ledger: %v\n", err)
		os.Exit(1)
	}
	var run report.Run
	if err := json.Unmarshal(rb, &run); err != nil {
		fmt.Fprintf(os.Stderr, "checkledger: decode report: %v\n", err)
		os.Exit(1)
	}
	var ledger report.Ledger
	if err := json.Unmarshal(lb, &ledger); err != nil {
		fmt.Fprintf(os.Stderr, "checkledger: decode ledger: %v\n", err)
		os.Exit(1)
	}
	errs := report.ValidateLedger(&run, &ledger)
	if *forbidEnv != "" {
		raw := string(lb)
		for _, name := range strings.Split(*forbidEnv, ",") {
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			for _, line := range strings.Split(os.Getenv(name), "\n") {
				_, val, ok := strings.Cut(line, ":")
				if !ok {
					continue
				}
				val = strings.TrimSpace(val)
				if val != "" && strings.Contains(raw, val) {
					errs = append(errs, fmt.Sprintf("ledger contains forbidden value from %s", name))
				}
			}
		}
	}
	if len(errs) > 0 {
		for _, e := range errs {
			fmt.Fprintln(os.Stderr, "checkledger:", e)
		}
		os.Exit(1)
	}
	fmt.Printf("ledger OK: %d route(s) (%+v)\n", ledger.TotalRoutes, ledger.Summary)
}
