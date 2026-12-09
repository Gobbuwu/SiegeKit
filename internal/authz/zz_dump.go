package authz

// TEMPORARY (issue #119 measurement, removed before merge): dump every
// write replay's decision inputs to $SIEGEKIT_ZZ_DUMP (private, encrypted
// by the harness before it leaves the runner).

import (
	"encoding/json"
	"os"
)

func ZZDump(res WriteResult) {
	p := os.Getenv("SIEGEKIT_ZZ_DUMP")
	if p == "" {
		return
	}
	type ans struct {
		Status int
		Err    string
		Body   string
	}
	a := func(x Answer) ans { return ans{int(x.Status), x.Err, string(x.Body)} }
	var out []map[string]any
	for _, r := range res.Replays {
		sev, rep := r.Severity()
		m := map[string]any{
			"label": r.Label(), "who": r.Who, "tried": r.Tried, "action": r.Action, "sent": r.Sent,
			"recreated": r.Recreated, "recreateFailed": r.RecreateFailed, "create": r.Create != nil,
			"pageRead": r.PageRead, "read": r.Read, "readPath": r.ReadPath, "readSkipped": r.ReadSkipped,
			"noisy": r.Noisy, "readNamesCopy": r.ReadNamesCopy, "notSent": r.NotSent,
			"methodCheck": r.MethodCheck, "pageReads": r.PageReads, "pageCompared": r.pageCompared,
			"judge": r.judge(), "readResult": r.read(), "outcomeMatch": r.outcomeMatch(),
			"severity": sev, "reported": rep, "refutedBy": r.refutedBy(), "gone": r.Gone,
			"recordedStatus": r.RecordedStatus, "recordedRedirect": r.RecordedRedirect, "recordedBody": string(r.RecordedBody),
			"redirect": r.Redirect, "setCookie": r.SetCookie, "body": string(r.Body),
			"answer": a(r.Answer), "before": a(r.Before), "again": a(r.Again), "after": a(r.After),
			"settle": a(r.Settle), "control": a(r.Control), "page": a(r.Page),
		}
		if r.judge() == vUndetermined {
			m["proof"] = r.undeterminedProof()
		}
		if r.Read {
			m["readNote"] = r.readNote()
		}
		out = append(out, m)
	}
	b, _ := json.MarshalIndent(out, "", " ")
	_ = os.WriteFile(p, b, 0o600)
}
