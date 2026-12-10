package authz

import (
	"net/http"
	"slices"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

func TestHARRecordsSkippedRoutes(t *testing.T) {
	u, err := target.Parse("http://app.test:3000/")
	if err != nil {
		t.Fatal(err)
	}
	har := `{
  "log": {
    "entries": [
      {
        "request": {
          "method": "GET",
          "url": "http://app.test:3000/api/items",
          "headers": [{"name": "Cookie", "value": "sid=aaa"}]
        },
        "response": {"content": {"text": "{}"}}
      },
      {
        "request": {
          "method": "GET",
          "url": "http://app.test:3000/rest/user/change-password?new=secret-pw",
          "headers": [{"name": "Cookie", "value": "sid=aaa"}]
        },
        "response": {"content": {"text": "{}"}}
      }
    ]
  }
}`
	h, err := ParseHAR([]byte(har), u)
	if err != nil {
		t.Fatal(err)
	}
	wantAction := SkippedRoute{Method: http.MethodGet, Path: "/rest/user/change-password", Cause: report.UntestedActionGet, Detail: ActionReason("/rest/user/change-password")}
	if !slices.Contains(h.Skipped, wantAction) {
		t.Fatalf("HAR.Skipped = %#v, want %#v (without query!)", h.Skipped, wantAction)
	}

	// Sweep drops must record canonical template paths and typed causes.
	h.AddSweepRoutes([]SpecRoute{
		{Path: "/owners/{owner}/repos", Params: []SpecParam{{Name: "owner", In: "path", Required: true}}},
		{Path: "/fetch", Params: []SpecParam{{Name: "callback", In: "query", Required: true, Format: "uri", Example: "https://example.com"}}},
		{Path: "/broken/{id}", Unreadable: true},
	}, "/api")

	for _, want := range []SkippedRoute{
		{Method: http.MethodGet, Path: "/api/owners/{owner}/repos", Cause: report.UntestedNoID, Detail: "no recorded ID for owner"},
		{Method: http.MethodGet, Path: "/api/fetch", Cause: report.UntestedURLParam, Detail: "parameter callback asks for a URL"},
		{Method: http.MethodGet, Path: "/api/broken/{id}", Cause: report.UntestedUnreadableParam, Detail: "unreadable parameter"},
	} {
		if !slices.Contains(h.Skipped, want) {
			t.Errorf("HAR.Skipped = %#v, missing %#v", h.Skipped, want)
		}
	}
}

func TestWritesRecordsSkippedLockoutRoutes(t *testing.T) {
	u, err := target.Parse("http://app.test:3000/")
	if err != nil {
		t.Fatal(err)
	}
	har := `{
  "log": {
    "entries": [
      {
        "request": {
          "method": "POST",
          "url": "http://app.test:3000/user/login?next=/home",
          "headers": [],
          "postData": {"mimeType": "application/json", "text": "{\"user\":\"a\"}"}
        },
        "response": {"status": 200, "content": {"text": "{}"}}
      },
      {
        "request": {
          "method": "POST",
          "url": "http://app.test:3000/api/items",
          "headers": [],
          "postData": {"mimeType": "application/json", "text": "{\"name\":\"x\"}"}
        },
        "response": {"status": 201, "content": {"text": "{\"id\":1}"}}
      }
    ]
  }
}`
	w, err := ParseWrites([]byte(har), u)
	if err != nil {
		t.Fatal(err)
	}
	want := SkippedRoute{Method: http.MethodPost, Path: "/user/login", Cause: report.UntestedLockoutWrite, Detail: lockoutReason(http.MethodPost, "/user/login")}
	if !slices.Contains(w.Skipped, want) {
		t.Fatalf("Writes.Skipped = %#v, want %#v", w.Skipped, want)
	}
}
