package openapi

import (
	"reflect"
	"strings"
	"testing"
)

func TestRoutesJSONAndYAML(t *testing.T) {
	tests := []struct {
		name   string
		format string
		doc    string
		want   []Route
	}{
		{
			name:   "openapi3 json with server base path and multiple methods",
			format: "json",
			doc: `{
  "openapi": "3.0.3",
  "servers": [{"url": "https://api.example.com/api/v1/"}],
  "paths": {
    "/orders/{id}": {
      "parameters": [{"name": "id", "in": "path"}],
      "get": {"responses": {"200": {"description": "ok"}}},
      "patch": {"responses": {"200": {"description": "ok"}}},
      "delete": {"responses": {"204": {"description": "deleted"}}}
    },
    "/users": {
      "get": {},
      "post": {},
      "summary": "ignored non-method key"
    },
    "//bad-host": {"get": {}},
    "/bad?q=1": {"get": {}},
    "/bad;jsessionid=secret": {"get": {}},
    "/bad\u001b[31m": {"get": {}},
    "/bad\u0007": {"get": {}},
    "/bad\u007f": {"get": {}}
  }
}`,
			want: []Route{
				{Method: "DELETE", Path: "/api/v1/orders/{id}"},
				{Method: "GET", Path: "/api/v1/orders/{id}"},
				{Method: "PATCH", Path: "/api/v1/orders/{id}"},
				{Method: "GET", Path: "/api/v1/users"},
				{Method: "POST", Path: "/api/v1/users"},
			},
		},
		{
			name:   "swagger2 yaml with basePath and root slash",
			format: "yaml",
			doc: `swagger: "2.0"
basePath: /v2
paths:
  /:
    get:
      responses: {}
  /login:
    post:
      responses: {}
    put:
      responses: {}
  /health:
    head:
      responses: {}
`,
			want: []Route{
				{Method: "GET", Path: "/v2/"},
				{Method: "HEAD", Path: "/v2/health"},
				{Method: "POST", Path: "/v2/login"},
				{Method: "PUT", Path: "/v2/login"},
			},
		},
		{
			name:   "root basePath keeps clean leading slash",
			format: "json",
			doc:    `{"openapi":"3.1.0","paths":{"/items":{"get":{},"options":{}},"/":{"get":{}}}}`,
			want: []Route{
				{Method: "GET", Path: "/"},
				{Method: "GET", Path: "/items"},
				{Method: "OPTIONS", Path: "/items"},
			},
		},
		{
			name:   "invalid format or malformed input returns nil",
			format: "toml",
			doc:    `{"openapi":"3.0.0","paths":{"/a":{"get":{}}}}`,
			want:   nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Routes([]byte(tc.doc), tc.format)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("Routes() = %#v, want %#v", got, tc.want)
			}
		})
	}
}

func TestRoutesCapsLargeSpec(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"openapi":"3.0.0","paths":{`)
	for i := range MaxRoutes + 25 {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`"/p`)
		// build unique path
		n := i
		if n == 0 {
			b.WriteByte('0')
		} else {
			var digits [10]byte
			k := len(digits)
			for n > 0 {
				k--
				digits[k] = byte('0' + n%10)
				n /= 10
			}
			b.Write(digits[k:])
		}
		b.WriteString(`":{"get":{}}`)
	}
	b.WriteString(`}}`)
	got := Routes([]byte(b.String()), "json")
	if len(got) != MaxRoutes {
		t.Fatalf("len(Routes) = %d, want %d", len(got), MaxRoutes)
	}
}
