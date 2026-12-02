package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Gobbuwu/SiegeKit/internal/backend"
	"github.com/Gobbuwu/SiegeKit/internal/checks"
	"github.com/Gobbuwu/SiegeKit/internal/openapi"
)

// backendCheck runs the backend-live check, and keyCheck the one GET that
// shows a project accepts SIEGEKIT_SUPABASE_KEY; tests replace them.
var (
	backendCheck = backend.Check
	keyCheck     = backend.KeyAccepted
)

// readSource reads --source before any request (answers 1a and 6a). The
// first file that is a valid OpenAPI or Swagger spec is kept for
// Schemathesis.
func readSource(dir string) (*checks.Source, *openapi.Spec, error) {
	st, err := os.Stat(dir)
	if err != nil {
		return nil, nil, err
	}
	if !st.IsDir() {
		return nil, nil, fmt.Errorf("%s is not a directory", dir)
	}
	s, err := checks.ReadSource(context.Background(), dir)
	if err != nil {
		return nil, nil, err
	}
	for _, f := range s.Specs {
		if format, err := openapi.Check(f.Data); err == nil {
			return &s, &openapi.Spec{Data: f.Data, Format: format, Source: filepath.Join(dir, filepath.FromSlash(f.Rel))}, nil
		}
	}
	return &s, nil, nil
}
