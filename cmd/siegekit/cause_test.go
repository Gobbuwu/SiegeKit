package main

import (
	"fmt"
	"os"
	"testing"
)

// TestMain makes every scan in these tests fail when a check is skipped
// with no valid cause (ADR 0041), and gives the own checks' sessions the
// fake transport.
func TestMain(m *testing.M) {
	badCause = func(ids []string) { panic(fmt.Sprintf("skipped with no valid cause: %v", ids)) }
	// The own checks are fakes that send through fakeSend (session_test.go).
	checkSend = fakeSend
	os.Exit(m.Run())
}
