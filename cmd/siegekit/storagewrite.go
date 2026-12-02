package main

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/Gobbuwu/SiegeKit/internal/backend"
	"github.com/Gobbuwu/SiegeKit/internal/target"
	"github.com/Gobbuwu/SiegeKit/internal/urlcheck"
)

// storageWrite runs the storage write test; tests replace it.
var storageWrite = backend.WriteStorage

// writeTestFiles is the phrase a person types before the first upload
// (ADR 0058 item 4).
const writeTestFiles = "write test files"

// confirmStorage shows the files and asks, in a terminal only: the host
// name (or, for hosted Firebase Storage, each bucket name) when the
// storage is not on this machine, then the phrase. No flag skips either;
// a program that drives a pseudo-terminal can type them (ADR 0044). It
// returns the audit entry's verification and confirmed values, or the
// reason the test does not run.
func (o *urlScan) confirmStorage(a urlcheck.StorageAsk, stdout io.Writer) (verification, confirmed, reason string) {
	st, kind, locs, left := a.Storage, a.Kind, a.Locs, a.Left
	if !stdinIsTerminal() {
		return "", "", fmt.Sprintf("it uploads files to the app's storage, so a person must type %q in a terminal; run this command yourself (an AI assistant should ask you to). No flag skips this", writeTestFiles)
	}
	verification = "loopback"
	switch {
	case !a.Remote:
	case st.Hosted():
		var typed []string
		for _, b := range bucketsOf(locs) {
			fmt.Fprintf(stdout, "%s writes to the bucket %s on %s, which every Firebase project shares. Type the bucket name (%s) to confirm it is this app's and you may write to it: ", backend.StorageID, b, st.URL.Host, b)
			line, _ := o.in.ReadString('\n')
			if strings.TrimSuffix(strings.ToLower(strings.TrimSpace(line)), "/") != strings.ToLower(b) && strings.TrimSpace(line) != "gs://"+b {
				return "", "", fmt.Sprintf("the typed bucket name did not match %q", b)
			}
			typed = append(typed, b)
		}
		verification, confirmed = "typed bucket name", strings.Join(typed, " ")
	case a.BackendConfirmed != "" && a.BackendConfirmed == st.URL.Host:
		verification, confirmed = "typed storage host (for backend-live)", st.URL.Host
	default:
		fmt.Fprintf(stdout, "%s writes to %s, which is not on this machine. Type its host name (%s) to confirm it is this app's storage and you may write to it: ", backend.StorageID, st.URL.Origin(), st.URL.Host)
		line, _ := o.in.ReadString('\n')
		if !target.Confirmed(st.URL, line) {
			return "", "", fmt.Sprintf("the typed host name did not match %q", st.URL.Host)
		}
		verification, confirmed = "typed storage host", st.URL.Host
	}
	fmt.Fprintf(stdout, "%s will upload one %d-byte text file (%q) to each of these %d location(s) in %s, read it back, and delete it:\n", backend.StorageID, len(backend.TestContent), backend.TestContent, len(locs), kind)
	for _, l := range locs {
		fmt.Fprintf(stdout, "  %s\n", l.Where(kind))
	}
	if left > 0 {
		fmt.Fprintf(stdout, "  (%d more location(s) over the %d-file limit are not tested)\n", left, backend.MaxFiles)
	}
	fmt.Fprintf(stdout, "Where the rules allow the upload but refuse the delete, the file stays, and SiegeKit lists it for you to delete. An upload and a delete can also start the app's own storage triggers, such as functions that resize images, record uploads or send messages; SiegeKit does not see or delete what they create. Type %q to upload them: ", writeTestFiles)
	line, _ := o.in.ReadString('\n')
	if strings.TrimSpace(line) != writeTestFiles {
		return "", "", fmt.Sprintf("not confirmed: %q was not typed", writeTestFiles)
	}
	return verification + " + typed phrase", confirmed, ""
}

func bucketsOf(locs []backend.Location) []string {
	var out []string
	for _, l := range locs {
		if !slices.Contains(out, l.Bucket) {
			out = append(out, l.Bucket)
		}
	}
	return out
}
