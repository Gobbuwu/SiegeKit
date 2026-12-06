package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"syscall"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/errkind"
)

// failPath is a path whose request fakeSend makes come to o.
func failPath(o errkind.Outcome) string { return "/fail/" + strconv.Itoa(int(o)) }

// fakeSend is the own checks' session transport in these tests (checkSend):
// a failPath comes to its outcome, and any other request is answered 200.
// The fake checks send through it, so each row counts what they stand in
// for as the real checks' sessions would (plan 03b).
func fakeSend(_ context.Context, _ egress.Config, _, path string, _ http.Header, _ []byte, _ int64) (*egress.Answer, error) {
	n, err := strconv.Atoi(strings.TrimPrefix(path, "/fail/"))
	if err != nil {
		return &egress.Answer{Status: 200}, nil
	}
	switch errkind.Outcome(n) {
	case errkind.ServerError:
		return &egress.Answer{Status: 502}, nil
	case errkind.TryAgain:
		return &egress.Answer{Status: 429}, nil
	case errkind.TooLarge:
		return &egress.Answer{Status: 200}, fmt.Errorf("%w 1 bytes", egress.ErrTooLarge)
	case errkind.Timeout:
		return nil, fmt.Errorf("dial: %w", context.DeadlineExceeded)
	case errkind.Refused:
		return nil, fmt.Errorf("dial: %w", syscall.ECONNREFUSED)
	case errkind.Reset:
		return nil, fmt.Errorf("read: %w", syscall.ECONNRESET)
	case errkind.ToolGaveUp:
		return nil, context.Canceled
	case errkind.NotSent:
		return nil, fmt.Errorf("refused: %w", errkind.ErrNotSent)
	}
	return nil, io.ErrUnexpectedEOF // errkind.NoAnswer
}

// sendOn stands in for a check's requests on sess: n the target answers,
// then one coming to each of fail.
func sendOn(sess *egress.Session, n int, fail ...errkind.Outcome) {
	for range n {
		sess.Send(context.Background(), http.MethodGet, "/", nil, nil, 1) // #nosec G104 -- counted by the session
	}
	for _, o := range fail {
		ctx, cancel := context.WithCancel(context.Background())
		if o == errkind.ToolGaveUp {
			cancel()
		}
		sess.Send(ctx, http.MethodGet, failPath(o), nil, nil, 1) // #nosec G104 -- counted by the session
		cancel()
	}
}
