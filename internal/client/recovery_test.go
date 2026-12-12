package client

import (
	"errors"
	"os"
	"testing"
	"time"
)

func TestRecoverSession(t *testing.T) {
	for _, tc := range []struct {
		name     string
		outcomes []error
		want     error
	}{
		{"restored", []error{sessionLost{errSourceLost}, os.ErrDeadlineExceeded, nil}, nil},
		{"initial timeout", []error{os.ErrDeadlineExceeded}, os.ErrDeadlineExceeded},
		{"server disconnected", []error{ErrDisconnected}, ErrDisconnected},
	} {
		t.Run(tc.name, func(t *testing.T) {
			called := 0
			err := recoverSession(t.Context(), time.Millisecond, func() error {
				if called >= len(tc.outcomes) {
					t.Fatal("unexpected retry")
				}
				result := tc.outcomes[called]
				called++
				return result
			})
			if called != len(tc.outcomes) || !errors.Is(err, tc.want) {
				t.Fatalf("calls=%d, err=%v", called, err)
			}
		})
	}
}
