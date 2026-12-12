package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUpDispatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.yaml")
	for _, tt := range []struct {
		args     []string
		missing  bool
		contains string
	}{
		{[]string{"up", "--insecure-plain", "-c", path}, true, "đọc cấu hình client"},
		{[]string{"up", "extra"}, false, "đối số vị trí"},
		{[]string{"status", "extra"}, false, "không nhận đối số"},
		{[]string{"down", "extra"}, false, "không nhận đối số"},
		{[]string{"unknown"}, false, "cách dùng"},
	} {
		err := run(t.Context(), tt.args)
		if err == nil || !strings.Contains(err.Error(), tt.contains) || errors.Is(err, os.ErrNotExist) != tt.missing {
			t.Fatalf("%v: %v", tt.args, err)
		}
	}
}
