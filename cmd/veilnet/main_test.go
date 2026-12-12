package main

import (
	"bytes"
	"errors"
	"io"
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
		{[]string{"up", "--unknown"}, false, "flag provided but not defined"},
		{[]string{"__daemon"}, false, "thiếu đường dẫn"},
		{[]string{"up", "extra"}, false, "đối số vị trí"},
		{[]string{"status", "extra"}, false, "không nhận đối số"},
		{[]string{"down", "extra"}, false, "không nhận đối số"},
		{[]string{"unknown"}, false, "cách dùng"},
	} {
		err := run(t.Context(), tt.args, strings.NewReader(""), io.Discard)
		if err == nil || !strings.Contains(err.Error(), tt.contains) || errors.Is(err, os.ErrNotExist) != tt.missing {
			t.Fatalf("%v: %v", tt.args, err)
		}
	}
}

func TestRunKeysAndVersion(t *testing.T) {
	var output bytes.Buffer
	if err := run(t.Context(), nil, strings.NewReader(""), &output); err != nil || !strings.HasPrefix(output.String(), "veilnet ") {
		t.Fatalf("phiên bản: %v", err)
	}
	output.Reset()
	if err := run(t.Context(), []string{"genkey"}, strings.NewReader(""), &output); err != nil {
		t.Fatal(err)
	}
	private := output.String()
	output.Reset()
	if err := run(t.Context(), []string{"pubkey"}, strings.NewReader(private), &output); err != nil || len(strings.TrimSpace(output.String())) != 44 {
		t.Fatalf("khóa công khai: %v", err)
	}
	for _, input := range []string{"", "không hợp lệ"} {
		if err := run(t.Context(), []string{"pubkey"}, strings.NewReader(input), io.Discard); err == nil {
			t.Fatal("pubkey phải từ chối đầu vào không hợp lệ")
		}
	}
}

type failingInput struct{}

func (failingInput) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestPubkeyReadError(t *testing.T) {
	if err := run(t.Context(), []string{"pubkey"}, failingInput{}, io.Discard); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("lỗi đọc khóa: %v", err)
	}
}
