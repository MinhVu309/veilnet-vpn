package main

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MinhVu309/veilnet-vpn/internal/store"
)

func TestRunAdminCreate_TableDriven(t *testing.T) {
	dbFile := filepath.Join(t.TempDir(), "test.db")

	cases := []struct {
		name       string
		args       []string
		stdin      string
		envPass    string
		envDB      string
		wantErr    error
		wantSubstr string
	}{
		{
			name:       "create via stdin",
			args:       []string{"admin", "create", "--db", dbFile, "--username", "admin"},
			stdin:      "StrongPass123\n",
			wantSubstr: `created admin "admin"`,
		},
		{
			name:       "create via VEILNET_ADMIN_PASSWORD",
			args:       []string{"admin", "create", "--db", dbFile, "--username", "admin2"},
			envPass:    "SecondPass456",
			wantSubstr: `created admin "admin2"`,
		},
		{
			name:    "duplicate username returns ErrConflict",
			args:    []string{"admin", "create", "--db", dbFile, "--username", "admin"},
			stdin:   "AnotherPass789\n",
			wantErr: store.ErrConflict,
		},
		{
			name:    "missing --db and empty VEILNET_DB_PATH",
			args:    []string{"admin", "create", "--username", "admin3"},
			stdin:   "StrongPass123\n",
			envDB:   "",
			wantErr: store.ErrInvalidInput,
		},
		{
			name:    "missing --username",
			args:    []string{"admin", "create", "--db", dbFile},
			stdin:   "StrongPass123\n",
			wantErr: store.ErrInvalidInput,
		},
		{
			name:    "empty password rejected",
			args:    []string{"admin", "create", "--db", dbFile, "--username", "admin4"},
			stdin:   "   \n",
			wantErr: store.ErrInvalidInput,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("VEILNET_DB_PATH", tc.envDB)
			t.Setenv("VEILNET_ADMIN_PASSWORD", tc.envPass)

			var out, errBuf bytes.Buffer
			err := runAdmin(tc.args[1:], strings.NewReader(tc.stdin), &out, &errBuf)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("run(%v) err=%v, want errors.Is(_, %v)", tc.args, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("run(%v) unexpected error: %v", tc.args, err)
			}
			if tc.wantSubstr != "" && !strings.Contains(out.String(), tc.wantSubstr) {
				t.Fatalf("stdout=%q, want substring %q", out.String(), tc.wantSubstr)
			}
		})
	}

	st, err := store.OpenSQLite(dbFile)
	if err != nil {
		t.Fatalf("OpenSQLite failed: %v", err)
	}
	defer func() { _ = st.Close() }()
	adm, err := st.GetAdminByUsername(context.Background(), "admin")
	if err != nil || !store.VerifyPassword(adm.PasswordHash, "StrongPass123") {
		t.Fatalf("stored password verification failed: %v", err)
	}
}
