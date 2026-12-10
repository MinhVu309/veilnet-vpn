// Lệnh veilnet-server chạy máy chủ VeilNet VPN và các lệnh quản trị CLI.
package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/MinhVu309/veilnet-vpn/internal/store"
	"golang.org/x/term"
)

func runAdmin(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] != "create" {
		return fmt.Errorf("%w: usage: veilnet-server admin create --db PATH --username USER (reads password from stdin or VEILNET_ADMIN_PASSWORD)", store.ErrInvalidInput)
	}

	fs := flag.NewFlagSet("admin create", flag.ContinueOnError)
	fs.SetOutput(stderr)

	dbPathFlag := fs.String("db", "", "path to SQLite database file (or set VEILNET_DB_PATH)")
	usernameFlag := fs.String("username", "", "administrator username")

	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	dbPath := strings.TrimSpace(*dbPathFlag)
	if dbPath == "" {
		dbPath = strings.TrimSpace(os.Getenv("VEILNET_DB_PATH"))
	}
	if dbPath == "" {
		return fmt.Errorf("%w: --db (or VEILNET_DB_PATH) is required", store.ErrInvalidInput)
	}

	user := strings.TrimSpace(*usernameFlag)
	if user == "" {
		return fmt.Errorf("%w: --username is required", store.ErrInvalidInput)
	}

	pw, err := readAdminPassword(stdin, stderr)
	if err != nil {
		return err
	}

	hash, err := store.HashPassword(pw)
	if err != nil {
		return err
	}

	adminID, err := store.NewID("adm")
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	st, err := store.OpenSQLiteContext(ctx, dbPath)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	err = st.CreateAdmin(ctx, store.Admin{
		ID:           adminID,
		Username:     user,
		PasswordHash: hash,
		CreatedAt:    time.Now().UTC(),
	})
	if err != nil {
		return fmt.Errorf("create admin %q: %w", user, err)
	}

	_, err = fmt.Fprintf(stdout, "created admin %q (id=%s) in %s\n", user, adminID, dbPath)
	return err
}

func readAdminPassword(stdin io.Reader, stderr io.Writer) (string, error) {
	if envPw := os.Getenv("VEILNET_ADMIN_PASSWORD"); envPw != "" {
		return envPw, nil
	}
	if f, ok := stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		_, _ = fmt.Fprint(stderr, "Password: ")
		raw, err := term.ReadPassword(int(f.Fd()))
		_, _ = fmt.Fprintln(stderr)
		if err != nil {
			return "", fmt.Errorf("read password from terminal: %w", err)
		}
		if len(raw) == 0 {
			return "", fmt.Errorf("%w: password must not be empty", store.ErrInvalidInput)
		}
		return string(raw), nil
	}
	if stdin == nil {
		return "", fmt.Errorf("%w: password is required via stdin or VEILNET_ADMIN_PASSWORD", store.ErrInvalidInput)
	}
	scanner := bufio.NewScanner(stdin)
	if !scanner.Scan() {
		if err := scanner.Err(); err != nil {
			return "", fmt.Errorf("read password from stdin: %w", err)
		}
		return "", fmt.Errorf("%w: password is required via stdin or VEILNET_ADMIN_PASSWORD", store.ErrInvalidInput)
	}
	pw := strings.TrimRight(scanner.Text(), "\r\n")
	if strings.TrimSpace(pw) == "" {
		return "", fmt.Errorf("%w: password must not be empty", store.ErrInvalidInput)
	}
	return pw, nil
}
