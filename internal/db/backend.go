// SPDX-License-Identifier: Apache-2.0

package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	_ "github.com/go-sql-driver/mysql"
	mysqlDriver "github.com/go-sql-driver/mysql"
)

// Backend identifies the SQL engine used by CaddyUI.
type Backend string

const (
	BackendSQLite  Backend = "sqlite"
	BackendMariaDB Backend = "mariadb"
)

// Config selects and configures a database backend.
type Config struct {
	Backend    Backend
	SQLitePath string
	MariaDBDSN string
}

var backendRegistry sync.Map // *sql.DB -> Backend

func registerBackend(conn *sql.DB, backend Backend) {
	backendRegistry.Store(conn, backend)
}

// BackendOf returns the backend associated with a connection opened by this
// package. Unknown connections are treated as SQLite for compatibility with
// tests that construct their own sql.DB.
func BackendOf(conn *sql.DB) Backend {
	if backend, ok := backendRegistry.Load(conn); ok {
		return backend.(Backend)
	}
	return BackendSQLite
}

func OpenConfig(cfg Config) (*sql.DB, error) {
	switch cfg.Backend {
	case "", BackendSQLite:
		if strings.TrimSpace(cfg.SQLitePath) == "" {
			return nil, errors.New("SQLite path is required")
		}
		return openSQLite(cfg.SQLitePath)
	case BackendMariaDB:
		return openMariaDB(cfg.MariaDBDSN)
	default:
		return nil, fmt.Errorf("unsupported database backend %q (use sqlite or mariadb)", cfg.Backend)
	}
}

func openMariaDB(dsn string) (*sql.DB, error) {
	dsn = strings.TrimSpace(dsn)
	if dsn == "" {
		return nil, errors.New("CADDYUI_DB_DSN is required when CADDYUI_DB_DRIVER=mariadb")
	}
	cfg, err := mysqlDriver.ParseDSN(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse MariaDB DSN: %w", err)
	}
	if cfg.DBName == "" {
		return nil, errors.New("MariaDB DSN must include a database name")
	}
	cfg.ParseTime = true
	cfg.Loc = time.UTC
	if cfg.Collation == "" {
		cfg.Collation = "utf8mb4_unicode_ci"
	}
	if cfg.Params == nil {
		cfg.Params = map[string]string{}
	}
	if _, ok := cfg.Params["charset"]; !ok {
		cfg.Params["charset"] = "utf8mb4"
	}

	conn, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		return nil, fmt.Errorf("open MariaDB: %w", err)
	}
	conn.SetMaxOpenConns(25)
	conn.SetMaxIdleConns(10)
	conn.SetConnMaxLifetime(5 * time.Minute)
	conn.SetConnMaxIdleTime(2 * time.Minute)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := conn.PingContext(ctx); err != nil {
		conn.Close()
		return nil, fmt.Errorf("connect MariaDB: %w", err)
	}
	registerBackend(conn, BackendMariaDB)
	if err := applyMariaDBSchema(conn); err != nil {
		conn.Close()
		return nil, fmt.Errorf("apply MariaDB schema: %w", err)
	}
	if err := migrate(conn); err != nil {
		conn.Close()
		return nil, fmt.Errorf("migrate MariaDB: %w", err)
	}
	return conn, nil
}

func applyMariaDBSchema(conn *sql.DB) error {
	for _, statement := range splitSchemaStatements(mariaDBSchema) {
		if _, err := conn.Exec(statement); err != nil {
			return fmt.Errorf("%w\nstatement: %s", err, statement)
		}
	}
	return nil
}

// splitSchemaStatements is intentionally small: the embedded schema contains
// no stored programs or semicolons inside string literals.
func splitSchemaStatements(schemaText string) []string {
	parts := strings.Split(schemaText, ";")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		out = append(out, part)
	}
	return out
}

// SSOLinkIndexError reports why users.sso_link_key is not protected by its
// single-column unique index, or nil when it is. Issue #158: CaddyUI's
// guarantee that one identity-provider identity links to at most one
// account rests on that index (models.LinkUserSSO relies on it to refuse a
// second link), and the migration that creates it only logs a failure.
// Callers must not link an account while this returns an error.
func SSOLinkIndexError(conn *sql.DB) error {
	const index = "idx_users_sso_link_key"
	var unique bool
	var cols []string
	if BackendOf(conn) == BackendMariaDB {
		rows, err := conn.Query(`SELECT NON_UNIQUE, COLUMN_NAME FROM information_schema.statistics
			WHERE table_schema = DATABASE() AND table_name = 'users' AND index_name = ? ORDER BY SEQ_IN_INDEX`, index)
		if err != nil {
			return fmt.Errorf("reading index %s: %w", index, err)
		}
		defer rows.Close()
		unique = true
		for rows.Next() {
			var nonUnique int
			var col string
			if err := rows.Scan(&nonUnique, &col); err != nil {
				return fmt.Errorf("reading index %s: %w", index, err)
			}
			unique = unique && nonUnique == 0
			cols = append(cols, col)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("reading index %s: %w", index, err)
		}
	} else {
		var u int
		err := conn.QueryRow(`SELECT "unique" FROM pragma_index_list('users') WHERE name = ?`, index).Scan(&u)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("the unique index %s on users(sso_link_key) does not exist", index)
		}
		if err != nil {
			return fmt.Errorf("reading index %s: %w", index, err)
		}
		unique = u == 1
		rows, err := conn.Query(`SELECT name FROM pragma_index_info(?) ORDER BY seqno`, index)
		if err != nil {
			return fmt.Errorf("reading index %s: %w", index, err)
		}
		defer rows.Close()
		for rows.Next() {
			var col string
			if err := rows.Scan(&col); err != nil {
				return fmt.Errorf("reading index %s: %w", index, err)
			}
			cols = append(cols, col)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("reading index %s: %w", index, err)
		}
	}
	switch {
	case len(cols) == 0:
		return fmt.Errorf("the unique index %s on users(sso_link_key) does not exist", index)
	case !unique:
		return fmt.Errorf("the index %s exists but is not unique", index)
	case len(cols) != 1 || cols[0] != "sso_link_key":
		return fmt.Errorf("the index %s covers %v, not just sso_link_key", index, cols)
	}
	return nil
}
