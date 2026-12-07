// SPDX-License-Identifier: Apache-2.0

package db_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	appdb "github.com/X4Applegate/caddyui/internal/db"
	"github.com/X4Applegate/caddyui/internal/models"
)

// Issue #158: the users table gains an identity-provider link. These tests
// upgrade a populated pre-#158 database on SQLite and MariaDB and check that
// every existing account starts unlinked, the link key is unique, re-opening
// is a no-op, and the link survives the SQLite → MariaDB copy.

var ssoLinkColumns = []string{"sso_link_key", "sso_link_issuer", "sso_link_subject", "sso_link_oid", "sso_link_tid", "sso_linked_at", "sso_link_how"}

// rollBackSSOLink returns the users table to its pre-#158 shape.
func rollBackSSOLink(t *testing.T, conn *sql.DB, mariadb bool) {
	t.Helper()
	drop := `DROP INDEX idx_users_sso_link_key`
	if mariadb {
		drop += ` ON users`
	}
	if _, err := conn.Exec(drop); err != nil {
		t.Fatalf("%s: %v", drop, err)
	}
	for _, c := range ssoLinkColumns {
		if _, err := conn.Exec(`ALTER TABLE users DROP COLUMN ` + c); err != nil {
			t.Fatalf("drop %s: %v", c, err)
		}
	}
}

// checkUpgradedUsers asserts the upgraded shape and the pre-existing rows.
func checkUpgradedUsers(t *testing.T, conn *sql.DB, wantRows int) {
	t.Helper()
	var rows, unlinked int
	if err := conn.QueryRow(`SELECT COUNT(*), SUM(CASE WHEN sso_link_key IS NULL AND sso_link_subject = '' AND sso_linked_at IS NULL THEN 1 ELSE 0 END) FROM users`).Scan(&rows, &unlinked); err != nil {
		t.Fatalf("read upgraded users: %v", err)
	}
	if rows != wantRows || unlinked != wantRows {
		t.Fatalf("after upgrade rows=%d unlinked=%d, want %d existing accounts all unlinked", rows, unlinked, wantRows)
	}
	users, err := models.ListUsers(conn)
	if err != nil {
		t.Fatalf("ListUsers after upgrade: %v", err)
	}
	for _, u := range users {
		if u.SSOLinked() {
			t.Errorf("%s is linked straight after the upgrade", u.Email)
		}
	}
}

// exerciseSSOLinks checks the link semantics the sign-in relies on, against
// a real database: one identity per account, one account per identity,
// exact (case-sensitive) subjects, idempotent re-link, unlink.
func exerciseSSOLinks(t *testing.T, conn *sql.DB, a, b int64) {
	t.Helper()
	const iss = "https://login.microsoftonline.com/tenant-1/v2.0"
	idA := models.SSOIdentity{Issuer: iss, Subject: "Subject-A", OID: "oid-a", TID: "tenant-1"}
	if err := models.LinkUserSSO(conn, a, idA, models.SSOLinkHowVerifiedEmail); err != nil {
		t.Fatalf("link a: %v", err)
	}
	if err := models.LinkUserSSO(conn, a, idA, models.SSOLinkHowVerifiedEmail); err != nil {
		t.Errorf("re-linking the same identity: %v", err)
	}
	if err := models.LinkUserSSO(conn, b, idA, models.SSOLinkHowVerifiedEmail); !errors.Is(err, models.ErrSSOLinkConflict) {
		t.Errorf("linking a's identity to b: err = %v, want ErrSSOLinkConflict", err)
	}
	if err := models.LinkUserSSO(conn, a, models.SSOIdentity{Issuer: iss, Subject: "Subject-Z"}, models.SSOLinkHowExistingTrust); !errors.Is(err, models.ErrSSOLinkConflict) {
		t.Errorf("relinking a to another identity: err = %v, want ErrSSOLinkConflict", err)
	}
	// Subjects differing only in case are different identities, on every
	// backend (MariaDB's default collation is case-insensitive).
	if err := models.LinkUserSSO(conn, b, models.SSOIdentity{Issuer: iss, Subject: "subject-a"}, models.SSOLinkHowClaim); err != nil {
		t.Fatalf("linking b to a subject that differs only in case: %v", err)
	}
	if u, err := models.GetUserBySSOLink(conn, models.SSOLinkKey(iss, "Subject-A")); err != nil || u.ID != a {
		t.Fatalf("lookup Subject-A = %+v, %v; want account %d", u, err, a)
	}
	if u, err := models.GetUserBySSOLink(conn, models.SSOLinkKey(iss, "subject-a")); err != nil || u.ID != b {
		t.Fatalf("lookup subject-a = %+v, %v; want account %d", u, err, b)
	}
	if _, err := models.GetUserBySSOLink(conn, ""); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("empty key lookup: %v, want ErrNoRows", err)
	}
	// The database itself refuses a duplicate key, not just the model.
	if _, err := conn.Exec(`UPDATE users SET sso_link_key = ? WHERE id = ?`, models.SSOLinkKey(iss, "Subject-A"), b); err == nil {
		t.Fatal("the database accepted a duplicate sso_link_key; the unique index is not enforced")
	}
	u, err := models.GetUserByID(conn, a)
	if err != nil {
		t.Fatal(err)
	}
	if u.SSOLinkIssuer != iss || u.SSOLinkSubject != "Subject-A" || u.SSOLinkOID != "oid-a" || u.SSOLinkTID != "tenant-1" || !u.SSOLinkedAt.Valid {
		t.Errorf("link fields not read back: %+v", u)
	}
	if u.SSOLinkHow != models.SSOLinkHowVerifiedEmail || u.SSOLinkFromUnverifiedEmail() {
		t.Errorf("link origin = %q", u.SSOLinkHow)
	}
	if ub, _ := models.GetUserByID(conn, b); ub.SSOLinkHow != models.SSOLinkHowClaim {
		t.Errorf("b's link origin = %q, want claim", ub.SSOLinkHow)
	}
	if err := models.LinkUserSSO(conn, a, models.SSOIdentity{Issuer: iss, Subject: "x"}, "made-up"); err == nil {
		t.Error("an unknown link origin was stored")
	}
	if err := models.UnlinkUserSSO(conn, a); err != nil {
		t.Fatal(err)
	}
	if u, _ := models.GetUserByID(conn, a); u.SSOLinked() || u.SSOLinkSubject != "" || u.SSOLinkedAt.Valid {
		t.Errorf("not unlinked: %+v", u)
	}
	if err := models.LinkUserSSO(conn, a, models.SSOIdentity{Issuer: iss, Subject: "Subject-Z"}, models.SSOLinkHowExistingTrust); err != nil {
		t.Errorf("linking after unlink: %v", err)
	}
	if u, _ := models.GetUserByID(conn, a); !u.SSOLinkFromUnverifiedEmail() {
		t.Errorf("link origin after relink = %q, want existing_trust", u.SSOLinkHow)
	}
	if err := appdb.SSOLinkIndexError(conn); err != nil {
		t.Errorf("the unique index is reported missing: %v", err)
	}

	// Issue #158 review round 3: the UPDATE itself refuses a link from an
	// unverified email to an administrator's account, so a promotion between
	// the caller's role check and the write cannot slip through. Both ways
	// a row can say "administrator" count.
	for i, mark := range []string{
		`UPDATE users SET role = 'admin', is_admin = 1 WHERE id = ?`,
		`UPDATE users SET role = 'view', is_admin = 1 WHERE id = ?`,  // legacy row: flag only
		`UPDATE users SET role = 'admin', is_admin = 0 WHERE id = ?`, // role only
	} {
		cid, err := models.CreateUser(conn, fmt.Sprintf("guard%d@example.com", i), "x", "", models.RoleView)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Exec(mark, cid); err != nil {
			t.Fatal(err)
		}
		gid := models.SSOIdentity{Issuer: iss, Subject: fmt.Sprintf("guard-%d", i)}
		if err := models.LinkUserSSO(conn, cid, gid, models.SSOLinkHowExistingTrust); !errors.Is(err, models.ErrSSOLinkAdmin) {
			t.Errorf("%s: unverified link to an administrator: err = %v, want ErrSSOLinkAdmin", mark, err)
		}
		if u, _ := models.GetUserByID(conn, cid); u.SSOLinked() {
			t.Errorf("%s: an administrator's account was linked from an unverified email", mark)
		}
		// A verified email may link an administrator.
		if err := models.LinkUserSSO(conn, cid, gid, models.SSOLinkHowVerifiedEmail); err != nil {
			t.Errorf("%s: verified link to an administrator: %v", mark, err)
		}
	}
}

// Issue #158 review: linking is refused unless users.sso_link_key has its
// unique, single-column index. Each way it can be wrong is reported.
func checkSSOLinkIndexReporting(t *testing.T, conn *sql.DB, mariadb bool) {
	t.Helper()
	on := ""
	if mariadb {
		on = " ON users"
	}
	steps := []struct {
		ddl, want string
	}{
		{`DROP INDEX idx_users_sso_link_key` + on, "does not exist"},
		{`CREATE INDEX idx_users_sso_link_key ON users(sso_link_key)`, "not unique"},
		{`DROP INDEX idx_users_sso_link_key` + on, ""},
		{`CREATE UNIQUE INDEX idx_users_sso_link_key ON users(sso_link_key, sso_link_issuer(32))`, "covers"},
		{`DROP INDEX idx_users_sso_link_key` + on, ""},
		{`CREATE UNIQUE INDEX idx_users_sso_link_key ON users(sso_link_key)`, "ok"},
	}
	for _, st := range steps {
		ddl := st.ddl
		if !mariadb {
			ddl = strings.Replace(ddl, "sso_link_issuer(32)", "sso_link_issuer", 1)
		}
		if _, err := conn.Exec(ddl); err != nil {
			t.Fatalf("%s: %v", ddl, err)
		}
		if st.want == "" {
			continue
		}
		err := appdb.SSOLinkIndexError(conn)
		if st.want == "ok" {
			if err != nil {
				t.Errorf("after %s: %v, want nil", ddl, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), st.want) {
			t.Errorf("after %s: err = %v, want one saying %q", ddl, err, st.want)
		}
	}
}

func TestOpenUpgradesUsersWithSSOLink(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	conn, err := appdb.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	rollBackSSOLink(t, conn, false)
	for _, email := range []string{"a@example.com", "b@example.com", "c@example.com"} {
		if _, err := conn.Exec(`INSERT INTO users (email, password_hash, name, is_admin, role) VALUES (?, 'x', '', 0, 'view')`, email); err != nil {
			t.Fatal(err)
		}
	}
	conn.Close()

	for pass := 1; pass <= 2; pass++ { // the second open must be a no-op
		conn, err := appdb.Open(path)
		if err != nil {
			t.Fatalf("open pass %d: %v", pass, err)
		}
		var unique int
		if err := conn.QueryRow(`SELECT "unique" FROM pragma_index_list('users') WHERE name = 'idx_users_sso_link_key'`).Scan(&unique); err != nil || unique != 1 {
			conn.Close()
			t.Fatalf("pass %d: unique index idx_users_sso_link_key missing (unique=%d err=%v)", pass, unique, err)
		}
		if pass == 1 {
			checkUpgradedUsers(t, conn, 3)
			a, _ := models.GetUserByEmail(conn, "a@example.com")
			b, _ := models.GetUserByEmail(conn, "b@example.com")
			exerciseSSOLinks(t, conn, a.ID, b.ID)
		} else {
			a, _ := models.GetUserByEmail(conn, "a@example.com")
			if a.SSOLinkSubject != "Subject-Z" || a.SSOLinkHow != models.SSOLinkHowExistingTrust {
				conn.Close()
				t.Fatalf("pass 2: link made in pass 1 lost on re-open: %+v", a)
			}
			checkSSOLinkIndexReporting(t, conn, false)
		}
		conn.Close()
	}
}

func TestMariaDBSSOLinkUpgradeUniquenessAndCopy(t *testing.T) {
	dsn := os.Getenv("CADDYUI_TEST_MARIADB_DSN")
	if dsn == "" {
		t.Skip("CADDYUI_TEST_MARIADB_DSN is not set")
	}
	conn, err := appdb.OpenConfig(appdb.Config{Backend: appdb.BackendMariaDB, MariaDBDSN: dsn})
	if err != nil {
		t.Fatal(err)
	}
	cleanMariaDBTestTables(t, conn)
	rollBackSSOLink(t, conn, true)
	if _, err := conn.Exec(`INSERT INTO users (email, password_hash, name, is_admin, role) VALUES ('a@example.com','x','',0,'view'), ('b@example.com','x','',0,'view'), ('c@example.com','x','',0,'view')`); err != nil {
		conn.Close()
		t.Fatal(err)
	}
	conn.Close()

	for pass := 1; pass <= 2; pass++ {
		conn, err = appdb.OpenConfig(appdb.Config{Backend: appdb.BackendMariaDB, MariaDBDSN: dsn})
		if err != nil {
			t.Fatalf("upgrade populated MariaDB (pass %d): %v", pass, err)
		}
		var nonUnique int
		if err := conn.QueryRow(`SELECT NON_UNIQUE FROM information_schema.statistics
			WHERE table_schema = DATABASE() AND table_name = 'users' AND index_name = 'idx_users_sso_link_key'`).Scan(&nonUnique); err != nil || nonUnique != 0 {
			conn.Close()
			t.Fatalf("pass %d: unique index missing after upgrade (non_unique=%d err=%v)", pass, nonUnique, err)
		}
		var nullable string
		if err := conn.QueryRow(`SELECT IS_NULLABLE FROM information_schema.columns
			WHERE table_schema = DATABASE() AND table_name = 'users' AND column_name = 'sso_linked_at'`).Scan(&nullable); err != nil || nullable != "YES" {
			conn.Close()
			t.Fatalf("pass %d: sso_linked_at nullable=%q err=%v, want YES", pass, nullable, err)
		}
		if pass == 1 {
			checkUpgradedUsers(t, conn, 3)
		}
		if pass == 2 {
			break
		}
		conn.Close()
	}
	defer conn.Close()
	defer cleanMariaDBTestTables(t, conn)
	a, _ := models.GetUserByEmail(conn, "a@example.com")
	b, _ := models.GetUserByEmail(conn, "b@example.com")
	exerciseSSOLinks(t, conn, a.ID, b.ID)
	checkSSOLinkIndexReporting(t, conn, true)

	// SQLite → MariaDB copy carries the link.
	cleanMariaDBTestTables(t, conn)
	sourcePath := filepath.Join(t.TempDir(), "source.db")
	source, err := appdb.Open(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	linkedID, err := models.CreateUser(source, "linked@example.com", "x", "", models.RoleView)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := models.CreateUser(source, "plain@example.com", "x", "", models.RoleView); err != nil {
		t.Fatal(err)
	}
	if err := models.LinkUserSSO(source, linkedID, models.SSOIdentity{Issuer: "https://idp.example", Subject: "copied-sub"}, models.SSOLinkHowExistingTrust); err != nil {
		t.Fatal(err)
	}
	source.Close()
	if err := appdb.MigrateSQLiteToMariaDB(context.Background(), sourcePath, dsn, appdb.DataMigrationOptions{}); err != nil {
		t.Fatal(err)
	}
	if u, err := models.GetUserBySSOLink(conn, models.SSOLinkKey("https://idp.example", "copied-sub")); err != nil || u.Email != "linked@example.com" || !u.SSOLinkedAt.Valid || !u.SSOLinkFromUnverifiedEmail() {
		t.Fatalf("copied link resolves to %+v, %v", u, err)
	}
	var plainNull bool
	if err := conn.QueryRow(`SELECT sso_link_key IS NULL FROM users WHERE email = 'plain@example.com'`).Scan(&plainNull); err != nil || !plainNull {
		t.Fatalf("an unlinked account did not copy as NULL (null=%t err=%v)", plainNull, err)
	}
}
