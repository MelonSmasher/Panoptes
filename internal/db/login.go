package db

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// EnsureLogin makes sure the server has a login called user, with this password, that
// belongs to AppRole. It connects as the table owner, who must be allowed to create
// roles. Run it again to change the password.
//
// The password itself never reaches the server, so it can't end up in the server's log.
func EnsureLogin(ctx context.Context, ownerURL, user, password string) error {
	return ensureLogin(ctx, ownerURL, AppRole, user, password)
}

// EnsureVulndataLogin does the same for a login that belongs to VulndataRole.
func EnsureVulndataLogin(ctx context.Context, ownerURL, user, password string) error {
	return ensureLogin(ctx, ownerURL, VulndataRole, user, password)
}

// EnsureEnrollmentLogin does the same for a login that belongs to EnrollmentRole. It also limits what
// that can do to the others: see limitEnrollment. Run it after Migrate.
func EnsureEnrollmentLogin(ctx context.Context, ownerURL, user, password string) error {
	return ensureLogin(ctx, ownerURL, EnrollmentRole, user, password)
}

// EnsureNATSAuthLogin does the same for a login that belongs to NATSAuthRole.
func EnsureNATSAuthLogin(ctx context.Context, ownerURL, user, password string) error {
	return ensureLogin(ctx, ownerURL, NATSAuthRole, user, password)
}

func ensureLogin(ctx context.Context, ownerURL, group, user, password string) error {
	if user == "" || password == "" {
		return errors.New("db: the application's login needs a user name and a password")
	}
	verifier, err := scramVerifier(password)
	if err != nil {
		return err
	}
	return withOwner(ctx, ownerURL, func(conn *pgx.Conn) error {
		// Handing the application the owner's own login, or a superuser's, would undo the
		// separation this exists for.
		var privileged bool
		err := conn.QueryRow(ctx, `
			SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1 AND (rolsuper OR rolname = current_user))`,
			user).Scan(&privileged)
		if err != nil {
			return fmt.Errorf("db: looking up the login: %w", err)
		}
		if privileged {
			return fmt.Errorf("db: login %q: %w", user, ErrPrivileged)
		}
		if err := ensureGroups(ctx, conn); err != nil {
			return err
		}
		if err := ensureRole(ctx, conn, user, "LOGIN"); err != nil {
			return err
		}
		login := pgx.Identifier{user}.Sanitize()
		// The verifier is base64 plus "$", ":" and "-", so it needs no escaping.
		if _, err := conn.Exec(ctx, "ALTER ROLE "+login+" LOGIN PASSWORD '"+verifier+"'"); err != nil {
			return fmt.Errorf("db: setting the login's password: %w", err)
		}
		if user == group {
			return nil
		}
		if _, err := conn.Exec(ctx, "GRANT "+group+" TO "+login); err != nil {
			return fmt.Errorf("db: granting %s to the login: %w", group, err)
		}
		if err := leaveOthers(ctx, conn, group, user); err != nil {
			return err
		}
		if group == EnrollmentRole {
			return limitEnrollment(ctx, conn, login)
		}
		return nil
	})
}

const (
	// enrollmentConns is how many connections an enrollment login can have, for all instances of the
	// process together. The server holds it to that.
	enrollmentConns = 16
	// No statement of that process takes long, but one that enrolls an eye may have to wait for
	// somebody who's changing settings.
	enrollmentLockWait  = 5 * time.Second
	enrollmentStatement = 10 * time.Second
)

// limitEnrollment keeps an enrollment login from standing in the way of the other processes.
//
// The timeouts are for the process as it is. Whoever takes it over can turn them off, so
// end_long_enrollments ends what has taken longer, and the application calls that. The same goes for
// locks that aren't on a table: the application uses them to agree on which process does what, and
// anybody could hold one of those for good. Only a superuser can take that right away from everybody.
// If the table owner isn't one, the server says so and changes nothing.
func limitEnrollment(ctx context.Context, conn *pgx.Conn, login string) error {
	for _, stmt := range []string{
		fmt.Sprintf("ALTER ROLE %s CONNECTION LIMIT %d", login, enrollmentConns),
		fmt.Sprintf("ALTER ROLE %s SET lock_timeout = %d", login, enrollmentLockWait.Milliseconds()),
		fmt.Sprintf("ALTER ROLE %s SET statement_timeout = %d", login, enrollmentStatement.Milliseconds()),
		`DO $$
		DECLARE
			f regprocedure;
			-- Functions that run with their owner's privileges take locks too.
			who text := concat_ws(', ', '` + AppRole + `', (SELECT string_agg(DISTINCT quote_ident(o.rolname), ', ')
				FROM pg_proc p JOIN pg_roles o ON o.oid = p.proowner WHERE p.pronamespace = 'public'::regnamespace));
		BEGIN
			FOR f IN SELECT p.oid FROM pg_proc p WHERE p.pronamespace = 'pg_catalog'::regnamespace
				AND p.proname ~ '^pg_(try_)?advisory_(xact_)?lock(_shared)?$' AND has_function_privilege('` + EnrollmentRole + `', p.oid, 'EXECUTE')
			LOOP
				EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %s', f, who);
				EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC', f);
			END LOOP;
		END $$`,
	} {
		if _, err := conn.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("db: limiting the login: %w", err)
		}
	}
	// To see and end the login's sessions, the owner of the function has to have its privileges. A
	// superuser does.
	var owner string
	err := conn.QueryRow(ctx, `SELECT o.rolname FROM pg_proc p JOIN pg_roles o ON o.oid = p.proowner
		WHERE p.oid = to_regproc('public.end_long_enrollments') AND NOT o.rolsuper AND NOT pg_has_role(o.oid, $1::text::regrole, 'USAGE')`, login).Scan(&owner)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("db: looking up who ends long enrollments: %w", err)
	}
	if _, err := conn.Exec(ctx, "GRANT "+login+" TO "+pgx.Identifier{owner}.Sanitize()+" WITH INHERIT TRUE"); err != nil {
		return fmt.Errorf("db: letting %s end the login's sessions: %w", owner, err)
	}
	return nil
}

// unlimitEnrollment is for a login that belongs to another process from now on.
func unlimitEnrollment(ctx context.Context, conn *pgx.Conn, login string) error {
	for _, change := range []string{"CONNECTION LIMIT -1", "RESET lock_timeout", "RESET statement_timeout"} {
		if _, err := conn.Exec(ctx, "ALTER ROLE "+login+" "+change); err != nil {
			return fmt.Errorf("db: taking the limits off the login: %w", err)
		}
	}
	return nil
}

// leaveOthers takes a login out of every group but its own. It may have been in another one before
// it was given to this process, and would keep all that it could do there.
func leaveOthers(ctx context.Context, conn *pgx.Conn, group, user string) error {
	rows, err := conn.Query(ctx, `
		SELECT g.rolname::text FROM pg_auth_members m JOIN pg_roles g ON g.oid = m.roleid JOIN pg_roles u ON u.oid = m.member
		WHERE u.rolname = $1 AND g.rolname = ANY ($2::text[]) AND g.rolname <> $3`, user, groups, group)
	if err != nil {
		return fmt.Errorf("db: looking up what the login belongs to: %w", err)
	}
	others, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("db: looking up what the login belongs to: %w", err)
	}
	for _, other := range others {
		if _, err := conn.Exec(ctx, "REVOKE "+other+" FROM "+pgx.Identifier{user}.Sanitize()); err != nil {
			return fmt.Errorf("db: taking %s from the login: %w", other, err)
		}
		if other == EnrollmentRole {
			if err := unlimitEnrollment(ctx, conn, pgx.Identifier{user}.Sanitize()); err != nil {
				return err
			}
		}
	}
	return nil
}

// ensureGroups creates the roles that hold the privileges, unless they exist.
func ensureGroups(ctx context.Context, conn *pgx.Conn) error {
	for _, name := range groups {
		if err := ensureRole(ctx, conn, name, "NOLOGIN"); err != nil {
			return err
		}
	}
	var member bool
	if err := conn.QueryRow(ctx, "SELECT pg_has_role($1::name, $2::name, 'MEMBER')", VulndataRole, AppRole).Scan(&member); err != nil {
		return fmt.Errorf("db: looking up role %s: %w", VulndataRole, err)
	}
	if member {
		return nil
	}
	if _, err := conn.Exec(ctx, "GRANT "+AppRole+" TO "+VulndataRole); err != nil {
		return fmt.Errorf("db: granting %s to %s: %w", AppRole, VulndataRole, err)
	}
	return nil
}

// ensureRole creates a role unless it exists. attrs is LOGIN or NOLOGIN.
func ensureRole(ctx context.Context, conn *pgx.Conn, name, attrs string) error {
	var exists bool
	if err := conn.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)", name).Scan(&exists); err != nil {
		return fmt.Errorf("db: looking up role %s: %w", name, err)
	}
	if exists {
		return nil
	}
	_, err := conn.Exec(ctx, "CREATE ROLE "+pgx.Identifier{name}.Sanitize()+" "+attrs)
	// Roles belong to the whole server, and the migration lock to one database, so someone
	// working in another database may have created it since.
	if code := pgCode(err); code == "42710" || code == "23505" { // duplicate_object, unique_violation
		return nil
	}
	if err != nil {
		return fmt.Errorf("db: creating role %s: %w", name, err)
	}
	return nil
}

const scramIterations = 4096 // what Postgres itself uses by default

// scramVerifier turns a password into what Postgres stores for SCRAM-SHA-256 (RFC 5803).
func scramVerifier(password string) (string, error) {
	// Outside printable ASCII, SASLprep would have to normalize it first.
	for _, c := range []byte(password) {
		if c < 0x20 || c > 0x7e {
			return "", errors.New("db: the password must be printable ASCII")
		}
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	return scramVerifierWith(password, salt, scramIterations)
}

func scramVerifierWith(password string, salt []byte, iterations int) (string, error) {
	salted, err := pbkdf2.Key(sha256.New, password, salt, iterations, sha256.Size)
	if err != nil {
		return "", err
	}
	mac := func(msg string) []byte {
		h := hmac.New(sha256.New, salted)
		h.Write([]byte(msg))
		return h.Sum(nil)
	}
	stored := sha256.Sum256(mac("Client Key"))
	b64 := base64.StdEncoding.EncodeToString
	return fmt.Sprintf("SCRAM-SHA-256$%d:%s$%s:%s",
		iterations, b64(salt), b64(stored[:]), b64(mac("Server Key"))), nil
}
