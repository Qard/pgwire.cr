package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
)

func must(err error, msg string) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAIL (%s): %v\n", msg, err)
		os.Exit(1)
	}
}

func assertEq[T comparable](got, want T, label string) {
	if got != want {
		fmt.Fprintf(os.Stderr, "FAIL (%s): got %v, want %v\n", label, got, want)
		os.Exit(1)
	}
}

func connectPgx(ctx context.Context, dsn string, insecureTLS bool) (*pgx.Conn, error) {
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	if insecureTLS {
		cfg.TLSConfig = &tls.Config{InsecureSkipVerify: true}
	}
	return pgx.ConnectConfig(ctx, cfg)
}

func main() {
	mainPort := flag.Int("main-port", 0, "Trust main server port")
	clearPort := flag.Int("clear-port", 0, "Cleartext auth server port")
	md5Port := flag.Int("md5-port", 0, "MD5 auth server port")
	scramTLSPort := flag.Int("scram-tls-port", 0, "SCRAM-SHA-256 + require_tls server port")
	flag.Parse()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 1. Auth tests: Cleartext, MD5, SCRAM-SHA-256 + TLS (sslmode=require)
	{
		// Cleartext failure & success
		_, err := connectPgx(ctx, fmt.Sprintf("postgres://alice:wrong@127.0.0.1:%d/app?sslmode=disable", *clearPort), false)
		if err == nil {
			must(errors.New("expected cleartext auth failure"), "cleartext bad password")
		}
		c, err := connectPgx(ctx, fmt.Sprintf("postgres://alice:clear-secret@127.0.0.1:%d/app?sslmode=disable", *clearPort), false)
		must(err, "cleartext connect")
		var who string
		must(c.QueryRow(ctx, "SELECT current_user", pgx.QueryExecModeSimpleProtocol).Scan(&who), "cleartext query")
		assertEq(who, "alice", "cleartext user")
		_ = c.Close(ctx)

		// MD5 failure & success
		_, err = connectPgx(ctx, fmt.Sprintf("postgres://bob:wrong@127.0.0.1:%d/app?sslmode=disable", *md5Port), false)
		if err == nil {
			must(errors.New("expected md5 auth failure"), "md5 bad password")
		}
		c, err = connectPgx(ctx, fmt.Sprintf("postgres://bob:md5-secret@127.0.0.1:%d/app?sslmode=disable", *md5Port), false)
		must(err, "md5 connect")
		must(c.QueryRow(ctx, "SELECT current_user", pgx.QueryExecModeSimpleProtocol).Scan(&who), "md5 query")
		assertEq(who, "bob", "md5 user")
		_ = c.Close(ctx)

		// SCRAM-SHA-256 + require_tls: plaintext rejected (SQLSTATE 28000)
		_, err = connectPgx(ctx, fmt.Sprintf("postgres://carol:scram-secret@127.0.0.1:%d/app?sslmode=disable", *scramTLSPort), false)
		if err == nil {
			must(errors.New("expected require_tls rejection"), "require_tls plaintext")
		}
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) {
			assertEq(pgErr.Code, "28000", "require_tls SQLSTATE")
		}

		// SCRAM-SHA-256 over TLS: wrong password rejected (SQLSTATE 28P01)
		_, err = connectPgx(ctx, fmt.Sprintf("postgres://carol:wrong@127.0.0.1:%d/app?sslmode=require", *scramTLSPort), true)
		if err == nil {
			must(errors.New("expected scram bad password failure"), "scram bad password")
		}
		if errors.As(err, &pgErr) {
			assertEq(pgErr.Code, "28P01", "scram bad password SQLSTATE")
		}

		// SCRAM-SHA-256 over TLS: valid password succeeds
		c, err = connectPgx(ctx, fmt.Sprintf("postgres://carol:scram-secret@127.0.0.1:%d/app?sslmode=require", *scramTLSPort), true)
		must(err, "scram+tls connect")
		must(c.QueryRow(ctx, "SELECT current_user", pgx.QueryExecModeSimpleProtocol).Scan(&who), "scram+tls query")
		assertEq(who, "carol", "scram+tls user")
		_ = c.Close(ctx)
		fmt.Println("  [pgx 1/5] Auth (Cleartext, MD5, SCRAM-SHA-256) + TLS (sslmode=require) OK")
	}

	// Connect to main server for protocol tests
	conn, err := connectPgx(ctx, fmt.Sprintf("postgres://tester@127.0.0.1:%d/demo?sslmode=disable", *mainPort), false)
	must(err, "main connect")
	defer conn.Close(ctx)

	// 2. Simple Query with NULLs, ints, floats, strings, bools
	{
		rows, err := conn.Query(ctx, "SELECT id, name, price, active FROM items", pgx.QueryExecModeSimpleProtocol)
		must(err, "simple query")
		type item struct {
			id     int32
			name   *string
			price  *float64
			active *bool
		}
		var got []item
		for rows.Next() {
			var it item
			must(rows.Scan(&it.id, &it.name, &it.price, &it.active), "scan simple row")
			got = append(got, it)
		}
		must(rows.Err(), "simple rows err")
		assertEq(len(got), 4, "simple row count")
		assertEq(got[0].id, int32(1), "row0 id")
		assertEq(*got[0].name, "widget", "row0 name")
		assertEq(*got[0].price, 10.5, "row0 price")
		assertEq(*got[0].active, true, "row0 active")
		if got[1].price != nil {
			must(errors.New("expected nil price on row1"), "row1 null price")
		}
		if got[3].name != nil {
			must(errors.New("expected nil name on row3"), "row3 null name")
		}
		fmt.Println("  [pgx 2/5] Simple Query (int4, text, float8, bool, NULLs) OK")
	}

	// 3. Extended Query: prepared statement with $1 (int4 binary) and $2 (text), plus portal pagination (PortalSuspended)
	{
		// pgx default mode uses Parse -> Describe -> Bind (binary int4 param!) -> Execute -> Sync
		rows, err := conn.Query(ctx, "SELECT id, name FROM items WHERE id >= $1 AND tag = $2", int32(2), "core")
		must(err, "extended query")
		var ids []int32
		var names []string
		for rows.Next() {
			var id int32
			var name string
			must(rows.Scan(&id, &name), "scan extended row")
			ids = append(ids, id)
			names = append(names, name)
		}
		must(rows.Err(), "extended rows err")
		assertEq(len(ids), 2, "extended row count")
		assertEq(ids[0], int32(2), "ext id0")
		assertEq(names[0], "gadget", "ext name0")
		assertEq(ids[1], int32(3), "ext id1")
		assertEq(names[1], "bolt", "ext name1")

		// Portal suspension test via pgconn Frontend (Execute max_rows=2 -> PortalSuspended -> Execute max_rows=2 -> CommandComplete)
		pgConn := conn.PgConn()
		fe := pgConn.Frontend()
		fe.Send(&pgproto3.Parse{Name: "pg_s1", Query: "SELECT id, name FROM items WHERE id >= $1", ParameterOIDs: []uint32{23}})
		fe.Send(&pgproto3.Bind{DestinationPortal: "pg_p1", PreparedStatement: "pg_s1", ParameterFormatCodes: []int16{0}, Parameters: [][]byte{[]byte("1")}, ResultFormatCodes: []int16{0}})
		fe.Send(&pgproto3.Describe{ObjectType: 'P', Name: "pg_p1"})
		fe.Send(&pgproto3.Execute{Portal: "pg_p1", MaxRows: 2})
		fe.Send(&pgproto3.Flush{})
		must(fe.Flush(), "flush page 1")

		var page1Rows int
		var sawSuspended bool
		for !sawSuspended {
			msg, err := fe.Receive()
			must(err, "receive page 1")
			switch msg.(type) {
			case *pgproto3.DataRow:
				page1Rows++
			case *pgproto3.PortalSuspended:
				sawSuspended = true
			case *pgproto3.ErrorResponse:
				must(fmt.Errorf("unexpected error: %+v", msg), "page 1 error")
			}
		}
		assertEq(page1Rows, 2, "portal page1 row count")

		fe.Send(&pgproto3.Execute{Portal: "pg_p1", MaxRows: 10})
		fe.Send(&pgproto3.Close{ObjectType: 'P', Name: "pg_p1"})
		fe.Send(&pgproto3.Close{ObjectType: 'S', Name: "pg_s1"})
		fe.Send(&pgproto3.Sync{})
		must(fe.Flush(), "flush page 2")

		var page2Rows int
		var sawReady bool
		for !sawReady {
			msg, err := fe.Receive()
			must(err, "receive page 2")
			switch msg.(type) {
			case *pgproto3.DataRow:
				page2Rows++
			case *pgproto3.ReadyForQuery:
				sawReady = true
			case *pgproto3.ErrorResponse:
				must(fmt.Errorf("unexpected error: %+v", msg), "page 2 error")
			}
		}
		assertEq(page2Rows, 2, "portal page2 row count")
		fmt.Println("  [pgx 3/5] Extended Query ($1/$2 binary+text params + PortalSuspended pagination) OK")
	}

	// 4. ErrorResponse SQLSTATE + detail + hint & clean connection recovery
	{
		_, err := conn.Exec(ctx, "FAIL syntax_test", pgx.QueryExecModeSimpleProtocol)
		if err == nil {
			must(errors.New("expected query error"), "error propagation")
		}
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) {
			must(fmt.Errorf("expected PgError, got %T: %v", err, err), "PgError type")
		}
		assertEq(pgErr.Code, "42601", "ErrorResponse SQLSTATE")
		assertEq(pgErr.Detail, "bad token", "ErrorResponse Detail")
		assertEq(pgErr.Hint, "check syntax", "ErrorResponse Hint")

		// Connection stays healthy
		var v int32
		must(conn.QueryRow(ctx, "SELECT 1", pgx.QueryExecModeSimpleProtocol).Scan(&v), "post-error recovery")
		assertEq(v, int32(1), "post-error value")
		fmt.Println("  [pgx 4/5] ErrorResponse (SQLSTATE/Detail/Hint) & Recovery OK")
	}

	// 5. COPY IN / COPY OUT and CancelRequest
	{
		pgConn := conn.PgConn()
		copyData := strings.NewReader("10\talpha\n20\tbeta\n")
		tag, err := pgConn.CopyFrom(ctx, copyData, "COPY staging FROM STDIN")
		must(err, "CopyFrom")
		assertEq(tag.RowsAffected(), int64(2), "CopyFrom rows affected")

		var outBuf bytes.Buffer
		outTag, err := pgConn.CopyTo(ctx, &outBuf, "COPY staging TO STDOUT")
		must(err, "CopyTo")
		assertEq(outTag.RowsAffected(), int64(2), "CopyTo rows affected")
		assertEq(outBuf.String(), "10\talpha\n20\tbeta\n", "CopyTo payload")

		// CancelRequest: run SLEEP and cancel via pgconn.CancelRequest
		errCh := make(chan error, 1)
		go func() {
			_, qErr := conn.Exec(ctx, "SLEEP", pgx.QueryExecModeSimpleProtocol)
			errCh <- qErr
		}()
		time.Sleep(80 * time.Millisecond)
		must(pgConn.CancelRequest(ctx), "CancelRequest")
		cancelErr := <-errCh
		if cancelErr == nil {
			must(errors.New("expected cancel error"), "CancelRequest error")
		}
		var pgErr *pgconn.PgError
		if !errors.As(cancelErr, &pgErr) {
			must(fmt.Errorf("expected PgError on cancel, got %v", cancelErr), "cancel PgError")
		}
		assertEq(pgErr.Code, "57014", "CancelRequest SQLSTATE 57014")
		fmt.Println("  [pgx 5/5] COPY IN/OUT + CancelRequest (SQLSTATE 57014) OK")
	}

	fmt.Println("=> PASS Go pgx/v5 interop validator")
}
