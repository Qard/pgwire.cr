# pgwire.cr

Zero-dependency, general-purpose **PostgreSQL Wire Protocol v3.0** server and client implementation for Crystal.

Build custom SQL engines, analytical query gateways, connection proxies, or virtual databases that speak natively to `psql`, `libpq`, `pgx`, `psycopg`, JDBC, Grafana, and every standard PostgreSQL driver.

## Features

- **Zero third-party dependencies** — Crystal standard library only (`socket`, `openssl`, `sync`, `digest/md5`, `digest/sha256`, `openssl/hmac`, `openssl/pkcs5`, `base64`, `crypto/subtle`, `random/secure`).
- **Full Wire Protocol v3.0 Codec (`PgWire::Codec`)** — Strict frame-size and bounds-checked encoding/decoding for Startup, `SSLRequest`, `GSSENCRequest`, `CancelRequest`, Auth, `ParameterStatus`, `BackendKeyData`, `ReadyForQuery`, Simple Query, Extended Query (`Parse`, `Bind`, `Describe`, `Execute`, `Close`, `Sync`, `Flush`, `PortalSuspended`, `NoData`), `ErrorResponse`, `NoticeResponse`, `COPY IN`/`COPY OUT`, and binary scalar helpers.
- **Pluggable Authentication (`PgWire::Authenticator`)**:
  - `TrustAuthenticator`
  - `CleartextAuthenticator` (static password or custom callback with `AuthResult`)
  - `Md5Authenticator` (plaintext lookup or pre-hashed `"md5..."` shadow hashes)
  - `ScramSha256Authenticator` (full RFC 5802 / RFC 7677 / PostgreSQL `SCRAM-SHA-256` server & client with pre-computed `Credential` support and constant-time verification)
- **TLS & Hot-Reloading** — `SSLRequest` upgrade via `OpenSSL::SSL::Context::Server`, `require_tls: true` enforcement (FATAL `28000`), and hot-reloadable TLS contexts via `ssl_context=` or `ssl_context_provider`.
- **Pluggable Handlers (`PgWire::Handler` & `PgWire::SimpleHandler`)** — Full streaming control via `RowWriter` (including `COPY IN`/`COPY OUT`, `NoticeResponse`, and `CancelRequest` routing by `(pid, secret_key)`), or serve SQL in ~15 lines with `SimpleHandler` / block syntax.
- **Pure-Crystal Wire Client (`PgWire::Client`)** — Supports `SslMode::Disable | Prefer | Require`, Trust/Cleartext/MD5/SCRAM-SHA-256 auth, Simple Query, streaming rows (`simple_query_each`), Extended Query, `COPY IN`/`COPY OUT`, and `CancelRequest`.
- **Execution-Context Ready** — Uses `Sync::Mutex` and `Atomic` throughout; tested under both standard Crystal and `-Dexecution_context`.

## Installation

Add to your `shard.yml`:

```yaml
dependencies:
  pgwire:
    github: Qard/pgwire.cr
```

Then run `shards install`.

## Quick Start

### Minimal Server (~15 lines)

```crystal
require "pgwire"

server = PgWire::Server.new(
  host: "127.0.0.1",
  port: 5432,
  authenticator: PgWire::ScramSha256Authenticator.new({"alice" => "secret"}),
) do |ctx, sql, params|
  PgWire::QueryResult.text(
    [
      PgWire::FieldDescription.new("user", PgWire::OID_TEXT, 1_i16),
      PgWire::FieldDescription.new("echo", PgWire::OID_TEXT, 2_i16),
    ],
    [[ctx.user, sql]],
  )
end

server.start
sleep
```

### Pure-Crystal Wire Client

```crystal
require "pgwire"

client = PgWire::Client.connect(
  "127.0.0.1",
  5432,
  user: "alice",
  password: "secret",
  ssl_mode: PgWire::Client::SslMode::Prefer,
)

result = client.simple_query("SELECT 'hello'")
puts result.column_names # => ["user", "echo"]
puts result.string_rows  # => [["alice", "SELECT 'hello'"]]

client.close
```

### Streaming / Custom Handler (`PgWire::Handler`)

Subclass `PgWire::Handler` for zero-buffering row streaming, custom `Parse`/`Bind`/`Describe`/`Execute`, `COPY IN`/`COPY OUT`, and `CancelRequest` handling:

```crystal
class StreamingHandler < PgWire::Handler
  def on_simple_query(ctx : PgWire::ConnectionContext, sql : String, writer : PgWire::RowWriter) : Nil
    writer.write_row_description([PgWire::FieldDescription.new("n", PgWire::OID_INT4, 1_i16)])
    (1..1000).each do |n|
      ctx.check_cancelled!
      writer.write_row_strings([n.to_s])
    end
    writer.write_command_complete("SELECT 1000")
  end
end
```

## Development & Verification

```bash
# Format check
crystal tool format --check src spec interop/validate.cr

# Unit & loopback integration specs (standard + execution_context)
crystal spec --verbose
crystal spec -Dexecution_context --verbose

# External ecosystem interop validation (live psql + Go jackc/pgx/v5)
crystal run -Dexecution_context interop/validate.cr
```

## License

MIT — see [LICENSE](LICENSE).
