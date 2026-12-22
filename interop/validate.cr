require "file_utils"
require "../src/pgwire"

# External PostgreSQL ecosystem validation harness for pgwire.cr.
#
# Starts live PgWire::Server instances (Trust, Cleartext, MD5, and
# SCRAM-SHA-256 + require_tls) on ephemeral localhost ports and validates them
# against TWO independent real-world PostgreSQL clients:
#   1. `psql` CLI (libpq): Auth (Cleartext, MD5, SCRAM-SHA-256), TLS
#      (`sslmode=require`), Simple Query, `\bind` Extended Query, COPY IN/OUT,
#      ErrorResponse recovery.
#   2. Go `github.com/jackc/pgx/v5`: Auth (Cleartext, MD5, SCRAM-SHA-256),
#      TLS (`sslmode=require`), Simple Query, Extended Query with binary+text
#      parameters and binary results, PortalSuspended pagination, ErrorResponse
#      (SQLSTATE/Detail/Hint), CopyFrom/CopyTo, and CancelRequest (57014).
#
# Run:
#   crystal run -Dexecution_context interop/validate.cr

class InteropHandler < PgWire::SimpleHandler
  struct Item
    getter id : Int32
    getter name : String?
    getter price : Float64?
    getter active : Bool?
    getter tag : String

    def initialize(@id, @name, @price, @active, @tag)
    end
  end

  ITEMS = [
    Item.new(1, "widget", 10.5, true, "core"),
    Item.new(2, "gadget", nil, false, "core"),
    Item.new(3, "bolt", 30.0, true, "core"),
    Item.new(4, nil, 25.0, nil, "extra"),
  ]

  @staging_mutex = Sync::Mutex.new
  @staging = [] of String

  def on_parse(
    ctx : PgWire::ConnectionContext,
    stmt_name : String,
    query : String,
    param_oids : Array(Int32),
  ) : PgWire::PreparedStatement
    stmt = super(ctx, stmt_name, query, param_oids)
    up = stmt.query.upcase
    if up.starts_with?("SELECT ID, NAME FROM ITEMS WHERE ID >= $1 AND TAG = $2")
      return PgWire::PreparedStatement.new(
        stmt_name,
        stmt.query,
        [PgWire::OID_INT4, PgWire::OID_TEXT],
        [
          PgWire::FieldDescription.new("id", PgWire::OID_INT4, 1_i16),
          PgWire::FieldDescription.new("name", PgWire::OID_TEXT, 2_i16),
        ],
      )
    elsif up.starts_with?("SELECT ID, NAME FROM ITEMS WHERE ID >= $1")
      return PgWire::PreparedStatement.new(
        stmt_name,
        stmt.query,
        [PgWire::OID_INT4],
        [
          PgWire::FieldDescription.new("id", PgWire::OID_INT4, 1_i16),
          PgWire::FieldDescription.new("name", PgWire::OID_TEXT, 2_i16),
        ],
      )
    end
    stmt
  end

  def on_simple_query(ctx : PgWire::ConnectionContext, sql : String, writer : PgWire::RowWriter) : Nil
    stmts = PgWire::SqlUtils.split_statements(sql)
    if stmts.empty?
      writer.write_empty_query
      return
    end

    stmts.each do |stmt_sql|
      ctx.check_cancelled!
      up = stmt_sql.upcase
      if up.starts_with?("COPY STAGING FROM STDIN")
        writer.copy_in(PgWire::CopySpec.new(0_i8, [0_i16, 0_i16])) do |reader|
          buf = IO::Memory.new
          reader.each_chunk { |chunk| buf.write(chunk) }
          lines = buf.to_s.lines.reject(&.empty?)
          @staging_mutex.synchronize do
            @staging.clear
            @staging.concat(lines)
          end
          "COPY #{lines.size}"
        end
      elsif up.starts_with?("COPY STAGING TO STDOUT")
        lines = @staging_mutex.synchronize { @staging.dup }
        writer.copy_out(PgWire::CopySpec.new(0_i8, [0_i16, 0_i16])) do |out_w|
          lines.each { |line| out_w.write(line + "\n") }
          "COPY #{lines.size}"
        end
      elsif up == "SLEEP"
        300.times do
          ctx.check_cancelled!
          sleep 10.milliseconds
        end
        writer.write_command_complete("SELECT 0")
      else
        res = query(ctx, stmt_sql, [] of String?)
        writer.write_result(res, send_row_description: true)
      end
    end
  end

  def execute_portal(ctx : PgWire::ConnectionContext, portal : PgWire::Portal) : PgWire::QueryResult
    up = portal.query.strip.upcase
    if up.starts_with?("SELECT ID, NAME FROM ITEMS WHERE ID >= $1")
      min_id = portal.param_as_string(0).try(&.to_i32) || 0
      tag_filter = portal.param_values.size >= 2 ? portal.param_as_string(1) : nil
      matched = ITEMS.select do |it|
        it.id >= min_id && (tag_filter.nil? || it.tag == tag_filter)
      end

      id_fmt = portal.format_for_column(0)
      name_fmt = portal.format_for_column(1)
      fields = [
        PgWire::FieldDescription.new("id", PgWire::OID_INT4, 1_i16, format_code: id_fmt),
        PgWire::FieldDescription.new("name", PgWire::OID_TEXT, 2_i16, format_code: name_fmt),
      ]
      rows = matched.map do |it|
        id_bytes : Bytes? = id_fmt.binary? ? PgWire::Codec.encode_binary_int4(it.id) : it.id.to_s.to_slice
        name_bytes : Bytes? = it.name.try(&.to_slice)
        [id_bytes, name_bytes]
      end
      return PgWire::QueryResult.new(fields, rows, "SELECT #{rows.size}")
    end
    super
  end

  def query(ctx : PgWire::ConnectionContext, sql : String, params : Array(String?)) : PgWire::QueryResult
    trimmed = sql.strip
    up = trimmed.upcase

    if up == "SELECT CURRENT_USER"
      return PgWire::QueryResult.text(
        [PgWire::FieldDescription.new("current_user", PgWire::OID_TEXT, 1_i16)],
        [[ctx.user.as(String?)]],
      )
    elsif up == "SELECT 1"
      return PgWire::QueryResult.text(
        [PgWire::FieldDescription.new("?column?", PgWire::OID_INT4, 1_i16)],
        [["1".as(String?)]],
      )
    elsif up == "SELECT ID, NAME, PRICE, ACTIVE FROM ITEMS"
      fields = [
        PgWire::FieldDescription.new("id", PgWire::OID_INT4, 1_i16),
        PgWire::FieldDescription.new("name", PgWire::OID_TEXT, 2_i16),
        PgWire::FieldDescription.new("price", PgWire::OID_FLOAT8, 3_i16),
        PgWire::FieldDescription.new("active", PgWire::OID_BOOL, 4_i16),
      ]
      rows = ITEMS.map do |it|
        [
          it.id.to_s.as(String?),
          it.name,
          it.price.try(&.to_s),
          it.active.nil? ? nil : (it.active ? "t" : "f"),
        ]
      end
      return PgWire::QueryResult.text(fields, rows)
    elsif up.starts_with?("SELECT ID, NAME FROM ITEMS WHERE ID >= $1")
      min_id = params[0]?.try(&.to_i32) || 0
      tag_filter = params[1]?
      matched = ITEMS.select { |it| it.id >= min_id && (tag_filter.nil? || it.tag == tag_filter) }
      fields = [
        PgWire::FieldDescription.new("id", PgWire::OID_INT4, 1_i16),
        PgWire::FieldDescription.new("name", PgWire::OID_TEXT, 2_i16),
      ]
      rows = matched.map { |it| [it.id.to_s.as(String?), it.name] }
      return PgWire::QueryResult.text(fields, rows)
    elsif up.starts_with?("FAIL ")
      raise PgWire::QueryError.new(
        "ERROR",
        "42601",
        "syntax error near #{trimmed[5..]}",
        detail: "bad token",
        hint: "check syntax",
      )
    elsif up.starts_with?("SET ")
      return PgWire::QueryResult.command("SET")
    else
      raise PgWire::QueryError.new("ERROR", "42601", "unsupported test query: #{trimmed}")
    end
  end
end

def find_psql_bin : String?
  if exe = Process.find_executable("psql")
    return exe
  end
  [
    "/opt/homebrew/opt/libpq/bin/psql",
    "/opt/homebrew/bin/psql",
    "/usr/local/opt/libpq/bin/psql",
    "/usr/local/bin/psql",
    "/usr/bin/psql",
  ].find { |p| File.exists?(p) && File::Info.executable?(p) }
end

def psql_major_version(psql : String) : Int32
  out_io = IO::Memory.new
  status = Process.run(psql, ["--version"], output: out_io, error: Process::Redirect::Close)
  return 0 unless status.success?
  if m = /(\d+)\.\d+/.match(out_io.to_s)
    m[1].to_i32
  else
    0
  end
end

def run_psql(
  psql : String,
  port : Int32,
  user : String,
  extra_args : Array(String),
  env : Hash(String, String) = {} of String => String,
  stdin_sql : String? = nil,
) : {Int32, String, String}
  args = ["-h", "127.0.0.1", "-p", port.to_s, "-U", user, "-d", "demo", "-X"] + extra_args
  merged_env = {"PGCONNECT_TIMEOUT" => "10"}.merge(env)
  out_io = IO::Memory.new
  err_io = IO::Memory.new
  in_io = stdin_sql ? IO::Memory.new(stdin_sql) : Process::Redirect::Close
  status = Process.run(psql, args, env: merged_env, input: in_io, output: out_io, error: err_io)
  {status.exit_code, out_io.to_s, err_io.to_s}
end

def assert_eq(actual, expected, label : String) : Nil
  unless actual == expected
    raise "Assertion failed (#{label}): expected #{expected.inspect}, got #{actual.inspect}"
  end
end

def assert_true(cond : Bool, label : String) : Nil
  raise "Assertion failed: #{label}" unless cond
end

def build_temp_tls_context : {String, OpenSSL::SSL::Context::Server}
  dir = File.tempname("pgwire-interop-tls")
  Dir.mkdir_p(dir)
  cert_path = File.join(dir, "cert.pem")
  key_path = File.join(dir, "key.pem")
  status = Process.run(
    "openssl",
    ["req", "-x509", "-newkey", "rsa:2048", "-nodes",
     "-keyout", key_path, "-out", cert_path,
     "-days", "1", "-subj", "/CN=127.0.0.1"],
    output: Process::Redirect::Close,
    error: Process::Redirect::Close,
  )
  raise "openssl cert generation failed" unless status.success?

  ctx = OpenSSL::SSL::Context::Server.new
  ctx.certificate_chain = cert_path
  ctx.private_key = key_path
  {dir, ctx}
end

puts "========================================================================"
puts "pgwire.cr External Ecosystem Interop Validation (psql + Go pgx/v5)"
puts "========================================================================"

t0 = Time.instant
tls_dir, tls_ctx = build_temp_tls_context
handler = InteropHandler.new

main_server = PgWire::Server.new(handler, host: "127.0.0.1", port: 0)
clear_server = PgWire::Server.new(
  handler,
  host: "127.0.0.1",
  port: 0,
  authenticator: PgWire::CleartextAuthenticator.new("clear-secret"),
)
md5_server = PgWire::Server.new(
  handler,
  host: "127.0.0.1",
  port: 0,
  authenticator: PgWire::Md5Authenticator.new({"bob" => "md5-secret"}),
)
scram_tls_server = PgWire::Server.new(
  handler,
  host: "127.0.0.1",
  port: 0,
  authenticator: PgWire::ScramSha256Authenticator.new({"carol" => "scram-secret"}),
  ssl_context: tls_ctx,
  require_tls: true,
)

main_server.start
clear_server.start
md5_server.start
scram_tls_server.start

begin
  puts "  · Live servers: main=#{main_server.port}, clear=#{clear_server.port}, md5=#{md5_server.port}, scram+tls=#{scram_tls_server.port}"

  # --------------------------------------------------------------------------
  # Part A: Real `psql` (libpq) validation
  # --------------------------------------------------------------------------
  psql = find_psql_bin
  raise "psql binary not found (install postgresql-client or libpq)" unless psql
  psql_major = psql_major_version(psql)
  puts "  · Using psql: #{psql} (major version #{psql_major})"

  # A1. Auth + TLS via psql
  code, _, _ = run_psql(psql, clear_server.port, "alice", ["-c", "SELECT current_user"], {"PGPASSWORD" => "wrong"})
  assert_true(code != 0, "psql cleartext wrong password should fail")
  code, out_s, err_s = run_psql(psql, clear_server.port, "alice", ["-A", "-t", "-c", "SELECT current_user"], {"PGPASSWORD" => "clear-secret"})
  assert_eq(code, 0, "psql cleartext auth (stderr=#{err_s})")
  assert_eq(out_s.strip, "alice", "psql cleartext user")

  code, _, _ = run_psql(psql, md5_server.port, "bob", ["-c", "SELECT current_user"], {"PGPASSWORD" => "wrong"})
  assert_true(code != 0, "psql md5 wrong password should fail")
  code, out_s, err_s = run_psql(psql, md5_server.port, "bob", ["-A", "-t", "-c", "SELECT current_user"], {"PGPASSWORD" => "md5-secret"})
  assert_eq(code, 0, "psql md5 auth (stderr=#{err_s})")
  assert_eq(out_s.strip, "bob", "psql md5 user")

  code, _, _ = run_psql(psql, scram_tls_server.port, "carol", ["-c", "SELECT current_user"], {"PGPASSWORD" => "scram-secret", "PGSSLMODE" => "disable"})
  assert_true(code != 0, "psql require_tls plaintext should fail")

  code, out_s, err_s = run_psql(psql, scram_tls_server.port, "carol", ["-A", "-t", "-c", "SELECT current_user"], {"PGPASSWORD" => "scram-secret", "PGSSLMODE" => "require"})
  assert_eq(code, 0, "psql SCRAM-SHA-256 + TLS (stderr=#{err_s})")
  assert_eq(out_s.strip, "carol", "psql scram+tls user")
  puts "  [psql 1/4] Auth (Cleartext, MD5, SCRAM-SHA-256) + TLS (sslmode=require) OK"

  # A2. Simple Query + NULLs + Error recovery
  script = <<-SQL
    SELECT id, name, price, active FROM items;
    FAIL broken_token;
    SELECT 1;
  SQL
  code, out_s, err_s = run_psql(psql, main_server.port, "tester", ["-A", "-t", "-F", "|", "-P", "null=NULL"], stdin_sql: script)
  assert_eq(code, 0, "psql simple + error recovery (stderr=#{err_s})")
  lines = out_s.lines.map(&.strip).reject(&.empty?)
  assert_eq(
    lines,
    [
      "1|widget|10.5|t",
      "2|gadget|NULL|f",
      "3|bolt|30.0|t",
      "4|NULL|25.0|NULL",
      "1",
    ],
    "psql simple query + recovery rows"
  )
  assert_true(err_s.includes?("ERROR:"), "psql error stderr includes ERROR")
  puts "  [psql 2/4] Simple Query (types, NULLs) + ErrorResponse recovery OK"

  # A3. Extended Query via psql \bind (PG 16+)
  if psql_major >= 16
    bind_script = "SELECT id, name FROM items WHERE id >= $1 AND tag = $2 \\bind 2 'core' \\g\n"
    code, out_s, err_s = run_psql(psql, main_server.port, "tester", ["-v", "ON_ERROR_STOP=1", "-A", "-t", "-F", "|"], stdin_sql: bind_script)
    assert_eq(code, 0, "psql \\bind extended query (stderr=#{err_s})")
    assert_eq(out_s.lines.map(&.strip).reject(&.empty?), ["2|gadget", "3|bolt"], "psql \\bind rows")
    puts "  [psql 3/4] Extended Query (\\bind $1, $2) OK"
  else
    puts "  [psql 3/4] Extended Query skipped (psql < 16; covered by Go pgx/v5)"
  end

  # A4. COPY IN / COPY OUT via psql
  copy_script = "COPY staging FROM STDIN;\n100\tfirst\n200\tsecond\n\\.\nCOPY staging TO STDOUT;\n"
  code, out_s, err_s = run_psql(psql, main_server.port, "tester", ["-v", "ON_ERROR_STOP=1"], stdin_sql: copy_script)
  assert_eq(code, 0, "psql COPY IN/OUT (stderr=#{err_s})")
  assert_true(out_s.includes?("100\tfirst") && out_s.includes?("200\tsecond"), "psql COPY OUT rows: #{out_s.inspect}")
  puts "  [psql 4/4] COPY FROM STDIN & COPY TO STDOUT OK"

  # --------------------------------------------------------------------------
  # Part B: Real Go `github.com/jackc/pgx/v5` validation
  # --------------------------------------------------------------------------
  go_bin = Process.find_executable("go")
  raise "go binary not found" unless go_bin
  go_dir = File.expand_path("go", __DIR__)
  go_exe = File.join(go_dir, "pgx_validator")

  puts "  · Building Go pgx/v5 interop validator..."
  build_out = IO::Memory.new
  build_err = IO::Memory.new
  build_status = Process.run(go_bin, ["build", "-o", go_exe, "."], chdir: go_dir, output: build_out, error: build_err)
  unless build_status.success?
    raise "go build failed:\n#{build_out}\n#{build_err}"
  end

  run_status = Process.run(
    go_exe,
    [
      "-main-port", main_server.port.to_s,
      "-clear-port", clear_server.port.to_s,
      "-md5-port", md5_server.port.to_s,
      "-scram-tls-port", scram_tls_server.port.to_s,
    ],
    output: Process::Redirect::Inherit,
    error: Process::Redirect::Inherit,
  )
  raise "Go pgx/v5 interop validator failed (exit #{run_status.exit_code})" unless run_status.success?

  elapsed_ms = (Time.instant - t0).total_milliseconds.round(1)
  puts "=> PASS pgwire.cr interop (psql + Go pgx/v5, #{elapsed_ms}ms)"
rescue ex
  puts "=> FAIL pgwire.cr interop: #{ex.class}: #{ex.message}"
  exit 1
ensure
  main_server.shutdown
  clear_server.shutdown
  md5_server.shutdown
  scram_tls_server.shutdown
  FileUtils.rm_rf(tls_dir)
end
