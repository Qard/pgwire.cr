require "file_utils"
require "./spec_helper"

private def with_temp_tls_cert(cn : String = "127.0.0.1", &)
  dir = File.tempname("pgwire-tls")
  Dir.mkdir_p(dir)
  cert_path = File.join(dir, "cert.pem")
  key_path = File.join(dir, "key.pem")
  status = Process.run(
    "openssl",
    ["req", "-x509", "-newkey", "rsa:2048", "-nodes",
     "-keyout", key_path, "-out", cert_path,
     "-days", "1", "-subj", "/CN=#{cn}"],
    output: Process::Redirect::Close,
    error: Process::Redirect::Close,
  )
  raise "openssl failed" unless status.success?

  server_ctx = OpenSSL::SSL::Context::Server.new
  server_ctx.certificate_chain = cert_path
  server_ctx.private_key = key_path

  client_ctx = OpenSSL::SSL::Context::Client.new
  client_ctx.verify_mode = OpenSSL::SSL::VerifyMode::NONE

  begin
    yield server_ctx, client_ctx
  ensure
    FileUtils.rm_rf(dir)
  end
end

describe "PgWire TLS, Hot-Reload, GSSENC, and Frame Hardening" do
  it "upgrades SSLRequest to TLS, enforces require_tls, and supports hot-reloading TLS via ssl_context_provider" do
    with_temp_tls_cert do |server_ctx, client_ctx|
      active_ctx = Atomic(OpenSSL::SSL::Context::Server?).new(nil)
      provider = -> { active_ctx.get }

      server = PgWire::Server.new(
        host: "127.0.0.1",
        port: 0,
        authenticator: PgWire::ScramSha256Authenticator.new({"alice" => "tls-pass"}),
        ssl_context_provider: provider,
        require_tls: true,
      ) do |ctx, _sql, _params|
        PgWire::QueryResult.text(
          [PgWire::FieldDescription.new("ssl", PgWire::OID_BOOL, 1_i16)],
          [[ctx.ssl_active? ? "t" : "f"]],
        )
      end
      server.start

      begin
        # 1. With no TLS context yet, SslMode::Require fails on client
        expect_raises(PgWire::ProtocolError) do
          PgWire::Client.connect(
            "127.0.0.1", server.port,
            user: "alice", password: "tls-pass",
            ssl_mode: PgWire::Client::SslMode::Require,
            ssl_context: client_ctx,
          )
        end

        # 2. Plaintext connection rejected by require_tls with FATAL 28000
        err = expect_raises(PgWire::QueryError) do
          PgWire::Client.connect(
            "127.0.0.1", server.port,
            user: "alice", password: "tls-pass",
            ssl_mode: PgWire::Client::SslMode::Disable,
          )
        end
        err.sqlstate.should eq("28000")
        err.severity.should eq("FATAL")

        # 3. Hot-reload TLS context without restarting server
        active_ctx.set(server_ctx)

        client = PgWire::Client.connect(
          "127.0.0.1", server.port,
          user: "alice", password: "tls-pass",
          ssl_mode: PgWire::Client::SslMode::Require,
          ssl_context: client_ctx,
        )
        begin
          client.ssl_active?.should be_true
          client.simple_query("SELECT ssl").string_rows.should eq([["t"]])
        ensure
          client.close
        end
      ensure
        server.shutdown
      end
    end
  end

  it "declines GSSENCRequest gracefully with 'N' and allows subsequent StartupMessage" do
    server = PgWire::Server.new(host: "127.0.0.1", port: 0) do |_ctx, _sql, _params|
      PgWire::QueryResult.text([PgWire::FieldDescription.new("ok", PgWire::OID_INT4, 1_i16)], [["1"]])
    end
    server.start
    begin
      sock = TCPSocket.new("127.0.0.1", server.port)
      begin
        sock.write_bytes(8_i32, IO::ByteFormat::BigEndian)
        sock.write_bytes(PgWire::GSSENC_REQUEST_CODE, IO::ByteFormat::BigEndian)
        sock.flush
        sock.read_byte.should eq('N'.ord.to_u8)

        PgWire::Codec.write_startup_message(sock, {"user" => "bob"})
        sock.flush

        got_ready = false
        loop do
          msg = PgWire::Codec.read_message(sock)
          break unless msg
          if msg[0] == 'Z'
            got_ready = true
            break
          end
        end
        got_ready.should be_true
      ensure
        sock.close
      end
    ensure
      server.shutdown
    end
  end

  it "rejects oversized wire messages with FATAL 08P01" do
    server = PgWire::Server.new(host: "127.0.0.1", port: 0, max_message_bytes: 256) do |_ctx, _sql, _params|
      PgWire::QueryResult.command("OK")
    end
    server.start
    begin
      client = PgWire::Client.connect("127.0.0.1", server.port, ssl_mode: PgWire::Client::SslMode::Disable)
      begin
        err = expect_raises(PgWire::QueryError) do
          client.simple_query("SELECT '" + ("x" * 512) + "'")
        end
        err.sqlstate.should eq("08P01")
        err.severity.should eq("FATAL")
      ensure
        client.close
      end
    ensure
      server.shutdown
    end
  end
end
