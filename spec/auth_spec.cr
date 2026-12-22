require "./spec_helper"

private def echo_user_server(authenticator : PgWire::Authenticator) : PgWire::Server
  server = PgWire::Server.new(host: "127.0.0.1", port: 0, authenticator: authenticator) do |ctx, _sql, _params|
    PgWire::QueryResult.text(
      [PgWire::FieldDescription.new("who", PgWire::OID_TEXT, 1_i16)],
      [[ctx.user.as(String?)]],
      "SELECT 1",
    )
  end
  server.start
  server
end

describe "PgWire Authenticators" do
  it "authenticates with TrustAuthenticator" do
    server = echo_user_server(PgWire::TrustAuthenticator.new)
    begin
      client = PgWire::Client.connect("127.0.0.1", server.port, user: "alice")
      begin
        client.simple_query("SELECT current_user").string_rows.should eq([["alice"]])
      ensure
        client.close
      end
    ensure
      server.shutdown
    end
  end

  it "authenticates with CleartextAuthenticator (static password and custom callback with extra_params)" do
    server = echo_user_server(PgWire::CleartextAuthenticator.new("top-secret"))
    begin
      err = expect_raises(PgWire::QueryError) do
        PgWire::Client.connect("127.0.0.1", server.port, user: "bob", password: "wrong")
      end
      err.sqlstate.should eq("28P01")

      client = PgWire::Client.connect("127.0.0.1", server.port, user: "bob", password: "top-secret")
      begin
        client.simple_query("SELECT 1").string_rows.should eq([["bob"]])
      ensure
        client.close
      end
    ensure
      server.shutdown
    end

    custom_auth = PgWire::CleartextAuthenticator.new do |ctx, pwd|
      if ctx.user == "admin" && pwd == "letmein"
        PgWire::AuthResult.ok(principal: "admin", extra_params: {"app.role" => "superuser"})
      elsif ctx.user == "readonly" && pwd == "letmein"
        PgWire::AuthResult.fail("permission denied", sqlstate: "42501")
      else
        false
      end
    end

    server2 = echo_user_server(custom_auth)
    begin
      err = expect_raises(PgWire::QueryError) do
        PgWire::Client.connect("127.0.0.1", server2.port, user: "readonly", password: "letmein")
      end
      err.sqlstate.should eq("42501")

      client = PgWire::Client.connect("127.0.0.1", server2.port, user: "admin", password: "letmein")
      begin
        client.server_params["app.role"].should eq("superuser")
      ensure
        client.close
      end
    ensure
      server2.shutdown
    end
  end

  it "authenticates with Md5Authenticator (plaintext and pre-hashed shadow entries)" do
    prehashed = PgWire::Md5Authenticator.hash_password("bob", "bob-pass")
    auth = PgWire::Md5Authenticator.new({
      "alice" => "alice-pass",
      "bob"   => prehashed,
    })

    server = echo_user_server(auth)
    begin
      err = expect_raises(PgWire::QueryError) do
        PgWire::Client.connect("127.0.0.1", server.port, user: "alice", password: "bad")
      end
      err.sqlstate.should eq("28P01")

      err_unknown = expect_raises(PgWire::QueryError) do
        PgWire::Client.connect("127.0.0.1", server.port, user: "nobody", password: "x")
      end
      err_unknown.sqlstate.should eq("28P01")

      c1 = PgWire::Client.connect("127.0.0.1", server.port, user: "alice", password: "alice-pass")
      begin
        c1.simple_query("SELECT 1").string_rows.should eq([["alice"]])
      ensure
        c1.close
      end

      c2 = PgWire::Client.connect("127.0.0.1", server.port, user: "bob", password: "bob-pass")
      begin
        c2.simple_query("SELECT 1").string_rows.should eq([["bob"]])
      ensure
        c2.close
      end
    ensure
      server.shutdown
    end
  end

  it "authenticates with ScramSha256Authenticator (plaintext and pre-computed Credential) and verifies server signature" do
    precomputed = PgWire::ScramSha256Authenticator::Credential.from_password("s3cr3t-scram", iterations: 4096)
    auth = PgWire::ScramSha256Authenticator.new do |ctx|
      case ctx.user
      when "alice" then "alice-scram-pass"
      when "bob"   then precomputed
      else              nil
      end
    end

    server = echo_user_server(auth)
    begin
      err = expect_raises(PgWire::QueryError) do
        PgWire::Client.connect("127.0.0.1", server.port, user: "alice", password: "wrong-password")
      end
      err.sqlstate.should eq("28P01")

      err_unknown = expect_raises(PgWire::QueryError) do
        PgWire::Client.connect("127.0.0.1", server.port, user: "ghost", password: "any")
      end
      err_unknown.sqlstate.should eq("28P01")

      c1 = PgWire::Client.connect("127.0.0.1", server.port, user: "alice", password: "alice-scram-pass")
      begin
        c1.simple_query("SELECT 1").string_rows.should eq([["alice"]])
      ensure
        c1.close
      end

      c2 = PgWire::Client.connect("127.0.0.1", server.port, user: "bob", password: "s3cr3t-scram")
      begin
        c2.simple_query("SELECT 1").string_rows.should eq([["bob"]])
      ensure
        c2.close
      end
    ensure
      server.shutdown
    end
  end
end
