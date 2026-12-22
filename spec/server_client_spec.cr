require "./spec_helper"

private class DemoHandler < PgWire::SimpleHandler
  @rows = [
    {"1", "alpha", "10.5", "t"},
    {"2", "beta", nil, "f"},
    {"3", "gamma", "30.0", "t"},
    {"4", "delta", "40.25", nil},
  ]

  def on_startup(ctx : PgWire::ConnectionContext) : Nil
    ctx.server_params["demo.database"] = ctx.database
  end

  def describe_query(ctx : PgWire::ConnectionContext, sql : String, param_oids : Array(Int32)) : Array(PgWire::FieldDescription)?
    up = sql.strip.upcase
    if up.starts_with?("SET ") || up == "BEGIN" || up == "COMMIT" || up == "ROLLBACK"
      return nil
    end
    if up.starts_with?("SELECT ID, NAME")
      return [
        PgWire::FieldDescription.new("id", PgWire::OID_INT4, 1_i16),
        PgWire::FieldDescription.new("name", PgWire::OID_TEXT, 2_i16),
      ]
    end
    nil
  end

  def execute_portal(ctx : PgWire::ConnectionContext, portal : PgWire::Portal) : PgWire::QueryResult
    if portal.query.strip.upcase == "SELECT BIN"
      fields = [
        PgWire::FieldDescription.new("num", PgWire::OID_INT4, 1_i16, format_code: portal.format_for_column(0)),
        PgWire::FieldDescription.new("flag", PgWire::OID_BOOL, 2_i16, format_code: portal.format_for_column(1)),
        PgWire::FieldDescription.new("label", PgWire::OID_TEXT, 3_i16, format_code: portal.format_for_column(2)),
      ]
      n = portal.param_as_string(0).try(&.to_i32) || 42
      row = if portal.format_for_column(0).binary?
              [
                PgWire::Codec.encode_binary_int4(n).as(Bytes?),
                PgWire::Codec.encode_binary_bool(true).as(Bytes?),
                nil.as(Bytes?),
              ]
            else
              [n.to_s.to_slice.as(Bytes?), "t".to_slice.as(Bytes?), nil.as(Bytes?)]
            end
      return PgWire::QueryResult.new(fields, [row], "SELECT 1")
    end
    super
  end

  def query(ctx : PgWire::ConnectionContext, sql : String, params : Array(String?)) : PgWire::QueryResult
    trimmed = sql.strip
    up = trimmed.upcase

    if up == "BEGIN"
      ctx.tx_status = PgWire::TxStatus::InTransaction
      return PgWire::QueryResult.command("BEGIN")
    elsif up == "COMMIT"
      ctx.tx_status = PgWire::TxStatus::Idle
      return PgWire::QueryResult.command("COMMIT")
    elsif up == "ROLLBACK"
      ctx.tx_status = PgWire::TxStatus::Idle
      return PgWire::QueryResult.command("ROLLBACK")
    elsif up.starts_with?("SET ")
      ctx.set_parameter("application_name", "updated-app")
      ctx.send_notice("parameter updated", detail: "application_name=updated-app")
      return PgWire::QueryResult.command("SET")
    elsif up.starts_with?("FAIL ")
      raise PgWire::QueryError.new(
        "ERROR",
        "42601",
        "syntax error near #{trimmed[5..]}",
        detail: "custom detail",
        hint: "fix SQL",
      )
    elsif up.starts_with?("SELECT ID, NAME")
      min_id = params[0]?.try(&.to_i32) || 0
      matched = @rows.select { |r| r[0].to_i32 >= min_id }
      fields = [
        PgWire::FieldDescription.new("id", PgWire::OID_INT4, 1_i16),
        PgWire::FieldDescription.new("name", PgWire::OID_TEXT, 2_i16),
      ]
      data = matched.map { |r| [r[0].as(String?), r[1].as(String?)] }
      return PgWire::QueryResult.text(fields, data)
    elsif up == "SELECT ALL"
      fields = [
        PgWire::FieldDescription.new("id", PgWire::OID_INT4, 1_i16),
        PgWire::FieldDescription.new("name", PgWire::OID_TEXT, 2_i16),
        PgWire::FieldDescription.new("price", PgWire::OID_FLOAT8, 3_i16),
        PgWire::FieldDescription.new("active", PgWire::OID_BOOL, 4_i16),
      ]
      data = @rows.map { |r| [r[0].as(String?), r[1].as(String?), r[2], r[3]] }
      return PgWire::QueryResult.text(fields, data)
    else
      fields = [PgWire::FieldDescription.new("echo", PgWire::OID_TEXT, 1_i16)]
      val = params.empty? ? trimmed : "#{trimmed}:#{params.map { |p| p || "NULL" }.join(",")}"
      return PgWire::QueryResult.text(fields, [[val.as(String?)]])
    end
  end
end

describe "PgWire::Server & PgWire::Client end-to-end" do
  it "handles Startup, Simple Query, streaming rows, empty query, Notices, ParameterStatus, and transaction status" do
    server = PgWire::Server.new(DemoHandler.new, host: "127.0.0.1", port: 0)
    server.start
    begin
      client = PgWire::Client.connect("127.0.0.1", server.port, user: "alice", database: "mydb")
      begin
        client.ssl_rejected?.should be_true
        client.backend_pid.should be >= 1000
        client.ready_status.should eq(PgWire::TxStatus::Idle)
        client.server_params["demo.database"].should eq("mydb")
        client.server_params["client_encoding"].should eq("UTF8")

        # Simple query with NULLs and OIDs
        res = client.simple_query("SELECT ALL")
        res.column_names.should eq(["id", "name", "price", "active"])
        res.fields.map(&.type_oid).should eq([
          PgWire::OID_INT4,
          PgWire::OID_TEXT,
          PgWire::OID_FLOAT8,
          PgWire::OID_BOOL,
        ])
        res.command_tag.should eq("SELECT 4")
        res.string_rows.should eq([
          ["1", "alpha", "10.5", "t"],
          ["2", "beta", nil, "f"],
          ["3", "gamma", "30.0", "t"],
          ["4", "delta", "40.25", nil],
        ])

        # Streaming row reader
        streamed = [] of String
        tag = client.simple_query_each("SELECT ALL") do |row|
          streamed << String.new(row[1].not_nil!)
        end
        tag.should eq("SELECT 4")
        streamed.should eq(["alpha", "beta", "gamma", "delta"])

        # Empty query
        empty = client.simple_query("   ;  ")
        empty.empty_query?.should be_true
        empty.rows.should be_empty

        # SET triggers ParameterStatus + NoticeResponse
        received_notices = [] of PgWire::Notice
        client.on_notice = ->(n : PgWire::Notice) { received_notices << n; nil }
        set_res = client.simple_query("SET application_name = 'updated-app'")
        set_res.command_tag.should eq("SET")
        client.server_params["application_name"].should eq("updated-app")
        received_notices.size.should eq(1)
        received_notices[0].message.should eq("parameter updated")
        received_notices[0].detail.should eq("application_name=updated-app")

        # Transaction status updates
        client.simple_query("BEGIN")
        client.ready_status.should eq(PgWire::TxStatus::InTransaction)
        client.simple_query("COMMIT")
        client.ready_status.should eq(PgWire::TxStatus::Idle)
      ensure
        client.close
      end
    ensure
      server.shutdown
    end
  end

  it "handles Extended Query (Parse, Describe S/P, Bind text+binary, Execute pagination with PortalSuspended, Close, Sync)" do
    server = PgWire::Server.new(DemoHandler.new, host: "127.0.0.1", port: 0)
    server.start
    begin
      client = PgWire::Client.connect("127.0.0.1", server.port)
      begin
        # 1. Convenience extended_query
        res = client.extended_query("SELECT ID, NAME WHERE id >= $1", ["2"] of String?, [PgWire::OID_INT4])
        res.column_names.should eq(["id", "name"])
        res.string_rows.should eq([["2", "beta"], ["3", "gamma"], ["4", "delta"]])

        # 2. Step-by-step pagination across multiple Execute calls
        client.send_parse("s1", "SELECT ID, NAME WHERE id >= $1", [PgWire::OID_INT4])
        client.send_describe('S', "s1")
        client.send_bind("p1", "s1", [PgWire::Codec.encode_binary_int4(2)], [PgWire::FormatCode::Binary])
        client.send_describe('P', "p1")
        client.send_execute("p1", 2) # fetch first 2 of 3 rows
        client.send_flush

        client.read_message.not_nil![0].should eq('1') # ParseComplete

        t, p = client.read_message.not_nil!
        t.should eq('t')
        PgWire::Codec.parse_parameter_description(p).should eq([PgWire::OID_INT4])

        t, p = client.read_message.not_nil!
        t.should eq('T')
        PgWire::Codec.parse_row_description(p).map(&.name).should eq(["id", "name"])

        client.read_message.not_nil![0].should eq('2') # BindComplete
        client.read_message.not_nil![0].should eq('T') # Portal RowDescription

        r1 = PgWire::Codec.parse_data_row_strings(client.read_message.not_nil![1])
        r2 = PgWire::Codec.parse_data_row_strings(client.read_message.not_nil![1])
        r1.should eq(["2", "beta"])
        r2.should eq(["3", "gamma"])
        client.read_message.not_nil![0].should eq('s') # PortalSuspended

        # Fetch remaining row
        client.send_execute("p1", 2)
        client.send_close('P', "p1")
        client.send_close('S', "s1")
        client.send_sync
        client.flush

        r3 = PgWire::Codec.parse_data_row_strings(client.read_message.not_nil![1])
        r3.should eq(["4", "delta"])
        t, p = client.read_message.not_nil!
        t.should eq('C')
        PgWire::Codec.read_cstring(IO::Memory.new(p, writable: false)).should eq("SELECT 1")
        client.read_message.not_nil![0].should eq('3') # CloseComplete portal
        client.read_message.not_nil![0].should eq('3') # CloseComplete stmt
        client.read_message.not_nil![0].should eq('Z') # ReadyForQuery

        # 3. Binary result format codes
        bin_res = client.extended_query(
          "SELECT BIN",
          params: [PgWire::Codec.encode_binary_int4(777).as(Bytes?)],
          param_oids: [PgWire::OID_INT4],
          param_formats: [PgWire::FormatCode::Binary],
          result_formats: [PgWire::FormatCode::Binary],
        )
        bin_res.fields.all?(&.format_code.binary?).should be_true
        IO::ByteFormat::BigEndian.decode(Int32, bin_res.rows[0][0].not_nil!).should eq(777)
        bin_res.rows[0][1].not_nil!.should eq(Bytes[1_u8])
        bin_res.rows[0][2].should be_nil
      ensure
        client.close
      end
    ensure
      server.shutdown
    end
  end

  it "propagates ErrorResponse fields and recovers cleanly in both Simple and Extended protocols" do
    server = PgWire::Server.new(DemoHandler.new, host: "127.0.0.1", port: 0)
    server.start
    begin
      client = PgWire::Client.connect("127.0.0.1", server.port)
      begin
        err = expect_raises(PgWire::QueryError) { client.simple_query("FAIL foo") }
        err.sqlstate.should eq("42601")
        err.detail.should eq("custom detail")
        err.hint.should eq("fix SQL")
        client.ready_status.should eq(PgWire::TxStatus::Idle)

        # Same connection stays usable
        client.simple_query("HELLO").string_rows.should eq([["HELLO"]])

        # Error during Extended Query discards queued messages until Sync
        ext_err = expect_raises(PgWire::QueryError) do
          client.extended_query("FAIL bar")
        end
        ext_err.sqlstate.should eq("42601")
        client.ready_status.should eq(PgWire::TxStatus::Idle)

        # Subsequent Extended Query succeeds
        client.extended_query("OK $1", ["yes"] of String?).string_rows.should eq([["OK $1:yes"]])
      ensure
        client.close
      end
    ensure
      server.shutdown
    end
  end

  it "handles concurrent clients across parallel execution contexts and enforces max_connections" do
    ctx = Fiber::ExecutionContext::Parallel.new("pgwire-spec", maximum: 2)
    server = PgWire::Server.new(
      handler: DemoHandler.new,
      host: "127.0.0.1",
      port: 0,
      exec_ctx: ctx,
    )
    server.start
    begin
      ch = Channel({Int32, String}).new(8)
      8.times do |i|
        ctx.spawn do
          c = PgWire::Client.connect("127.0.0.1", server.port)
          begin
            r = c.extended_query("WORKER $1", [i.to_s] of String?)
            ch.send({i, r.string_rows[0][0].not_nil!})
          ensure
            c.close
          end
        end
      end

      seen = {} of Int32 => String
      8.times do
        idx, val = ch.receive
        seen[idx] = val
      end
      8.times { |i| seen[i].should eq("WORKER $1:#{i}") }
    ensure
      server.shutdown
    end

    # Enforce max_connections = 1
    capped = PgWire::Server.new(
      handler: DemoHandler.new,
      host: "127.0.0.1",
      port: 0,
      max_connections: 1,
    )
    capped.start
    begin
      c1 = PgWire::Client.connect("127.0.0.1", capped.port)
      begin
        err = expect_raises(PgWire::QueryError) do
          PgWire::Client.connect("127.0.0.1", capped.port)
        end
        err.sqlstate.should eq("53300")
      ensure
        c1.close
      end
    ensure
      capped.shutdown
    end
  end
end
