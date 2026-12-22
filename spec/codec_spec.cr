require "./spec_helper"

describe PgWire::Codec do
  it "round-trips StartupMessage, SSLRequest, and CancelRequest packets" do
    io = IO::Memory.new
    PgWire::Codec.write_ssl_request(io)
    PgWire::Codec.write_cancel_request(io, 1234, 567890)
    PgWire::Codec.write_startup_message(io, {
      "user"             => "alice",
      "database"         => "analytics",
      "application_name" => "spec",
    })
    io.rewind

    ssl_code, ssl_body = PgWire::Codec.read_startup_packet(io).not_nil!
    ssl_code.should eq(PgWire::SSL_REQUEST_CODE)
    ssl_body.should be_empty

    cancel_code, cancel_body = PgWire::Codec.read_startup_packet(io).not_nil!
    cancel_code.should eq(PgWire::CANCEL_REQUEST_CODE)
    PgWire::Codec.parse_cancel_request(cancel_body).should eq({1234, 567890})

    proto_code, startup_body = PgWire::Codec.read_startup_packet(io).not_nil!
    proto_code.should eq(PgWire::PROTOCOL_VERSION_3)
    params = PgWire::Codec.parse_startup_params(startup_body)
    params["user"].should eq("alice")
    params["database"].should eq("analytics")
    params["application_name"].should eq("spec")

    PgWire::Codec.read_startup_packet(io).should be_nil
  end

  it "round-trips all backend and frontend wire messages" do
    io = IO::Memory.new

    fields = [
      PgWire::FieldDescription.new("id", PgWire::OID_INT8, 1_i16),
      PgWire::FieldDescription.new("name", PgWire::OID_TEXT, 2_i16),
      PgWire::FieldDescription.new("payload", PgWire::OID_BYTEA, 3_i16, format_code: PgWire::FormatCode::Binary),
    ]

    PgWire::Codec.write_auth_ok(io)
    PgWire::Codec.write_auth_md5_password(io, Bytes[1_u8, 2_u8, 3_u8, 4_u8])
    PgWire::Codec.write_auth_sasl(io, ["SCRAM-SHA-256", "SCRAM-SHA-256-PLUS"])
    PgWire::Codec.write_backend_key_data(io, 42, 9999)
    PgWire::Codec.write_parameter_status(io, "TimeZone", "UTC")
    PgWire::Codec.write_parameter_description(io, [PgWire::OID_INT4, PgWire::OID_TEXT])
    PgWire::Codec.write_row_description(io, fields)
    PgWire::Codec.write_data_row(io, ["10".to_slice, nil, Bytes[0xDE_u8, 0xAD_u8]])
    PgWire::Codec.write_command_complete(io, "SELECT 1")
    PgWire::Codec.write_error_response(io, "boom", "22012", "ERROR", detail: "division by zero", hint: "check divisor")
    PgWire::Codec.write_notice_response(io, "heads up", "01000", "NOTICE", detail: "deprecated", hint: "use v2")
    PgWire::Codec.write_copy_in_response(io, PgWire::CopySpec.new(0_i8, [0_i16, 1_i16]))
    PgWire::Codec.write_copy_out_response(io, PgWire::CopySpec.new(1_i8, [1_i16]))
    PgWire::Codec.write_ready_for_query(io, PgWire::TxStatus::InTransaction)

    # Frontend messages
    PgWire::Codec.write_parse(io, "s1", "SELECT $1, $2", [PgWire::OID_INT4, PgWire::OID_TEXT])
    PgWire::Codec.write_bind(
      io, "p1", "s1",
      [PgWire::Codec.encode_binary_int4(7), "hi".to_slice, nil],
      [PgWire::FormatCode::Binary, PgWire::FormatCode::Text, PgWire::FormatCode::Text],
      [PgWire::FormatCode::Binary],
    )
    PgWire::Codec.write_describe(io, 'P', "p1")
    PgWire::Codec.write_execute(io, "p1", 50)
    PgWire::Codec.write_close(io, 'S', "s1")
    PgWire::Codec.write_sasl_initial_response(io, "SCRAM-SHA-256", "n,,n=,r=abc".to_slice)

    io.rewind

    t, p = PgWire::Codec.read_message(io).not_nil!
    t.should eq('R')
    PgWire::Codec.parse_auth_message(p).should eq({PgWire::AUTH_OK, Bytes.empty})

    t, p = PgWire::Codec.read_message(io).not_nil!
    t.should eq('R')
    code, salt = PgWire::Codec.parse_auth_message(p)
    code.should eq(PgWire::AUTH_MD5_PASSWORD)
    salt.should eq(Bytes[1_u8, 2_u8, 3_u8, 4_u8])

    t, p = PgWire::Codec.read_message(io).not_nil!
    code, rest = PgWire::Codec.parse_auth_message(p)
    code.should eq(PgWire::AUTH_SASL)
    PgWire::Codec.parse_sasl_mechanisms(rest).should eq(["SCRAM-SHA-256", "SCRAM-SHA-256-PLUS"])

    t, p = PgWire::Codec.read_message(io).not_nil!
    t.should eq('K')
    PgWire::Codec.parse_backend_key_data(p).should eq({42, 9999})

    t, p = PgWire::Codec.read_message(io).not_nil!
    t.should eq('S')
    PgWire::Codec.parse_parameter_status(p).should eq({"TimeZone", "UTC"})

    t, p = PgWire::Codec.read_message(io).not_nil!
    t.should eq('t')
    PgWire::Codec.parse_parameter_description(p).should eq([PgWire::OID_INT4, PgWire::OID_TEXT])

    t, p = PgWire::Codec.read_message(io).not_nil!
    t.should eq('T')
    parsed_fields = PgWire::Codec.parse_row_description(p)
    parsed_fields.map(&.name).should eq(["id", "name", "payload"])
    parsed_fields.map(&.type_oid).should eq([PgWire::OID_INT8, PgWire::OID_TEXT, PgWire::OID_BYTEA])
    parsed_fields[2].format_code.should eq(PgWire::FormatCode::Binary)

    t, p = PgWire::Codec.read_message(io).not_nil!
    t.should eq('D')
    row = PgWire::Codec.parse_data_row(p)
    row[0].should eq("10".to_slice)
    row[1].should be_nil
    row[2].should eq(Bytes[0xDE_u8, 0xAD_u8])

    t, p = PgWire::Codec.read_message(io).not_nil!
    t.should eq('C')
    PgWire::Codec.read_cstring(IO::Memory.new(p, writable: false)).should eq("SELECT 1")

    t, p = PgWire::Codec.read_message(io).not_nil!
    t.should eq('E')
    err = PgWire::Codec.parse_error_response(p)
    err.severity.should eq("ERROR")
    err.sqlstate.should eq("22012")
    err.server_message.should eq("boom")
    err.detail.should eq("division by zero")
    err.hint.should eq("check divisor")

    t, p = PgWire::Codec.read_message(io).not_nil!
    t.should eq('N')
    notice = PgWire::Codec.parse_notice_response(p)
    notice.message.should eq("heads up")
    notice.detail.should eq("deprecated")
    notice.hint.should eq("use v2")

    t, p = PgWire::Codec.read_message(io).not_nil!
    t.should eq('G')
    spec = PgWire::Codec.parse_copy_response(p)
    spec.format.should eq(0_i8)
    spec.column_formats.should eq([0_i16, 1_i16])

    t, p = PgWire::Codec.read_message(io).not_nil!
    t.should eq('H')
    spec2 = PgWire::Codec.parse_copy_response(p)
    spec2.format.should eq(1_i8)
    spec2.column_formats.should eq([1_i16])

    t, p = PgWire::Codec.read_message(io).not_nil!
    t.should eq('Z')
    PgWire::TxStatus.from_char(p[0].chr).should eq(PgWire::TxStatus::InTransaction)

    t, p = PgWire::Codec.read_message(io).not_nil!
    t.should eq('P')
    PgWire::Codec.parse_parse_message(p).should eq({"s1", "SELECT $1, $2", [PgWire::OID_INT4, PgWire::OID_TEXT]})

    t, p = PgWire::Codec.read_message(io).not_nil!
    t.should eq('B')
    pname, sname, pfmts, pvals, rfmts = PgWire::Codec.parse_bind_message(p)
    pname.should eq("p1")
    sname.should eq("s1")
    pfmts.should eq([PgWire::FormatCode::Binary, PgWire::FormatCode::Text, PgWire::FormatCode::Text])
    pvals[0].should eq(PgWire::Codec.encode_binary_int4(7))
    pvals[1].should eq("hi".to_slice)
    pvals[2].should be_nil
    rfmts.should eq([PgWire::FormatCode::Binary])

    t, p = PgWire::Codec.read_message(io).not_nil!
    t.should eq('D')
    PgWire::Codec.parse_describe_message(p).should eq({'P', "p1"})

    t, p = PgWire::Codec.read_message(io).not_nil!
    t.should eq('E')
    PgWire::Codec.parse_execute_message(p).should eq({"p1", 50})

    t, p = PgWire::Codec.read_message(io).not_nil!
    t.should eq('C')
    PgWire::Codec.parse_close_message(p).should eq({'S', "s1"})

    t, p = PgWire::Codec.read_message(io).not_nil!
    t.should eq('p')
    mech, init = PgWire::Codec.parse_sasl_initial_response(p)
    mech.should eq("SCRAM-SHA-256")
    String.new(init.not_nil!).should eq("n,,n=,r=abc")
  end

  it "rejects oversized, negative, and truncated wire frames" do
    # Startup packet too short (< 8)
    bad_startup = IO::Memory.new
    bad_startup.write_bytes(4_i32, IO::ByteFormat::BigEndian)
    bad_startup.rewind
    expect_raises(PgWire::ProtocolError) { PgWire::Codec.read_startup_packet(bad_startup) }

    # Startup packet oversized (> 65536)
    huge_startup = IO::Memory.new
    huge_startup.write_bytes(100_000_i32, IO::ByteFormat::BigEndian)
    huge_startup.rewind
    expect_raises(PgWire::ProtocolError) { PgWire::Codec.read_startup_packet(huge_startup) }

    # Message length < 4
    bad_msg = IO::Memory.new
    bad_msg.write_byte('Q'.ord.to_u8)
    bad_msg.write_bytes(2_i32, IO::ByteFormat::BigEndian)
    bad_msg.rewind
    expect_raises(PgWire::ProtocolError) { PgWire::Codec.read_message(bad_msg) }

    # Message length > custom max_message_bytes
    big_msg = IO::Memory.new
    big_msg.write_byte('Q'.ord.to_u8)
    big_msg.write_bytes(2048_i32, IO::ByteFormat::BigEndian)
    big_msg.rewind
    expect_raises(PgWire::ProtocolError) { PgWire::Codec.read_message(big_msg, max_message_bytes: 1024) }

    # Malicious DataRow count claiming 10000 columns in 6 bytes
    bad_row = IO::Memory.new
    bad_row.write_bytes(10_000_i16, IO::ByteFormat::BigEndian)
    bad_row.write_bytes(0_i32, IO::ByteFormat::BigEndian)
    expect_raises(PgWire::ProtocolError) { PgWire::Codec.parse_data_row(bad_row.to_slice) }

    # Truncated RowDescription
    expect_raises(PgWire::ProtocolError) { PgWire::Codec.parse_row_description(Bytes[0_u8, 1_u8, 'a'.ord.to_u8, 0_u8]) }
  end

  it "encodes and decodes binary scalar types accurately" do
    PgWire::Codec.decode_param_to_string(PgWire::Codec.encode_binary_bool(true), PgWire::FormatCode::Binary, PgWire::OID_BOOL).should eq("true")
    PgWire::Codec.decode_param_to_string(PgWire::Codec.encode_binary_int2(-42_i16), PgWire::FormatCode::Binary, PgWire::OID_INT2).should eq("-42")
    PgWire::Codec.decode_param_to_string(PgWire::Codec.encode_binary_int4(123_456), PgWire::FormatCode::Binary, PgWire::OID_INT4).should eq("123456")
    PgWire::Codec.decode_param_to_string(PgWire::Codec.encode_binary_int8(9_876_543_210_i64), PgWire::FormatCode::Binary, PgWire::OID_INT8).should eq("9876543210")
    PgWire::Codec.decode_param_to_string(PgWire::Codec.encode_binary_float4(2.5_f32), PgWire::FormatCode::Binary, PgWire::OID_FLOAT4).should eq("2.5")
    PgWire::Codec.decode_param_to_string(PgWire::Codec.encode_binary_float8(3.25_f64), PgWire::FormatCode::Binary, PgWire::OID_FLOAT8).should eq("3.25")

    days = (Time.utc(2026, 1, 15).to_unix // 86_400_i64).to_i32
    PgWire::Codec.decode_param_to_string(PgWire::Codec.encode_binary_date(days), PgWire::FormatCode::Binary, PgWire::OID_DATE).should eq("2026-01-15")

    ts_us = Time.utc(2026, 1, 15, 12, 30, 45).to_unix * 1_000_000_i64
    PgWire::Codec.decode_param_to_string(PgWire::Codec.encode_binary_timestamp(ts_us), PgWire::FormatCode::Binary, PgWire::OID_TIMESTAMP).should eq("2026-01-15 12:30:45")
  end

  it "splits SQL statements and scans $N placeholders while ignoring strings and comments" do
    stmts = PgWire::SqlUtils.split_statements("SELECT 'a;b'; -- comment ;\nSELECT \"c;d\" /* ; */ ; ;")
    stmts.should eq(["SELECT 'a;b'", "-- comment ;\nSELECT \"c;d\" /* ; */"])

    PgWire::SqlUtils.max_param_index("SELECT '$9', $1, $3 -- $99\n/* $50 */").should eq(3)
  end
end
