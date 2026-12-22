module PgWire
  # Full PostgreSQL Wire Protocol v3.0 big-endian message encoder and decoder
  # with strict frame-size and bounds validation.
  module Codec
    extend self

    MAX_STARTUP_BYTES = 65_536
    MAX_MESSAGE_BYTES = 64 * 1024 * 1024

    NULL_CELL_BYTES = StaticArray[0xFF_u8, 0xFF_u8, 0xFF_u8, 0xFF_u8]

    # Reads a null-terminated C-string from `io`.
    def read_cstring(io : IO, max_bytes : Int32 = MAX_MESSAGE_BYTES) : String
      buf = IO::Memory.new
      count = 0
      loop do
        b = io.read_byte
        raise IO::EOFError.new("Unexpected EOF while reading PostgreSQL C-string") unless b
        break if b == 0_u8
        count += 1
        if count > max_bytes
          raise ProtocolError.new("PostgreSQL C-string exceeds maximum length (#{max_bytes})")
        end
        buf.write_byte(b)
      end
      buf.to_s
    end

    # Writes a null-terminated C-string to `io`.
    def write_cstring(io : IO, value : String) : Nil
      io.write(value.to_slice)
      io.write_byte(0_u8)
    end

    # Resolves a column or parameter `FormatCode` per PostgreSQL Bind rules:
    # empty list -> Text, single entry -> applies to all columns, otherwise per-index.
    @[AlwaysInline]
    def resolve_format_code(formats : Array(FormatCode)?, index : Int32) : FormatCode
      return FormatCode::Text unless fmts = formats
      return FormatCode::Text if fmts.empty?
      return fmts[0] if fmts.size == 1
      index < fmts.size ? fmts[index] : FormatCode::Text
    end

    # --------------------------------------------------------------------------
    # Startup / Untyped Framing
    # --------------------------------------------------------------------------

    # Reads an untyped startup/SSL/GSS/cancel packet: `[len: Int32][code: Int32][body]`.
    # Returns `nil` on clean EOF before the first byte.
    def read_startup_packet(io : IO, max_bytes : Int32 = MAX_STARTUP_BYTES) : {Int32, Bytes}?
      len_buf = uninitialized UInt8[4]
      filled = 0
      while filled < 4
        n = io.read(len_buf.to_slice[filled..])
        return nil if n == 0 && filled == 0
        raise IO::EOFError.new("Truncated PostgreSQL startup packet") if n == 0
        filled += n
      end

      total_len = IO::ByteFormat::BigEndian.decode(Int32, len_buf.to_slice)
      if total_len < 8 || total_len > max_bytes
        raise ProtocolError.new("Invalid PostgreSQL startup packet length: #{total_len}")
      end

      code_buf = uninitialized UInt8[4]
      io.read_fully(code_buf.to_slice)
      code = IO::ByteFormat::BigEndian.decode(Int32, code_buf.to_slice)

      body_len = total_len - 8
      if io.is_a?(IO::Memory) && body_len > io.bytesize - io.pos
        raise IO::EOFError.new("PostgreSQL startup packet length #{body_len} exceeds remaining buffer")
      end

      payload = body_len > 0 ? Bytes.new(body_len) : Bytes.empty
      io.read_fully(payload) if body_len > 0
      {code, payload}
    end

    # Parses null-terminated `key\0value\0...\0` startup parameters.
    def parse_startup_params(payload : Bytes) : Hash(String, String)
      params = {} of String => String
      reader = IO::Memory.new(payload, writable: false)
      while reader.pos < payload.size
        key = read_cstring(reader)
        break if key.empty?
        break if reader.pos >= payload.size
        val = read_cstring(reader)
        params[key] = val
      end
      params
    end

    # Parses `[pid: Int32][secret_key: Int32]` from a `CancelRequest` payload.
    def parse_cancel_request(payload : Bytes) : {Int32, Int32}
      if payload.size < 8
        raise ProtocolError.new("Truncated PostgreSQL CancelRequest payload (#{payload.size} bytes)")
      end
      pid = IO::ByteFormat::BigEndian.decode(Int32, payload[0, 4])
      secret = IO::ByteFormat::BigEndian.decode(Int32, payload[4, 4])
      {pid, secret}
    end

    def write_startup_message(io : IO, params : Hash(String, String)) : Nil
      body = IO::Memory.new
      body.write_bytes(PROTOCOL_VERSION_3, IO::ByteFormat::BigEndian)
      params.each do |k, v|
        write_cstring(body, k)
        write_cstring(body, v)
      end
      body.write_byte(0_u8)

      slice = body.to_slice
      io.write_bytes((slice.size + 4).to_i32, IO::ByteFormat::BigEndian)
      io.write(slice)
    end

    def write_ssl_request(io : IO) : Nil
      buf = uninitialized UInt8[8]
      IO::ByteFormat::BigEndian.encode(8_i32, buf.to_slice[0, 4])
      IO::ByteFormat::BigEndian.encode(SSL_REQUEST_CODE, buf.to_slice[4, 4])
      io.write(buf.to_slice)
    end

    def write_cancel_request(io : IO, pid : Int32, secret_key : Int32) : Nil
      buf = uninitialized UInt8[16]
      IO::ByteFormat::BigEndian.encode(16_i32, buf.to_slice[0, 4])
      IO::ByteFormat::BigEndian.encode(CANCEL_REQUEST_CODE, buf.to_slice[4, 4])
      IO::ByteFormat::BigEndian.encode(pid, buf.to_slice[8, 4])
      IO::ByteFormat::BigEndian.encode(secret_key, buf.to_slice[12, 4])
      io.write(buf.to_slice)
    end

    # --------------------------------------------------------------------------
    # Typed Message Framing
    # --------------------------------------------------------------------------

    # Reads a typed message `[type: UInt8][len: Int32][payload]`.
    # Returns `nil` on clean EOF before the type byte.
    def read_message(io : IO, max_message_bytes : Int32 = MAX_MESSAGE_BYTES) : {Char, Bytes}?
      hdr = uninitialized UInt8[5]
      filled = 0
      while filled < 5
        n = io.read(hdr.to_slice[filled..])
        return nil if n == 0 && filled == 0
        raise IO::EOFError.new("Unexpected EOF while reading PostgreSQL message header") if n == 0
        filled += n
      end

      len = IO::ByteFormat::BigEndian.decode(Int32, hdr.to_slice[1, 4])
      if len < 4 || len > max_message_bytes
        raise ProtocolError.new("Invalid PostgreSQL message length: #{len} (max #{max_message_bytes})")
      end

      body_len = len - 4
      if io.is_a?(IO::Memory) && body_len > io.bytesize - io.pos
        raise IO::EOFError.new("PostgreSQL message length #{body_len} exceeds remaining buffer (#{io.bytesize - io.pos})")
      end

      payload = body_len > 0 ? Bytes.new(body_len) : Bytes.empty
      io.read_fully(payload) if body_len > 0
      {hdr[0].chr, payload}
    end

    # Reads a typed message reusing `scratch` to avoid per-message allocations.
    # Returns `{type_char, payload_slice, scratch_buf}` or `nil` on clean EOF.
    def read_message_into(
      io : IO,
      scratch : Bytes,
      max_message_bytes : Int32 = MAX_MESSAGE_BYTES,
    ) : {Char, Bytes, Bytes}?
      hdr = uninitialized UInt8[5]
      filled = 0
      while filled < 5
        n = io.read(hdr.to_slice[filled..])
        return nil if n == 0 && filled == 0
        raise IO::EOFError.new("Unexpected EOF while reading PostgreSQL message header") if n == 0
        filled += n
      end

      len = IO::ByteFormat::BigEndian.decode(Int32, hdr.to_slice[1, 4])
      if len < 4 || len > max_message_bytes
        raise ProtocolError.new("Invalid PostgreSQL message length: #{len} (max #{max_message_bytes})")
      end

      body_len = len - 4
      return {hdr[0].chr, Bytes.empty, scratch} if body_len == 0

      if io.is_a?(IO::Memory) && body_len > io.bytesize - io.pos
        raise IO::EOFError.new("PostgreSQL message length #{body_len} exceeds remaining buffer (#{io.bytesize - io.pos})")
      end

      buf = scratch
      if body_len > buf.size
        doubled = Math.min(buf.size.to_i64 * 2_i64, max_message_bytes.to_i64).to_i32
        new_cap = Math.max(body_len, doubled)
        buf = Bytes.new(new_cap)
      end

      payload = buf[0, body_len]
      io.read_fully(payload)
      {hdr[0].chr, payload, buf}
    end

    def write_message(io : IO, type : Char, payload : Bytes = Bytes.empty) : Nil
      hdr = uninitialized UInt8[5]
      hdr[0] = type.ord.to_u8
      IO::ByteFormat::BigEndian.encode((payload.size + 4).to_i32, hdr.to_slice[1, 4])
      io.write(hdr.to_slice)
      io.write(payload) unless payload.empty?
    end

    def write_message(io : IO, type : Char, & : IO::Memory ->) : Nil
      buf = IO::Memory.new
      yield buf
      write_message(io, type, buf.to_slice)
    end

    # --------------------------------------------------------------------------
    # Backend (Server -> Client) Message Encoders
    # --------------------------------------------------------------------------

    def write_auth_ok(io : IO) : Nil
      write_message(io, 'R') { |buf| buf.write_bytes(AUTH_OK, IO::ByteFormat::BigEndian) }
    end

    def write_auth_cleartext_password(io : IO) : Nil
      write_message(io, 'R') { |buf| buf.write_bytes(AUTH_CLEARTEXT_PASSWORD, IO::ByteFormat::BigEndian) }
    end

    def write_auth_md5_password(io : IO, salt : Bytes) : Nil
      raise ProtocolError.new("MD5 salt must be exactly 4 bytes") unless salt.size == 4
      write_message(io, 'R') do |buf|
        buf.write_bytes(AUTH_MD5_PASSWORD, IO::ByteFormat::BigEndian)
        buf.write(salt)
      end
    end

    def write_auth_sasl(io : IO, mechanisms : Array(String)) : Nil
      write_message(io, 'R') do |buf|
        buf.write_bytes(AUTH_SASL, IO::ByteFormat::BigEndian)
        mechanisms.each { |m| write_cstring(buf, m) }
        buf.write_byte(0_u8)
      end
    end

    def write_auth_sasl_continue(io : IO, data : Bytes | String) : Nil
      slice = data.is_a?(String) ? data.to_slice : data
      write_message(io, 'R') do |buf|
        buf.write_bytes(AUTH_SASL_CONTINUE, IO::ByteFormat::BigEndian)
        buf.write(slice)
      end
    end

    def write_auth_sasl_final(io : IO, data : Bytes | String) : Nil
      slice = data.is_a?(String) ? data.to_slice : data
      write_message(io, 'R') do |buf|
        buf.write_bytes(AUTH_SASL_FINAL, IO::ByteFormat::BigEndian)
        buf.write(slice)
      end
    end

    def write_backend_key_data(io : IO, pid : Int32, secret_key : Int32) : Nil
      write_message(io, 'K') do |buf|
        buf.write_bytes(pid, IO::ByteFormat::BigEndian)
        buf.write_bytes(secret_key, IO::ByteFormat::BigEndian)
      end
    end

    def write_parameter_status(io : IO, name : String, value : String) : Nil
      write_message(io, 'S') do |buf|
        write_cstring(buf, name)
        write_cstring(buf, value)
      end
    end

    def write_ready_for_query(io : IO, status : TxStatus = TxStatus::Idle) : Nil
      msg = StaticArray['Z'.ord.to_u8, 0_u8, 0_u8, 0_u8, 5_u8, status.value]
      io.write(msg.to_slice)
    end

    def write_ready_for_query(io : IO, status : Char) : Nil
      write_ready_for_query(io, TxStatus.from_char(status))
    end

    def write_row_description(io : IO, fields : Array(FieldDescription)) : Nil
      write_message(io, 'T') do |buf|
        buf.write_bytes(fields.size.to_i16, IO::ByteFormat::BigEndian)
        fields.each do |f|
          write_cstring(buf, f.name)
          buf.write_bytes(f.table_oid, IO::ByteFormat::BigEndian)
          buf.write_bytes(f.attr_num, IO::ByteFormat::BigEndian)
          buf.write_bytes(f.type_oid, IO::ByteFormat::BigEndian)
          buf.write_bytes(f.type_size, IO::ByteFormat::BigEndian)
          buf.write_bytes(f.type_modifier, IO::ByteFormat::BigEndian)
          buf.write_bytes(f.format_code.value, IO::ByteFormat::BigEndian)
        end
      end
    end

    def write_parameter_description(io : IO, param_oids : Array(Int32)) : Nil
      write_message(io, 't') do |buf|
        buf.write_bytes(param_oids.size.to_i16, IO::ByteFormat::BigEndian)
        param_oids.each { |oid| buf.write_bytes(oid, IO::ByteFormat::BigEndian) }
      end
    end

    def write_data_row(io : IO, values : Array(Bytes?)) : Nil
      write_message(io, 'D') do |buf|
        buf.write_bytes(values.size.to_i16, IO::ByteFormat::BigEndian)
        values.each do |val|
          if val.nil?
            buf.write(NULL_CELL_BYTES.to_slice)
          else
            buf.write_bytes(val.size.to_i32, IO::ByteFormat::BigEndian)
            buf.write(val) unless val.empty?
          end
        end
      end
    end

    def write_data_row_strings(io : IO, values : Array(String?)) : Nil
      write_message(io, 'D') do |buf|
        buf.write_bytes(values.size.to_i16, IO::ByteFormat::BigEndian)
        values.each do |val|
          if val.nil?
            buf.write(NULL_CELL_BYTES.to_slice)
          else
            slice = val.to_slice
            buf.write_bytes(slice.size.to_i32, IO::ByteFormat::BigEndian)
            buf.write(slice) unless slice.empty?
          end
        end
      end
    end

    def write_command_complete(io : IO, tag : String) : Nil
      write_message(io, 'C') { |buf| write_cstring(buf, tag) }
    end

    def write_empty_query_response(io : IO) : Nil
      write_message(io, 'I')
    end

    def write_parse_complete(io : IO) : Nil
      write_message(io, '1')
    end

    def write_bind_complete(io : IO) : Nil
      write_message(io, '2')
    end

    def write_close_complete(io : IO) : Nil
      write_message(io, '3')
    end

    def write_no_data(io : IO) : Nil
      write_message(io, 'n')
    end

    def write_portal_suspended(io : IO) : Nil
      write_message(io, 's')
    end

    def write_error_response(
      io : IO,
      message : String,
      sqlstate : String = "42000",
      severity : String = "ERROR",
      detail : String? = nil,
      hint : String? = nil,
      position : String? = nil,
      where : String? = nil,
      schema_name : String? = nil,
      table_name : String? = nil,
      column_name : String? = nil,
      constraint_name : String? = nil,
    ) : Nil
      write_message(io, 'E') do |buf|
        write_error_field(buf, 'S', severity)
        write_error_field(buf, 'V', severity)
        write_error_field(buf, 'C', sqlstate)
        write_error_field(buf, 'M', message)
        write_error_field(buf, 'D', detail) if detail
        write_error_field(buf, 'H', hint) if hint
        write_error_field(buf, 'P', position) if position
        write_error_field(buf, 'W', where) if where
        write_error_field(buf, 's', schema_name) if schema_name
        write_error_field(buf, 't', table_name) if table_name
        write_error_field(buf, 'c', column_name) if column_name
        write_error_field(buf, 'n', constraint_name) if constraint_name
        buf.write_byte(0_u8)
      end
    end

    def write_error_response(io : IO, err : QueryError) : Nil
      write_error_response(
        io,
        message: err.server_message,
        sqlstate: err.sqlstate,
        severity: err.severity,
        detail: err.detail,
        hint: err.hint,
        position: err.position,
        where: err.where,
        schema_name: err.schema_name,
        table_name: err.table_name,
        column_name: err.column_name,
        constraint_name: err.constraint_name,
      )
    end

    def write_notice_response(
      io : IO,
      message : String,
      sqlstate : String = "00000",
      severity : String = "NOTICE",
      detail : String? = nil,
      hint : String? = nil,
    ) : Nil
      write_message(io, 'N') do |buf|
        write_error_field(buf, 'S', severity)
        write_error_field(buf, 'V', severity)
        write_error_field(buf, 'C', sqlstate)
        write_error_field(buf, 'M', message)
        write_error_field(buf, 'D', detail) if detail
        write_error_field(buf, 'H', hint) if hint
        buf.write_byte(0_u8)
      end
    end

    def write_copy_in_response(io : IO, spec : CopySpec = CopySpec.new) : Nil
      write_copy_response(io, 'G', spec)
    end

    def write_copy_out_response(io : IO, spec : CopySpec = CopySpec.new) : Nil
      write_copy_response(io, 'H', spec)
    end

    def write_copy_data(io : IO, data : Bytes) : Nil
      write_message(io, 'd', data)
    end

    def write_copy_done(io : IO) : Nil
      write_message(io, 'c')
    end

    # --------------------------------------------------------------------------
    # Frontend (Client -> Server) Message Encoders
    # --------------------------------------------------------------------------

    def write_query(io : IO, sql : String) : Nil
      sql_bytes = sql.to_slice
      hdr = uninitialized UInt8[5]
      hdr[0] = 'Q'.ord.to_u8
      IO::ByteFormat::BigEndian.encode((sql_bytes.size + 5).to_i32, hdr.to_slice[1, 4])
      io.write(hdr.to_slice)
      io.write(sql_bytes)
      io.write_byte(0_u8)
    end

    def write_password_message(io : IO, password : String) : Nil
      write_message(io, 'p') { |buf| write_cstring(buf, password) }
    end

    def write_sasl_initial_response(io : IO, mechanism : String, initial_response : Bytes?) : Nil
      write_message(io, 'p') do |buf|
        write_cstring(buf, mechanism)
        if resp = initial_response
          buf.write_bytes(resp.size.to_i32, IO::ByteFormat::BigEndian)
          buf.write(resp)
        else
          buf.write_bytes(-1_i32, IO::ByteFormat::BigEndian)
        end
      end
    end

    def write_sasl_response(io : IO, data : Bytes | String) : Nil
      slice = data.is_a?(String) ? data.to_slice : data
      write_message(io, 'p', slice)
    end

    def write_parse(
      io : IO,
      statement_name : String,
      sql : String,
      param_oids : Array(Int32) = [] of Int32,
    ) : Nil
      write_message(io, 'P') do |buf|
        write_cstring(buf, statement_name)
        write_cstring(buf, sql)
        buf.write_bytes(param_oids.size.to_i16, IO::ByteFormat::BigEndian)
        param_oids.each { |oid| buf.write_bytes(oid, IO::ByteFormat::BigEndian) }
      end
    end

    def write_bind(
      io : IO,
      portal_name : String,
      statement_name : String,
      params : Array(Bytes?),
      param_formats : Array(FormatCode) = [] of FormatCode,
      result_formats : Array(FormatCode) = [] of FormatCode,
    ) : Nil
      write_message(io, 'B') do |buf|
        write_cstring(buf, portal_name)
        write_cstring(buf, statement_name)
        buf.write_bytes(param_formats.size.to_i16, IO::ByteFormat::BigEndian)
        param_formats.each { |f| buf.write_bytes(f.value, IO::ByteFormat::BigEndian) }
        buf.write_bytes(params.size.to_i16, IO::ByteFormat::BigEndian)
        params.each do |val|
          if val.nil?
            buf.write(NULL_CELL_BYTES.to_slice)
          else
            buf.write_bytes(val.size.to_i32, IO::ByteFormat::BigEndian)
            buf.write(val) unless val.empty?
          end
        end
        buf.write_bytes(result_formats.size.to_i16, IO::ByteFormat::BigEndian)
        result_formats.each { |f| buf.write_bytes(f.value, IO::ByteFormat::BigEndian) }
      end
    end

    def write_describe(io : IO, target_type : Char, name : String) : Nil
      write_message(io, 'D') do |buf|
        buf.write_byte(target_type.ord.to_u8)
        write_cstring(buf, name)
      end
    end

    def write_execute(io : IO, portal_name : String, max_rows : Int32 = 0) : Nil
      write_message(io, 'E') do |buf|
        write_cstring(buf, portal_name)
        buf.write_bytes(max_rows, IO::ByteFormat::BigEndian)
      end
    end

    def write_close(io : IO, target_type : Char, name : String) : Nil
      write_message(io, 'C') do |buf|
        buf.write_byte(target_type.ord.to_u8)
        write_cstring(buf, name)
      end
    end

    def write_sync(io : IO) : Nil
      write_message(io, 'S')
    end

    def write_flush(io : IO) : Nil
      write_message(io, 'H')
    end

    def write_terminate(io : IO) : Nil
      write_message(io, 'X')
    end

    def write_copy_fail(io : IO, message : String) : Nil
      write_message(io, 'f') { |buf| write_cstring(buf, message) }
    end

    # --------------------------------------------------------------------------
    # Message Decoders (Strict Bounds Checks)
    # --------------------------------------------------------------------------

    # Decodes an Authentication (`'R'`) payload into `{auth_code, extra_bytes}`.
    def parse_auth_message(payload : Bytes) : {Int32, Bytes}
      if payload.size < 4
        raise ProtocolError.new("Truncated PostgreSQL Authentication message (#{payload.size} bytes)")
      end
      code = IO::ByteFormat::BigEndian.decode(Int32, payload[0, 4])
      rest = payload.size > 4 ? payload[4..] : Bytes.empty
      {code, rest}
    end

    # Parses SASL mechanism names from the trailing bytes of `AuthenticationSASL`.
    def parse_sasl_mechanisms(rest : Bytes) : Array(String)
      mechs = [] of String
      reader = IO::Memory.new(rest, writable: false)
      while reader.pos < rest.size
        name = read_cstring(reader)
        break if name.empty?
        mechs << name
      end
      mechs
    end

    # Parses `SASLInitialResponse` (`'p'`) payload into `{mechanism, initial_response?}`.
    def parse_sasl_initial_response(payload : Bytes) : {String, Bytes?}
      reader = IO::Memory.new(payload, writable: false)
      mechanism = read_cstring(reader)
      if payload.size - reader.pos < 4
        raise ProtocolError.new("Truncated SASLInitialResponse length field")
      end
      len = reader.read_bytes(Int32, IO::ByteFormat::BigEndian)
      if len < 0
        return {mechanism, nil}
      end
      if len > payload.size - reader.pos
        raise ProtocolError.new("SASLInitialResponse length #{len} exceeds payload (#{payload.size - reader.pos})")
      end
      data = Bytes.new(len)
      reader.read_fully(data) if len > 0
      {mechanism, data}
    end

    def parse_backend_key_data(payload : Bytes) : {Int32, Int32}
      if payload.size < 8
        raise ProtocolError.new("Truncated BackendKeyData payload (#{payload.size} bytes)")
      end
      pid = IO::ByteFormat::BigEndian.decode(Int32, payload[0, 4])
      secret = IO::ByteFormat::BigEndian.decode(Int32, payload[4, 4])
      {pid, secret}
    end

    def parse_parameter_status(payload : Bytes) : {String, String}
      reader = IO::Memory.new(payload, writable: false)
      name = read_cstring(reader)
      value = read_cstring(reader)
      {name, value}
    end

    def parse_row_description(payload : Bytes) : Array(FieldDescription)
      reader = IO::Memory.new(payload, writable: false)
      if payload.size < 2
        raise ProtocolError.new("Truncated RowDescription header")
      end
      count = reader.read_bytes(Int16, IO::ByteFormat::BigEndian).to_i32
      if count < 0 || count * 19 > payload.size - reader.pos
        raise ProtocolError.new("Invalid PostgreSQL RowDescription field count: #{count}")
      end
      Array(FieldDescription).new(count) do
        name = read_cstring(reader)
        if payload.size - reader.pos < 18
          raise ProtocolError.new("Truncated RowDescription column metadata")
        end
        table_oid = reader.read_bytes(Int32, IO::ByteFormat::BigEndian)
        attr_num = reader.read_bytes(Int16, IO::ByteFormat::BigEndian)
        type_oid = reader.read_bytes(Int32, IO::ByteFormat::BigEndian)
        type_size = reader.read_bytes(Int16, IO::ByteFormat::BigEndian)
        type_mod = reader.read_bytes(Int32, IO::ByteFormat::BigEndian)
        fmt = reader.read_bytes(Int16, IO::ByteFormat::BigEndian)
        FieldDescription.new(name, type_oid, attr_num, table_oid, type_size, type_mod, fmt)
      end
    end

    def parse_parameter_description(payload : Bytes) : Array(Int32)
      reader = IO::Memory.new(payload, writable: false)
      if payload.size < 2
        raise ProtocolError.new("Truncated ParameterDescription header")
      end
      count = reader.read_bytes(Int16, IO::ByteFormat::BigEndian).to_i32
      if count < 0 || count * 4 > payload.size - reader.pos
        raise ProtocolError.new("Invalid PostgreSQL ParameterDescription count: #{count}")
      end
      Array(Int32).new(count) do
        reader.read_bytes(Int32, IO::ByteFormat::BigEndian)
      end
    end

    def parse_data_row(payload : Bytes) : Array(Bytes?)
      total = payload.size
      raise ProtocolError.new("Truncated DataRow header") if total < 2
      count = IO::ByteFormat::BigEndian.decode(Int16, payload[0, 2]).to_i32
      pos = 2
      if count < 0 || count * 4 > total - pos
        raise ProtocolError.new("Invalid PostgreSQL DataRow field count: #{count}")
      end
      Array(Bytes?).new(count) do
        raise ProtocolError.new("Truncated DataRow field length") if pos + 4 > total
        len = IO::ByteFormat::BigEndian.decode(Int32, payload[pos, 4])
        pos += 4
        if len < 0
          nil
        elsif len == 0
          Bytes.empty
        else
          raise ProtocolError.new("Truncated DataRow field payload") if len.to_i64 > (total - pos).to_i64
          val = Bytes.new(len)
          val.copy_from(payload[pos, len])
          pos += len
          val
        end
      end
    end

    def parse_data_row_strings(payload : Bytes) : Array(String?)
      ptr = payload.to_unsafe
      total = payload.size
      raise ProtocolError.new("Truncated DataRow header") if total < 2
      count = IO::ByteFormat::BigEndian.decode(Int16, Slice.new(ptr, 2)).to_i32
      pos = 2
      if count < 0 || count * 4 > total - pos
        raise ProtocolError.new("Invalid PostgreSQL DataRow field count: #{count}")
      end
      Array(String?).new(count) do
        raise ProtocolError.new("Truncated DataRow field length") if pos + 4 > total
        len = IO::ByteFormat::BigEndian.decode(Int32, Slice.new(ptr + pos, 4))
        pos += 4
        if len < 0
          nil
        elsif len == 0
          ""
        else
          raise ProtocolError.new("Truncated DataRow field payload") if len.to_i64 > (total - pos).to_i64
          val = String.new(ptr + pos, len)
          pos += len
          val
        end
      end
    end

    def parse_parse_message(payload : Bytes) : {String, String, Array(Int32)}
      reader = IO::Memory.new(payload, writable: false)
      stmt_name = read_cstring(reader)
      query = read_cstring(reader)
      if payload.size - reader.pos < 2
        raise ProtocolError.new("Truncated Parse parameter count")
      end
      num_params = reader.read_bytes(Int16, IO::ByteFormat::BigEndian).to_i32
      if num_params < 0 || num_params * 4 > payload.size - reader.pos
        raise ProtocolError.new("Invalid Parse parameter count: #{num_params}")
      end
      oids = Array(Int32).new(num_params) do
        reader.read_bytes(Int32, IO::ByteFormat::BigEndian)
      end
      {stmt_name, query, oids}
    end

    def parse_bind_message(payload : Bytes) : {String, String, Array(FormatCode), Array(Bytes?), Array(FormatCode)}
      reader = IO::Memory.new(payload, writable: false)
      portal_name = read_cstring(reader)
      stmt_name = read_cstring(reader)

      if payload.size - reader.pos < 2
        raise ProtocolError.new("Truncated Bind parameter format count")
      end
      num_fmt = reader.read_bytes(Int16, IO::ByteFormat::BigEndian).to_i32
      if num_fmt < 0 || num_fmt * 2 > payload.size - reader.pos
        raise ProtocolError.new("Invalid Bind parameter format count: #{num_fmt}")
      end
      param_formats = Array(FormatCode).new(num_fmt) do
        FormatCode.from_i16(reader.read_bytes(Int16, IO::ByteFormat::BigEndian))
      end

      if payload.size - reader.pos < 2
        raise ProtocolError.new("Truncated Bind parameter value count")
      end
      num_vals = reader.read_bytes(Int16, IO::ByteFormat::BigEndian).to_i32
      if num_vals < 0 || num_vals * 4 > payload.size - reader.pos
        raise ProtocolError.new("Invalid Bind parameter value count: #{num_vals}")
      end
      param_values = Array(Bytes?).new(num_vals) do
        if payload.size - reader.pos < 4
          raise ProtocolError.new("Truncated Bind parameter length")
        end
        val_len = reader.read_bytes(Int32, IO::ByteFormat::BigEndian)
        if val_len < 0
          nil
        elsif val_len == 0
          Bytes.empty
        else
          if val_len > payload.size - reader.pos
            raise ProtocolError.new("Bind parameter length #{val_len} exceeds remaining payload (#{payload.size - reader.pos})")
          end
          raw = Bytes.new(val_len)
          reader.read_fully(raw)
          raw
        end
      end

      if payload.size - reader.pos < 2
        raise ProtocolError.new("Truncated Bind result format count")
      end
      num_res_fmt = reader.read_bytes(Int16, IO::ByteFormat::BigEndian).to_i32
      if num_res_fmt < 0 || num_res_fmt * 2 > payload.size - reader.pos
        raise ProtocolError.new("Invalid Bind result format count: #{num_res_fmt}")
      end
      result_formats = Array(FormatCode).new(num_res_fmt) do
        FormatCode.from_i16(reader.read_bytes(Int16, IO::ByteFormat::BigEndian))
      end

      {portal_name, stmt_name, param_formats, param_values, result_formats}
    end

    def parse_describe_message(payload : Bytes) : {Char, String}
      reader = IO::Memory.new(payload, writable: false)
      kind = reader.read_byte || raise ProtocolError.new("Empty Describe message")
      name = read_cstring(reader)
      {kind.chr, name}
    end

    def parse_execute_message(payload : Bytes) : {String, Int32}
      reader = IO::Memory.new(payload, writable: false)
      portal_name = read_cstring(reader)
      if payload.size - reader.pos < 4
        raise ProtocolError.new("Truncated Execute max_rows field")
      end
      max_rows = reader.read_bytes(Int32, IO::ByteFormat::BigEndian)
      {portal_name, max_rows}
    end

    def parse_close_message(payload : Bytes) : {Char, String}
      reader = IO::Memory.new(payload, writable: false)
      kind = reader.read_byte || raise ProtocolError.new("Empty Close message")
      name = read_cstring(reader)
      {kind.chr, name}
    end

    def parse_error_response(payload : Bytes) : QueryError
      reader = IO::Memory.new(payload, writable: false)
      severity = "ERROR"
      sqlstate = "42000"
      message = ""
      detail : String? = nil
      hint : String? = nil
      position : String? = nil
      where : String? = nil
      schema_name : String? = nil
      table_name : String? = nil
      column_name : String? = nil
      constraint_name : String? = nil

      loop do
        code_byte = reader.read_byte
        break unless code_byte
        break if code_byte == 0_u8
        val = read_cstring(reader)
        case code_byte.chr
        when 'S' then severity = val
        when 'V' then severity = val if severity == "ERROR"
        when 'C' then sqlstate = val
        when 'M' then message = val
        when 'D' then detail = val
        when 'H' then hint = val
        when 'P' then position = val
        when 'W' then where = val
        when 's' then schema_name = val
        when 't' then table_name = val
        when 'c' then column_name = val
        when 'n' then constraint_name = val
        end
      end

      QueryError.new(
        severity: severity,
        sqlstate: sqlstate,
        server_message: message,
        detail: detail,
        hint: hint,
        position: position,
        where: where,
        schema_name: schema_name,
        table_name: table_name,
        column_name: column_name,
        constraint_name: constraint_name,
      )
    end

    def parse_notice_response(payload : Bytes) : Notice
      reader = IO::Memory.new(payload, writable: false)
      severity = "NOTICE"
      sqlstate = "00000"
      message = ""
      detail : String? = nil
      hint : String? = nil

      loop do
        code_byte = reader.read_byte
        break unless code_byte
        break if code_byte == 0_u8
        val = read_cstring(reader)
        case code_byte.chr
        when 'S' then severity = val
        when 'C' then sqlstate = val
        when 'M' then message = val
        when 'D' then detail = val
        when 'H' then hint = val
        end
      end

      Notice.new(severity: severity, sqlstate: sqlstate, message: message, detail: detail, hint: hint)
    end

    def parse_copy_response(payload : Bytes) : CopySpec
      if payload.size < 3
        raise ProtocolError.new("Truncated CopyResponse header (#{payload.size} bytes)")
      end
      format = payload[0].to_i8!
      num_cols = IO::ByteFormat::BigEndian.decode(Int16, payload[1, 2]).to_i32
      if num_cols < 0 || num_cols * 2 > payload.size - 3
        raise ProtocolError.new("Invalid CopyResponse column count: #{num_cols}")
      end
      col_fmts = Array(Int16).new(num_cols) do |i|
        IO::ByteFormat::BigEndian.decode(Int16, payload[3 + i * 2, 2])
      end
      CopySpec.new(format, col_fmts)
    end

    # --------------------------------------------------------------------------
    # Binary Scalar Encoding / Decoding Helpers
    # --------------------------------------------------------------------------

    def encode_binary_bool(val : Bool) : Bytes
      Bytes[val ? 1_u8 : 0_u8]
    end

    def encode_binary_int2(val : Int16) : Bytes
      buf = Bytes.new(2)
      IO::ByteFormat::BigEndian.encode(val, buf)
      buf
    end

    def encode_binary_int4(val : Int32) : Bytes
      buf = Bytes.new(4)
      IO::ByteFormat::BigEndian.encode(val, buf)
      buf
    end

    def encode_binary_int8(val : Int64) : Bytes
      buf = Bytes.new(8)
      IO::ByteFormat::BigEndian.encode(val, buf)
      buf
    end

    def encode_binary_float4(val : Float32) : Bytes
      buf = Bytes.new(4)
      IO::ByteFormat::BigEndian.encode(val.unsafe_as(UInt32), buf)
      buf
    end

    def encode_binary_float8(val : Float64) : Bytes
      buf = Bytes.new(8)
      IO::ByteFormat::BigEndian.encode(val.unsafe_as(UInt64), buf)
      buf
    end

    def encode_binary_date(unix_days : Int32) : Bytes
      encode_binary_int4(unix_days - PG_EPOCH_UNIX_DAYS)
    end

    def encode_binary_timestamp(unix_micros : Int64) : Bytes
      encode_binary_int8(unix_micros - PG_EPOCH_UNIX_MICROS)
    end

    def decode_param_to_string(raw : Bytes, format : FormatCode, oid : Int32) : String
      return String.new(raw) if format.text?

      case oid
      when OID_BOOL
        raise ProtocolError.new("Invalid binary bool length: #{raw.size}") unless raw.size == 1
        raw[0] != 0_u8 ? "true" : "false"
      when OID_INT2
        raise ProtocolError.new("Invalid binary int2 length: #{raw.size}") unless raw.size == 2
        IO::ByteFormat::BigEndian.decode(Int16, raw).to_s
      when OID_INT4
        raise ProtocolError.new("Invalid binary int4 length: #{raw.size}") unless raw.size == 4
        IO::ByteFormat::BigEndian.decode(Int32, raw).to_s
      when OID_INT8
        raise ProtocolError.new("Invalid binary int8 length: #{raw.size}") unless raw.size == 8
        IO::ByteFormat::BigEndian.decode(Int64, raw).to_s
      when OID_FLOAT4
        raise ProtocolError.new("Invalid binary float4 length: #{raw.size}") unless raw.size == 4
        IO::ByteFormat::BigEndian.decode(UInt32, raw).unsafe_as(Float32).to_s
      when OID_FLOAT8
        raise ProtocolError.new("Invalid binary float8 length: #{raw.size}") unless raw.size == 8
        IO::ByteFormat::BigEndian.decode(UInt64, raw).unsafe_as(Float64).to_s
      when OID_DATE
        raise ProtocolError.new("Invalid binary date length: #{raw.size}") unless raw.size == 4
        pg_days = IO::ByteFormat::BigEndian.decode(Int32, raw)
        Time.unix((pg_days.to_i64 + PG_EPOCH_UNIX_DAYS) * 86_400_i64).to_s("%Y-%m-%d")
      when OID_TIMESTAMP, OID_TIMESTAMPTZ
        raise ProtocolError.new("Invalid binary timestamp length: #{raw.size}") unless raw.size == 8
        pg_us = IO::ByteFormat::BigEndian.decode(Int64, raw)
        unix_us = pg_us + PG_EPOCH_UNIX_MICROS
        secs = unix_us // 1_000_000_i64
        rem = unix_us % 1_000_000_i64
        t = Time.unix(secs) + Time::Span.new(nanoseconds: (rem * 1_000_i64).to_i32)
        t.nanosecond == 0 ? t.to_s("%Y-%m-%d %H:%M:%S") : t.to_s("%Y-%m-%d %H:%M:%S.%6N")
      else
        String.new(raw)
      end
    end

    private def write_error_field(buf : IO::Memory, code : Char, value : String) : Nil
      buf.write_byte(code.ord.to_u8)
      write_cstring(buf, value)
    end

    private def write_copy_response(io : IO, msg_type : Char, spec : CopySpec) : Nil
      write_message(io, msg_type) do |buf|
        buf.write_byte(spec.format.to_u8!)
        buf.write_bytes(spec.column_formats.size.to_i16, IO::ByteFormat::BigEndian)
        spec.column_formats.each { |f| buf.write_bytes(f, IO::ByteFormat::BigEndian) }
      end
    end
  end
end
