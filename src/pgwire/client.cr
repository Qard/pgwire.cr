require "openssl"
require "socket"

module PgWire
  # Pure-Crystal PostgreSQL Wire Protocol v3.0 client.
  #
  # Supports TLS negotiation (`SSLRequest`), Trust / Cleartext / MD5 / SCRAM-SHA-256
  # authentication, Simple Query, streaming rows, Extended Query (`Parse`/`Bind`/
  # `Describe`/`Execute`/`Close`/`Sync`/`Flush`), `CancelRequest`, `COPY IN`/`COPY OUT`,
  # and `NoticeResponse` capture.
  class Client
    enum SslMode
      Disable
      Prefer
      Require
    end

    getter host : String
    getter port : Int32
    getter server_params : Hash(String, String)
    getter backend_pid : Int32 = 0
    getter backend_secret_key : Int32 = 0
    getter? ssl_active : Bool = false
    getter? ssl_rejected : Bool = false
    getter last_fields : Array(FieldDescription)
    getter last_command_tag : String = ""
    getter last_param_oids : Array(Int32)
    getter ready_status : TxStatus = TxStatus::Idle
    getter notices : Array(Notice)
    property on_notice : Proc(Notice, Nil)?

    @raw_socket : TCPSocket
    @socket : IO
    @read_buf = Bytes.new(8192)
    @max_message_bytes : Int32

    def self.connect(
      host : String,
      port : Int32,
      user : String = "postgres",
      database : String? = nil,
      password : String? = nil,
      ssl_mode : SslMode = SslMode::Prefer,
      ssl_context : OpenSSL::SSL::Context::Client? = nil,
      application_name : String = "pgwire.cr",
      startup_params : Hash(String, String)? = nil,
      connect_timeout : Time::Span? = nil,
      read_timeout : Time::Span? = nil,
      write_timeout : Time::Span? = nil,
      max_message_bytes : Int32 = Codec::MAX_MESSAGE_BYTES,
    ) : Client
      socket = TCPSocket.new(host, port, connect_timeout: connect_timeout)
      begin
        new(
          socket,
          host: host,
          port: port,
          user: user,
          database: database || user,
          password: password,
          ssl_mode: ssl_mode,
          ssl_context: ssl_context,
          application_name: application_name,
          startup_params: startup_params,
          read_timeout: read_timeout,
          write_timeout: write_timeout,
          max_message_bytes: max_message_bytes,
        )
      rescue ex
        socket.close rescue nil
        raise ex
      end
    end

    # Sends an out-of-band `CancelRequest` on a fresh TCP connection.
    def self.cancel(host : String, port : Int32, pid : Int32, secret_key : Int32) : Nil
      sock = TCPSocket.new(host, port)
      begin
        Codec.write_cancel_request(sock, pid, secret_key)
        sock.flush
      ensure
        sock.close rescue nil
      end
    end

    def initialize(
      raw_socket : TCPSocket,
      @host : String = "127.0.0.1",
      @port : Int32 = 5432,
      user : String = "postgres",
      database : String = "postgres",
      password : String? = nil,
      ssl_mode : SslMode = SslMode::Prefer,
      ssl_context : OpenSSL::SSL::Context::Client? = nil,
      application_name : String = "pgwire.cr",
      startup_params : Hash(String, String)? = nil,
      read_timeout : Time::Span? = nil,
      write_timeout : Time::Span? = nil,
      @max_message_bytes : Int32 = Codec::MAX_MESSAGE_BYTES,
    )
      @raw_socket = raw_socket
      @raw_socket.tcp_nodelay = true
      @raw_socket.sync = false
      @raw_socket.buffer_size = 65_536
      @raw_socket.read_timeout = read_timeout if read_timeout
      @raw_socket.write_timeout = write_timeout if write_timeout
      @socket = raw_socket
      @server_params = {} of String => String
      @last_fields = [] of FieldDescription
      @last_param_oids = [] of Int32
      @notices = [] of Notice

      negotiate_ssl(ssl_mode, ssl_context)

      params = {
        "user"             => user,
        "database"         => database,
        "application_name" => application_name,
      }
      startup_params.try(&.each { |k, v| params[k] = v })
      Codec.write_startup_message(@socket, params)
      @socket.flush

      perform_handshake(user, password)
    end

    # Sends an out-of-band `CancelRequest` targeting this client's backend.
    def cancel : Nil
      Client.cancel(@host, @port, @backend_pid, @backend_secret_key)
    end

    # Executes a Simple Query (`'Q'`) and returns a buffered `QueryResult`.
    def simple_query(sql : String) : QueryResult
      Codec.write_query(@socket, sql)
      @socket.flush
      collect_until_ready
    end

    # Executes a Simple Query (`'Q'`) and streams each `DataRow` directly to the block.
    # Returns the final command tag.
    def simple_query_each(sql : String, & : Array(Bytes?) ->) : String
      Codec.write_query(@socket, sql)
      @socket.flush
      stream_until_ready { |row| yield row }
      @last_command_tag
    end

    # Convenience helper executing a Simple Query and returning `{column_names, string_rows}`.
    def simple_query_strings(sql : String) : {Array(String), Array(Array(String?))}
      res = simple_query(sql)
      {res.column_names, res.string_rows}
    end

    # Executes a full Extended Query cycle (`Parse` -> `Bind` -> `Describe` -> `Execute`
    # -> optional `Close` -> `Sync`) and returns a `QueryResult`.
    def extended_query(
      sql : String,
      params : Array(Bytes?) = [] of Bytes?,
      param_oids : Array(Int32) = [] of Int32,
      param_formats : Array(FormatCode) = [] of FormatCode,
      result_formats : Array(FormatCode) = [] of FormatCode,
      statement_name : String = "",
      portal_name : String = "",
      max_rows : Int32 = 0,
      describe_target : Char = 'P',
      close_after : Bool = true,
    ) : QueryResult
      send_parse(statement_name, sql, param_oids)
      send_bind(portal_name, statement_name, params, param_formats, result_formats)
      send_describe(describe_target, describe_target == 'S' ? statement_name : portal_name)
      send_execute(portal_name, max_rows)
      if close_after
        send_close('P', portal_name)
        send_close('S', statement_name)
      end
      send_sync
      @socket.flush
      collect_until_ready
    end

    # Convenience overload accepting `Array(String?)` parameters.
    def extended_query(
      sql : String,
      params : Array(String?),
      param_oids : Array(Int32) = [] of Int32,
      result_formats : Array(FormatCode) = [] of FormatCode,
      statement_name : String = "",
      portal_name : String = "",
      max_rows : Int32 = 0,
      describe_target : Char = 'P',
      close_after : Bool = true,
    ) : QueryResult
      raw_params = params.map { |p| p ? p.to_slice : nil }
      extended_query(
        sql: sql,
        params: raw_params,
        param_oids: param_oids,
        param_formats: [] of FormatCode,
        result_formats: result_formats,
        statement_name: statement_name,
        portal_name: portal_name,
        max_rows: max_rows,
        describe_target: describe_target,
        close_after: close_after,
      )
    end

    def send_parse(
      statement_name : String,
      sql : String,
      param_oids : Array(Int32) = [] of Int32,
    ) : Nil
      Codec.write_parse(@socket, statement_name, sql, param_oids)
    end

    def send_bind(
      portal_name : String,
      statement_name : String,
      params : Array(Bytes?),
      param_formats : Array(FormatCode) = [] of FormatCode,
      result_formats : Array(FormatCode) = [] of FormatCode,
    ) : Nil
      Codec.write_bind(@socket, portal_name, statement_name, params, param_formats, result_formats)
    end

    def send_bind(
      portal_name : String,
      statement_name : String,
      params : Array(String?),
      result_formats : Array(FormatCode) = [] of FormatCode,
    ) : Nil
      raw = params.map { |p| p ? p.to_slice : nil }
      Codec.write_bind(@socket, portal_name, statement_name, raw, [] of FormatCode, result_formats)
    end

    def send_describe(target_type : Char, name : String) : Nil
      Codec.write_describe(@socket, target_type, name)
    end

    def send_execute(portal_name : String, max_rows : Int32 = 0) : Nil
      Codec.write_execute(@socket, portal_name, max_rows)
    end

    def send_close(target_type : Char, name : String) : Nil
      Codec.write_close(@socket, target_type, name)
    end

    def send_flush : Nil
      Codec.write_flush(@socket)
      @socket.flush
    end

    def send_sync : Nil
      Codec.write_sync(@socket)
    end

    def flush : Nil
      @socket.flush
    end

    def read_message : {Char, Bytes}?
      Codec.read_message(@socket, @max_message_bytes)
    end

    # Runs a `COPY ... FROM STDIN` statement, yielding a `CopyOutWriter` to
    # transmit `CopyData` chunks, then completes with `CopyDone` (or `CopyFail`
    # if the block raises). Returns the server's `CommandComplete` tag.
    def copy_in(sql : String, & : CopyOutWriter ->) : String
      Codec.write_query(@socket, sql)
      @socket.flush

      loop do
        msg = Codec.read_message(@socket, @max_message_bytes) || raise IO::EOFError.new("Server closed during COPY IN")
        msg_type, payload = msg
        case msg_type
        when 'G'
          _spec = Codec.parse_copy_response(payload)
          break
        when 'N'
          record_notice(Codec.parse_notice_response(payload))
        when 'E'
          err = Codec.parse_error_response(payload)
          drain_until_ready
          raise err
        when 'Z'
          @ready_status = payload.empty? ? TxStatus::Idle : TxStatus.from_char(payload[0].chr)
          raise ProtocolError.new("Server did not enter COPY IN mode for #{sql.inspect}")
        end
      end

      writer = CopyOutWriter.new(@socket)
      begin
        yield writer
      rescue ex
        Codec.write_copy_fail(@socket, ex.message || ex.class.name)
        @socket.flush
        collect_until_ready
        raise ex
      end

      Codec.write_copy_done(@socket)
      @socket.flush
      collect_until_ready
      @last_command_tag
    end

    # Runs a `COPY ... TO STDOUT` statement, yielding each `CopyData` chunk
    # until `CopyDone`, and returns the server's `CommandComplete` tag.
    def copy_out(sql : String, & : Bytes ->) : String
      Codec.write_query(@socket, sql)
      @socket.flush

      @last_command_tag = ""
      captured_error : QueryError? = nil

      loop do
        msg = Codec.read_message(@socket, @max_message_bytes) || raise IO::EOFError.new("Server closed during COPY OUT")
        msg_type, payload = msg
        case msg_type
        when 'H'
          _spec = Codec.parse_copy_response(payload)
        when 'd'
          yield payload
        when 'c'
          # CopyDone
        when 'C'
          @last_command_tag = Codec.read_cstring(IO::Memory.new(payload, writable: false))
        when 'N'
          record_notice(Codec.parse_notice_response(payload))
        when 'E'
          captured_error ||= Codec.parse_error_response(payload)
        when 'Z'
          @ready_status = payload.empty? ? TxStatus::Idle : TxStatus.from_char(payload[0].chr)
          break
        end
      end

      if err = captured_error
        raise err
      end
      @last_command_tag
    end

    def close : Nil
      begin
        Codec.write_terminate(@socket)
        @socket.flush
      rescue
      ensure
        @socket.close rescue nil
      end
    end

    private def negotiate_ssl(ssl_mode : SslMode, ssl_context : OpenSSL::SSL::Context::Client?) : Nil
      return if ssl_mode.disable?

      Codec.write_ssl_request(@socket)
      @socket.flush
      reply = @socket.read_byte || raise IO::EOFError.new("Server closed connection during SSLRequest")

      case reply.chr
      when 'N'
        @ssl_rejected = true
        if ssl_mode.require?
          raise ProtocolError.new("Server rejected TLS upgrade (ssl_mode=Require)")
        end
      when 'S'
        ctx = ssl_context || OpenSSL::SSL::Context::Client.new
        ssl = OpenSSL::SSL::Socket::Client.new(@raw_socket, ctx, sync_close: true)
        ssl.sync = false
        ssl.buffer_size = 65_536
        @socket = ssl
        @ssl_active = true
      else
        raise ProtocolError.new("Unexpected SSLRequest reply byte: #{reply.chr.inspect}")
      end
    end

    private def perform_handshake(user : String, password : String?) : Nil
      scram : ScramSha256Authenticator::ClientExchange? = nil

      loop do
        msg = Codec.read_message(@socket, @max_message_bytes) || raise IO::EOFError.new("Server closed during startup")
        msg_type, payload = msg

        case msg_type
        when 'R'
          auth_code, rest = Codec.parse_auth_message(payload)
          case auth_code
          when AUTH_OK
            # Authentication succeeded
          when AUTH_CLEARTEXT_PASSWORD
            Codec.write_password_message(@socket, password || "")
            @socket.flush
          when AUTH_MD5_PASSWORD
            raise ProtocolError.new("Truncated MD5 salt") unless rest.size >= 4
            resp = Md5Authenticator.compute_response(user, password || "", rest[0, 4])
            Codec.write_password_message(@socket, resp)
            @socket.flush
          when AUTH_SASL
            mechs = Codec.parse_sasl_mechanisms(rest)
            unless mechs.includes?(ScramSha256Authenticator::MECHANISM)
              raise ProtocolError.new("Server SASL mechanisms #{mechs.inspect} do not include SCRAM-SHA-256")
            end
            exchange = ScramSha256Authenticator::ClientExchange.new(password || "")
            scram = exchange
            Codec.write_sasl_initial_response(
              @socket,
              ScramSha256Authenticator::MECHANISM,
              exchange.client_first_message,
            )
            @socket.flush
          when AUTH_SASL_CONTINUE
            exchange = scram || raise ProtocolError.new("Unexpected AuthenticationSASLContinue")
            client_final = exchange.process_server_first(String.new(rest))
            Codec.write_sasl_response(@socket, client_final)
            @socket.flush
          when AUTH_SASL_FINAL
            exchange = scram || raise ProtocolError.new("Unexpected AuthenticationSASLFinal")
            exchange.verify_server_final(String.new(rest))
          else
            raise ProtocolError.new("Unsupported PostgreSQL authentication code: #{auth_code}")
          end
        when 'S'
          k, v = Codec.parse_parameter_status(payload)
          @server_params[k] = v
        when 'K'
          @backend_pid, @backend_secret_key = Codec.parse_backend_key_data(payload)
        when 'N'
          record_notice(Codec.parse_notice_response(payload))
        when 'E'
          raise Codec.parse_error_response(payload)
        when 'Z'
          @ready_status = payload.empty? ? TxStatus::Idle : TxStatus.from_char(payload[0].chr)
          break
        end
      end
    end

    private def collect_until_ready : QueryResult
      rows = [] of Array(Bytes?)
      empty = false
      stream_until_ready do |row|
        rows << row
      end
      empty = @last_fields.empty? && @last_command_tag.empty? && rows.empty?
      QueryResult.new(@last_fields, rows, @last_command_tag, empty_query: empty)
    end

    private def stream_until_ready(& : Array(Bytes?) ->) : Nil
      @last_fields = [] of FieldDescription
      @last_command_tag = ""
      captured_error : QueryError? = nil

      loop do
        msg = Codec.read_message_into(@socket, @read_buf, @max_message_bytes)
        unless msg
          if err = captured_error
            raise err
          end
          raise IO::EOFError.new("Server closed connection")
        end
        msg_type, payload, @read_buf = msg
        case msg_type
        when 'T'
          @last_fields = Codec.parse_row_description(payload)
        when 't'
          @last_param_oids = Codec.parse_parameter_description(payload)
        when 'n'
          @last_fields = [] of FieldDescription
        when 'D'
          yield Codec.parse_data_row(payload)
        when 'C'
          @last_command_tag = Codec.read_cstring(IO::Memory.new(payload, writable: false))
        when 'I'
          @last_command_tag = ""
        when 'S'
          k, v = Codec.parse_parameter_status(payload)
          @server_params[k] = v
        when 'N'
          record_notice(Codec.parse_notice_response(payload))
        when '1', '2', '3', 's'
          # ParseComplete, BindComplete, CloseComplete, PortalSuspended
        when 'E'
          captured_error ||= Codec.parse_error_response(payload)
        when 'Z'
          @ready_status = payload.empty? ? TxStatus::Idle : TxStatus.from_char(payload[0].chr)
          break
        end
      end

      if err = captured_error
        raise err
      end
    end

    private def drain_until_ready : Nil
      loop do
        msg = Codec.read_message(@socket, @max_message_bytes) || break
        if msg[0] == 'Z'
          @ready_status = msg[1].empty? ? TxStatus::Idle : TxStatus.from_char(msg[1][0].chr)
          break
        end
      end
    end

    private def record_notice(notice : Notice) : Nil
      @notices << notice
      @on_notice.try(&.call(notice))
    end
  end
end
