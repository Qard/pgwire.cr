require "openssl"
require "random/secure"
require "set"
require "socket"
require "sync"

module PgWire
  # Multi-connection PostgreSQL Wire Protocol v3.0 TCP/TLS server.
  #
  # Supports:
  # - `SSLRequest` TLS upgrade with hot-reloadable `OpenSSL::SSL::Context::Server`
  #   (`ssl_context=` or `ssl_context_provider`) and `require_tls` enforcement
  # - `GSSENCRequest` graceful decline (`'N'`)
  # - `CancelRequest` routing by `(backend_pid, secret_key)`
  # - Pluggable `Authenticator` (Trust, Cleartext, MD5, SCRAM-SHA-256, or custom)
  # - Pluggable `Handler` (Simple Query, Extended Query, COPY, Notices)
  # - Connection limits (`max_connections`), socket timeouts, and frame-size caps
  class Server
    alias HandlerFactory = Proc(Handler)
    alias SslContextProvider = Proc(OpenSSL::SSL::Context::Server?)

    getter host : String
    getter port : Int32
    getter server_version : String
    getter authenticator : Authenticator
    getter? require_tls : Bool
    getter max_connections : Int32?
    getter read_timeout : Time::Span?
    getter write_timeout : Time::Span?
    getter max_message_bytes : Int32
    getter default_params : Hash(String, String)

    @handler_factory : HandlerFactory
    @ssl_context : Atomic(OpenSSL::SSL::Context::Server?)
    @ssl_context_provider : SslContextProvider?
    @server : TCPServer
    @running = Atomic(Bool).new(false)
    @next_pid = Atomic(Int32).new(1000)
    @exec_ctx : Fiber::ExecutionContext
    @state_mutex = Sync::Mutex.new
    @active_sockets = Set(TCPSocket).new
    @active_contexts = {} of {Int32, Int32} => {ConnectionContext, Handler}

    def initialize(
      handler : Handler,
      @host : String = "127.0.0.1",
      port : Int32 = 0,
      @authenticator : Authenticator = TrustAuthenticator.new,
      ssl_context : OpenSSL::SSL::Context::Server? = nil,
      @ssl_context_provider : SslContextProvider? = nil,
      @require_tls : Bool = false,
      @max_connections : Int32? = nil,
      @read_timeout : Time::Span? = nil,
      @write_timeout : Time::Span? = nil,
      @max_message_bytes : Int32 = Codec::MAX_MESSAGE_BYTES,
      @server_version : String = "16.0 (pgwire.cr #{PgWire::VERSION})",
      default_params : Hash(String, String)? = nil,
      @exec_ctx : Fiber::ExecutionContext = Fiber::ExecutionContext.default,
    )
      @handler_factory = -> : Handler { handler }
      @ssl_context = Atomic(OpenSSL::SSL::Context::Server?).new(ssl_context)
      @default_params = build_default_params(default_params)
      @server = TCPServer.new(@host, port)
      @port = @server.local_address.port
    end

    def initialize(
      handler_factory : HandlerFactory,
      @host : String = "127.0.0.1",
      port : Int32 = 0,
      @authenticator : Authenticator = TrustAuthenticator.new,
      ssl_context : OpenSSL::SSL::Context::Server? = nil,
      @ssl_context_provider : SslContextProvider? = nil,
      @require_tls : Bool = false,
      @max_connections : Int32? = nil,
      @read_timeout : Time::Span? = nil,
      @write_timeout : Time::Span? = nil,
      @max_message_bytes : Int32 = Codec::MAX_MESSAGE_BYTES,
      @server_version : String = "16.0 (pgwire.cr #{PgWire::VERSION})",
      default_params : Hash(String, String)? = nil,
      @exec_ctx : Fiber::ExecutionContext = Fiber::ExecutionContext.default,
    )
      @handler_factory = handler_factory
      @ssl_context = Atomic(OpenSSL::SSL::Context::Server?).new(ssl_context)
      @default_params = build_default_params(default_params)
      @server = TCPServer.new(@host, port)
      @port = @server.local_address.port
    end

    # Convenience constructor accepting a simple query block.
    def self.new(
      host : String = "127.0.0.1",
      port : Int32 = 0,
      authenticator : Authenticator = TrustAuthenticator.new,
      ssl_context : OpenSSL::SSL::Context::Server? = nil,
      ssl_context_provider : SslContextProvider? = nil,
      require_tls : Bool = false,
      max_connections : Int32? = nil,
      read_timeout : Time::Span? = nil,
      write_timeout : Time::Span? = nil,
      max_message_bytes : Int32 = Codec::MAX_MESSAGE_BYTES,
      server_version : String = "16.0 (pgwire.cr #{PgWire::VERSION})",
      default_params : Hash(String, String)? = nil,
      exec_ctx : Fiber::ExecutionContext = Fiber::ExecutionContext.default,
      &block : ConnectionContext, String, Array(String?) -> QueryResult
    ) : Server
      new(
        handler: BlockHandler.new(&block),
        host: host,
        port: port,
        authenticator: authenticator,
        ssl_context: ssl_context,
        ssl_context_provider: ssl_context_provider,
        require_tls: require_tls,
        max_connections: max_connections,
        read_timeout: read_timeout,
        write_timeout: write_timeout,
        max_message_bytes: max_message_bytes,
        server_version: server_version,
        default_params: default_params,
        exec_ctx: exec_ctx,
      )
    end

    # Returns the active TLS server context (consulting `ssl_context_provider` first).
    def ssl_context : OpenSSL::SSL::Context::Server?
      if provider = @ssl_context_provider
        provider.call
      else
        @ssl_context.get
      end
    end

    # Hot-swaps the static TLS server context for subsequent `SSLRequest` upgrades.
    def ssl_context=(ctx : OpenSSL::SSL::Context::Server?) : OpenSSL::SSL::Context::Server?
      @ssl_context.set(ctx)
      ctx
    end

    def running? : Bool
      @running.get
    end

    def active_connections_count : Int32
      @state_mutex.synchronize { @active_sockets.size }
    end

    # Begins accepting client connections in a background fiber.
    def start : Nil
      return if @running.swap(true)
      @exec_ctx.spawn do
        while @running.get
          begin
            client = @server.accept?
            break unless client
            spawn_connection(client)
          rescue IO::Error
            break
          end
        end
      end
    end

    # Stops accepting new connections, cancels active queries, and closes all client sockets.
    def shutdown : Nil
      return unless @running.swap(false)
      @server.close rescue nil
      sockets, contexts = @state_mutex.synchronize do
        ctxs = @active_contexts.values
        @active_contexts.clear
        list = @active_sockets.to_a
        @active_sockets.clear
        {list, ctxs}
      end
      contexts.each do |(ctx, handler)|
        ctx.cancel!
        handler.on_cancel(ctx) rescue nil
      end
      sockets.each { |s| s.close rescue nil }
    end

    # Alias for `#shutdown`.
    def stop : Nil
      shutdown
    end

    protected def next_backend_key : {Int32, Int32}
      pid = @next_pid.add(1)
      secret = Random::Secure.rand(Int32)
      {pid, secret}
    end

    protected def register_context(pid : Int32, secret : Int32, ctx : ConnectionContext, handler : Handler) : Nil
      @state_mutex.synchronize { @active_contexts[{pid, secret}] = {ctx, handler} }
    end

    protected def unregister_context(pid : Int32, secret : Int32) : Nil
      @state_mutex.synchronize { @active_contexts.delete({pid, secret}) }
    end

    protected def trigger_cancel(pid : Int32, secret : Int32) : Bool
      entry = @state_mutex.synchronize { @active_contexts[{pid, secret}]? }
      return false unless entry
      ctx, handler = entry
      ctx.cancel!
      handler.on_cancel(ctx) rescue nil
      true
    end

    protected def create_handler : Handler
      @handler_factory.call
    end

    private def build_default_params(overrides : Hash(String, String)?) : Hash(String, String)
      params = {
        "server_version"                => @server_version,
        "server_version_num"            => "160000",
        "server_encoding"               => "UTF8",
        "client_encoding"               => "UTF8",
        "standard_conforming_strings"   => "on",
        "DateStyle"                     => "ISO, MDY",
        "TimeZone"                      => "UTC",
        "integer_datetimes"             => "on",
        "is_superuser"                  => "off",
        "transaction_isolation"         => "read committed",
        "transaction_read_only"         => "off",
        "default_transaction_read_only" => "off",
        "max_identifier_length"         => "63",
      }
      overrides.try(&.each { |k, v| params[k] = v })
      params
    end

    private def spawn_connection(socket : TCPSocket) : Nil
      rejected = @state_mutex.synchronize do
        if (limit = @max_connections) && @active_sockets.size >= limit
          true
        else
          @active_sockets.add(socket)
          false
        end
      end

      if rejected
        @exec_ctx.spawn do
          begin
            # Drain startup/SSLRequest briefly if needed, or immediately send FATAL 53300
            socket.read_timeout = 1.second
            socket.write_timeout = 1.second
            if pkt = Codec.read_startup_packet(socket)
              code, _ = pkt
              if code == SSL_REQUEST_CODE || code == GSSENC_REQUEST_CODE
                socket.write_byte('N'.ord.to_u8)
                socket.flush
                Codec.read_startup_packet(socket)
              end
            end
            Codec.write_error_response(socket, "sorry, too many clients already", "53300", "FATAL")
            socket.flush
          rescue
          ensure
            socket.close rescue nil
          end
        end
        return
      end

      @exec_ctx.spawn do
        begin
          Connection.new(self, socket).run
        ensure
          @state_mutex.synchronize { @active_sockets.delete(socket) }
          socket.close rescue nil
        end
      end
    end

    # Per-connection PostgreSQL Wire Protocol v3.0 state machine.
    private class Connection
      @server : Server
      @raw_socket : TCPSocket
      @socket : IO
      @ssl_active : Bool = false
      @pid : Int32
      @secret_key : Int32
      @handler : Handler
      @ctx : ConnectionContext? = nil
      @in_error_state : Bool = false

      def initialize(@server : Server, raw_socket : TCPSocket)
        @raw_socket = raw_socket
        @raw_socket.tcp_nodelay = true
        @raw_socket.sync = false
        @raw_socket.buffer_size = 65_536
        if rt = @server.read_timeout
          @raw_socket.read_timeout = rt
        end
        if wt = @server.write_timeout
          @raw_socket.write_timeout = wt
        end
        @socket = raw_socket
        @pid, @secret_key = @server.next_backend_key
        @handler = @server.create_handler
      end

      def run : Nil
        ctx = perform_startup
        return unless ctx
        @ctx = ctx
        @server.register_context(@pid, @secret_key, ctx, @handler)

        writer = RowWriter.new(@socket, @server.max_message_bytes)

        loop do
          msg = Codec.read_message(@socket, @server.max_message_bytes)
          break unless msg
          msg_type, payload = msg

          # Per PostgreSQL Extended Query protocol: after an error, discard all
          # incoming messages until Sync ('S') (or Terminate 'X' / Simple Query 'Q').
          if @in_error_state
            case msg_type
            when 'S'
              @in_error_state = false
              Codec.write_ready_for_query(@socket, ctx.tx_status)
              @socket.flush
            when 'X'
              break
            when 'Q'
              @in_error_state = false
              handle_simple_query(ctx, payload, writer)
            end
            next
          end

          case msg_type
          when 'Q'
            handle_simple_query(ctx, payload, writer)
          when 'P'
            handle_parse(ctx, payload)
          when 'B'
            handle_bind(ctx, payload)
          when 'D'
            handle_describe(ctx, payload)
          when 'E'
            handle_execute(ctx, payload, writer)
          when 'C'
            handle_close(ctx, payload)
          when 'S'
            Codec.write_ready_for_query(@socket, ctx.tx_status)
            @socket.flush
          when 'H'
            @socket.flush
          when 'X'
            break
          else
            Codec.write_error_response(
              @socket,
              "Unsupported PostgreSQL frontend message #{msg_type.inspect}",
              "0A000",
            )
            Codec.write_ready_for_query(@socket, ctx.tx_status)
            @socket.flush
          end
        end
      rescue ex : ProtocolError
        begin
          Codec.write_error_response(@socket, ex.message || "Protocol violation", "08P01", "FATAL")
          @socket.flush
        rescue
        end
      rescue IO::Error
        # Client disconnected or timed out
      ensure
        @server.unregister_context(@pid, @secret_key)
        if ctx = @ctx
          @handler.on_disconnect(ctx) rescue nil
        end
      end

      private def perform_startup : ConnectionContext?
        startup_params : Hash(String, String)? = nil

        loop do
          pkt = Codec.read_startup_packet(@socket)
          return nil unless pkt
          code, payload = pkt

          case code
          when SSL_REQUEST_CODE
            if ssl_ctx = @server.ssl_context
              @socket.write_byte('S'.ord.to_u8)
              @socket.flush
              begin
                ssl = OpenSSL::SSL::Socket::Server.new(@raw_socket, ssl_ctx, sync_close: true)
                ssl.sync = false
                ssl.buffer_size = 65_536
                @socket = ssl
                @ssl_active = true
              rescue OpenSSL::SSL::Error | IO::Error
                return nil
              end
            else
              @socket.write_byte('N'.ord.to_u8)
              @socket.flush
            end
          when GSSENC_REQUEST_CODE
            @socket.write_byte('N'.ord.to_u8)
            @socket.flush
          when CANCEL_REQUEST_CODE
            if payload.size >= 8
              target_pid, target_secret = Codec.parse_cancel_request(payload)
              @server.trigger_cancel(target_pid, target_secret)
            end
            return nil
          when PROTOCOL_VERSION_3
            if @server.require_tls? && !@ssl_active
              Codec.write_error_response(@socket, "SSL connection is required", "28000", "FATAL")
              @socket.flush
              return nil
            end
            startup_params = Codec.parse_startup_params(payload)
            break
          else
            Codec.write_error_response(@socket, "Unsupported protocol version: #{code}", "0A000", "FATAL")
            @socket.flush
            return nil
          end
        end

        params = startup_params || {} of String => String
        user = params["user"]? || "postgres"
        database = params["database"]?.presence || user
        remote_addr = @raw_socket.remote_address rescue nil

        auth_ctx = AuthContext.new(
          user: user,
          database: database,
          startup_params: params,
          ssl_active: @ssl_active,
          remote_address: remote_addr,
        )

        auth_result = begin
          @server.authenticator.authenticate(@socket, auth_ctx)
        rescue ex : AuthError
          AuthResult.fail(ex.message || "authentication failed", ex.sqlstate)
        rescue ex : QueryError
          AuthResult.fail(ex.server_message, ex.sqlstate)
        end

        unless auth_result.authenticated?
          Codec.write_error_response(
            @socket,
            auth_result.error_message || "authentication failed for user \"#{user}\"",
            auth_result.sqlstate,
            "FATAL",
          )
          @socket.flush
          return nil
        end

        server_params = @server.default_params.dup
        if app = params["application_name"]?
          server_params["application_name"] = app
        end
        auth_result.extra_params.each { |k, v| server_params[k] = v }

        ctx = ConnectionContext.new(
          io: @socket,
          backend_pid: @pid,
          secret_key: @secret_key,
          user: user,
          database: database,
          startup_params: params,
          server_params: server_params,
          ssl_active: @ssl_active,
          remote_address: remote_addr,
          auth_result: auth_result,
        )

        begin
          @handler.on_startup(ctx)
        rescue ex : QueryError
          Codec.write_error_response(@socket, ex)
          @socket.flush
          return nil
        rescue ex
          Codec.write_error_response(@socket, ex.message || "startup failed", "08006", "FATAL")
          @socket.flush
          return nil
        end

        Codec.write_auth_ok(@socket)
        ctx.server_params.each do |k, v|
          Codec.write_parameter_status(@socket, k, v)
        end
        Codec.write_backend_key_data(@socket, @pid, @secret_key)
        ctx.mark_startup_complete!
        Codec.write_ready_for_query(@socket, ctx.tx_status)
        @socket.flush
        ctx
      end

      private def handle_simple_query(ctx : ConnectionContext, payload : Bytes, writer : RowWriter) : Nil
        ctx.reset_cancel!
        sql = Codec.read_cstring(IO::Memory.new(payload, writable: false))
        begin
          @handler.on_simple_query(ctx, sql, writer)
        rescue ex : IO::Error | ProtocolError
          raise ex
        rescue ex
          write_exception(ex)
        end
        Codec.write_ready_for_query(@socket, ctx.tx_status)
        @socket.flush
      end

      private def handle_parse(ctx : ConnectionContext, payload : Bytes) : Nil
        stmt_name, query, param_oids = Codec.parse_parse_message(payload)
        stmt = @handler.on_parse(ctx, stmt_name, query, param_oids)
        ctx.statements[stmt_name] = stmt
        Codec.write_parse_complete(@socket)
      rescue ex : IO::Error | ProtocolError
        raise ex
      rescue ex
        handle_extended_error(ex)
      end

      private def handle_bind(ctx : ConnectionContext, payload : Bytes) : Nil
        portal_name, stmt_name, param_formats, param_values, result_formats = Codec.parse_bind_message(payload)
        stmt = ctx.statements[stmt_name]? ||
               raise QueryError.new("ERROR", "26000", "prepared statement #{stmt_name.inspect} does not exist")

        portal = Portal.new(
          name: portal_name,
          statement_name: stmt_name,
          query: stmt.query,
          param_oids: stmt.param_oids,
          param_values: param_values,
          param_formats: param_formats,
          result_formats: result_formats,
          fields: stmt.fields,
          empty_query: stmt.empty_query?,
        )
        @handler.on_bind(ctx, portal, stmt)
        ctx.portals[portal_name] = portal
        Codec.write_bind_complete(@socket)
      rescue ex : IO::Error | ProtocolError
        raise ex
      rescue ex
        handle_extended_error(ex)
      end

      private def handle_describe(ctx : ConnectionContext, payload : Bytes) : Nil
        target_type, target_name = Codec.parse_describe_message(payload)
        case target_type
        when 'S'
          stmt = ctx.statements[target_name]? ||
                 raise QueryError.new("ERROR", "26000", "prepared statement #{target_name.inspect} does not exist")
          param_oids, fields = @handler.on_describe_statement(ctx, stmt)
          Codec.write_parameter_description(@socket, param_oids)
          if fields && !fields.empty?
            Codec.write_row_description(@socket, fields)
          else
            Codec.write_no_data(@socket)
          end
        when 'P'
          portal = ctx.portals[target_name]? ||
                   raise QueryError.new("ERROR", "34000", "portal #{target_name.inspect} does not exist")
          fields = @handler.on_describe_portal(ctx, portal)
          if fields && !fields.empty?
            Codec.write_row_description(@socket, fields)
          else
            Codec.write_no_data(@socket)
          end
        else
          raise ProtocolError.new("Invalid Describe target type: #{target_type.inspect}")
        end
      rescue ex : IO::Error | ProtocolError
        raise ex
      rescue ex
        handle_extended_error(ex)
      end

      private def handle_execute(ctx : ConnectionContext, payload : Bytes, writer : RowWriter) : Nil
        ctx.reset_cancel!
        portal_name, max_rows = Codec.parse_execute_message(payload)
        portal = ctx.portals[portal_name]? ||
                 raise QueryError.new("ERROR", "34000", "portal #{portal_name.inspect} does not exist")
        @handler.on_execute(ctx, portal, max_rows, writer)
      rescue ex : IO::Error | ProtocolError
        raise ex
      rescue ex
        handle_extended_error(ex)
      end

      private def handle_close(ctx : ConnectionContext, payload : Bytes) : Nil
        target_type, name = Codec.parse_close_message(payload)
        case target_type
        when 'S'
          ctx.statements.delete(name)
        when 'P'
          ctx.portals.delete(name)
        else
          raise ProtocolError.new("Invalid Close target type: #{target_type.inspect}")
        end
        @handler.on_close(ctx, target_type, name)
        Codec.write_close_complete(@socket)
      rescue ex : IO::Error | ProtocolError
        raise ex
      rescue ex
        handle_extended_error(ex)
      end

      private def handle_extended_error(ex : Exception) : Nil
        @in_error_state = true
        write_exception(ex)
      end

      private def write_exception(ex : Exception) : Nil
        case ex
        when QueryError
          Codec.write_error_response(@socket, ex)
        when AuthError
          Codec.write_error_response(@socket, ex.message || "authentication error", ex.sqlstate)
        else
          Codec.write_error_response(@socket, ex.message || ex.class.name, "XX000")
        end
      end
    end
  end
end
