require "socket"

module PgWire
  # Per-connection state passed into `Handler` callbacks.
  class ConnectionContext
    getter backend_pid : Int32
    getter secret_key : Int32
    getter user : String
    getter database : String
    getter startup_params : Hash(String, String)
    getter server_params : Hash(String, String)
    getter? ssl_active : Bool
    getter remote_address : Socket::IPAddress?
    getter auth_result : AuthResult
    getter statements : Hash(String, PreparedStatement)
    getter portals : Hash(String, Portal)
    property tx_status : TxStatus = TxStatus::Idle

    @cancelled = Atomic(Bool).new(false)
    @io : IO
    @startup_complete : Bool = false

    def initialize(
      @io : IO,
      @backend_pid : Int32,
      @secret_key : Int32,
      @user : String,
      @database : String,
      @startup_params : Hash(String, String),
      @server_params : Hash(String, String),
      @ssl_active : Bool,
      @remote_address : Socket::IPAddress?,
      @auth_result : AuthResult,
    )
      @statements = {} of String => PreparedStatement
      @portals = {} of String => Portal
    end

    protected def mark_startup_complete! : Nil
      @startup_complete = true
    end

    protected def io=(io : IO) : Nil
      @io = io
    end

    # Returns `true` if a matching `CancelRequest` has been received.
    def cancelled? : Bool
      @cancelled.get
    end

    # Marks this connection's active query as cancelled (called by `Server`).
    def cancel! : Nil
      @cancelled.set(true)
    end

    # Resets the cancellation flag before starting a new query.
    def reset_cancel! : Nil
      @cancelled.set(false)
    end

    # Raises `QueryError` with SQLSTATE `57014` (`query_canceled`) if cancelled.
    def check_cancelled! : Nil
      if @cancelled.get
        raise QueryError.new("ERROR", "57014", "canceling statement due to user request")
      end
    end

    # Updates a runtime parameter and emits `ParameterStatus` (`'S'`) to the
    # client when called after startup.
    def set_parameter(name : String, value : String) : Nil
      @server_params[name] = value
      if @startup_complete
        Codec.write_parameter_status(@io, name, value)
      end
    end

    # Emits a `NoticeResponse` (`'N'`) message to the client.
    def send_notice(
      message : String,
      sqlstate : String = "00000",
      severity : String = "NOTICE",
      detail : String? = nil,
      hint : String? = nil,
    ) : Nil
      Codec.write_notice_response(@io, message, sqlstate, severity, detail, hint)
    end
  end

  # Reads client `CopyData` (`'d'`) chunks during `COPY ... FROM STDIN`.
  class CopyInReader
    @io : IO
    @max_message_bytes : Int32
    @finished : Bool = false

    def initialize(@io : IO, @max_message_bytes : Int32 = Codec::MAX_MESSAGE_BYTES)
    end

    # Reads the next `CopyData` chunk, or returns `nil` on `CopyDone` (`'c'`).
    # Raises `QueryError` (SQLSTATE `57014`) if the client sends `CopyFail` (`'f'`).
    def read_chunk : Bytes?
      return nil if @finished

      loop do
        msg = Codec.read_message(@io, @max_message_bytes)
        raise IO::EOFError.new("Unexpected EOF during COPY IN") unless msg
        msg_type, payload = msg
        case msg_type
        when 'd'
          return payload
        when 'c'
          @finished = true
          return nil
        when 'f'
          @finished = true
          reason = payload.empty? ? "COPY failed by client" : Codec.read_cstring(IO::Memory.new(payload, writable: false))
          raise QueryError.new("ERROR", "57014", reason)
        when 'H', 'S'
          # Ignore Flush/Sync interleaved during COPY IN
        else
          @finished = true
          raise ProtocolError.new("Unexpected message #{msg_type.inspect} during COPY IN")
        end
      end
    end

    # Iterates over every `CopyData` chunk until `CopyDone`.
    def each_chunk(& : Bytes ->) : Nil
      while chunk = read_chunk
        yield chunk
      end
    end

    # Drains any remaining `CopyData` chunks until `CopyDone` if the handler stopped early.
    def drain : Nil
      while read_chunk
      end
    end
  end

  # Writes `CopyData` (`'d'`) chunks during `COPY ... TO STDOUT` or client `copy_in`.
  class CopyOutWriter
    @io : IO

    def initialize(@io : IO)
    end

    def write(data : Bytes) : Nil
      Codec.write_copy_data(@io, data)
    end

    def write(data : String) : Nil
      Codec.write_copy_data(@io, data.to_slice)
    end

    def flush : Nil
      @io.flush
    end
  end

  # Streaming writer passed into `Handler#on_simple_query` and `Handler#on_execute`.
  class RowWriter
    getter io : IO
    @max_message_bytes : Int32

    def initialize(@io : IO, @max_message_bytes : Int32 = Codec::MAX_MESSAGE_BYTES)
    end

    def write_row_description(fields : Array(FieldDescription)) : Nil
      Codec.write_row_description(@io, fields)
    end

    def write_row(values : Array(Bytes?)) : Nil
      Codec.write_data_row(@io, values)
    end

    def write_row_strings(values : Array(String?)) : Nil
      Codec.write_data_row_strings(@io, values)
    end

    def write_command_complete(tag : String) : Nil
      Codec.write_command_complete(@io, tag)
    end

    def write_empty_query : Nil
      Codec.write_empty_query_response(@io)
    end

    def write_portal_suspended : Nil
      Codec.write_portal_suspended(@io)
    end

    def write_notice(
      message : String,
      sqlstate : String = "00000",
      severity : String = "NOTICE",
      detail : String? = nil,
      hint : String? = nil,
    ) : Nil
      Codec.write_notice_response(@io, message, sqlstate, severity, detail, hint)
    end

    # Writes a buffered `QueryResult` to the wire.
    def write_result(result : QueryResult, send_row_description : Bool = true) : Nil
      if result.empty_query?
        write_empty_query
        return
      end

      if result.returns_rows?
        write_row_description(result.fields) if send_row_description
        result.rows.each { |row| write_row(row) }
      end

      write_command_complete(result.command_tag)
    end

    # Enters PostgreSQL `COPY IN` mode: emits `CopyInResponse` (`'G'`), yields
    # a `CopyInReader` to read client `CopyData` chunks, and writes the returned
    # `CommandComplete` tag (e.g. `"COPY 3"`).
    def copy_in(spec : CopySpec = CopySpec.new, & : CopyInReader -> String) : Nil
      Codec.write_copy_in_response(@io, spec)
      @io.flush
      reader = CopyInReader.new(@io, @max_message_bytes)
      tag = yield reader
      reader.drain
      write_command_complete(tag)
    end

    # Enters PostgreSQL `COPY OUT` mode: emits `CopyOutResponse` (`'H'`), yields
    # a `CopyOutWriter`, emits `CopyDone` (`'c'`), and writes the returned
    # `CommandComplete` tag.
    def copy_out(spec : CopySpec = CopySpec.new, & : CopyOutWriter -> String) : Nil
      Codec.write_copy_out_response(@io, spec)
      writer = CopyOutWriter.new(@io)
      tag = yield writer
      Codec.write_copy_done(@io)
      write_command_complete(tag)
    end

    def flush : Nil
      @io.flush
    end
  end

  # Minimal lexical SQL helpers (statement splitting & `$N` placeholder scanning).
  module SqlUtils
    extend self

    # Splits a multi-statement Simple Query string on top-level `;` while
    # respecting single-quoted strings, double-quoted identifiers, and comments.
    def split_statements(sql : String) : Array(String)
      stmts = [] of String
      start = 0
      i = 0
      len = sql.bytesize

      while i < len
        ch = sql.byte_at(i).chr
        if ch == '\''
          i = skip_quoted(sql, i, '\'')
        elsif ch == '"'
          i = skip_quoted(sql, i, '"')
        elsif ch == '-' && i + 1 < len && sql.byte_at(i + 1) == '-'.ord
          i = skip_line_comment(sql, i)
        elsif ch == '/' && i + 1 < len && sql.byte_at(i + 1) == '*'.ord
          i = skip_block_comment(sql, i)
        elsif ch == ';'
          seg = sql.byte_slice(start, i - start).strip
          stmts << seg unless seg.empty?
          i += 1
          start = i
        else
          i += 1
        end
      end

      tail = sql.byte_slice(start, len - start).strip
      stmts << tail unless tail.empty?
      stmts
    end

    # Returns the highest `$N` parameter placeholder index outside literals/comments.
    def max_param_index(sql : String) : Int32
      max_idx = 0
      i = 0
      len = sql.bytesize

      while i < len
        ch = sql.byte_at(i).chr
        if ch == '\''
          i = skip_quoted(sql, i, '\'')
        elsif ch == '"'
          i = skip_quoted(sql, i, '"')
        elsif ch == '-' && i + 1 < len && sql.byte_at(i + 1) == '-'.ord
          i = skip_line_comment(sql, i)
        elsif ch == '/' && i + 1 < len && sql.byte_at(i + 1) == '*'.ord
          i = skip_block_comment(sql, i)
        elsif ch == '$' && i + 1 < len && sql.byte_at(i + 1).chr.ascii_number?
          j = i + 1
          while j < len && sql.byte_at(j).chr.ascii_number?
            j += 1
          end
          idx = sql.byte_slice(i + 1, j - (i + 1)).to_i32
          max_idx = idx if idx > max_idx
          i = j
        else
          i += 1
        end
      end

      max_idx
    end

    private def skip_quoted(sql : String, start : Int32, quote : Char) : Int32
      len = sql.bytesize
      i = start + 1
      q_ord = quote.ord
      while i < len
        if sql.byte_at(i) == q_ord
          if i + 1 < len && sql.byte_at(i + 1) == q_ord
            i += 2
          else
            return i + 1
          end
        else
          i += 1
        end
      end
      len
    end

    private def skip_line_comment(sql : String, start : Int32) : Int32
      len = sql.bytesize
      i = start + 2
      while i < len && sql.byte_at(i) != '\n'.ord
        i += 1
      end
      i < len ? i + 1 : len
    end

    private def skip_block_comment(sql : String, start : Int32) : Int32
      len = sql.bytesize
      i = start + 2
      while i + 1 < len
        if sql.byte_at(i) == '*'.ord && sql.byte_at(i + 1) == '/'.ord
          return i + 2
        end
        i += 1
      end
      len
    end
  end

  # Pluggable PostgreSQL Wire Protocol v3 server handler interface.
  #
  # Implement this directly for full streaming / custom protocol control, or
  # subclass `SimpleHandler` for quick buffered SQL backends.
  abstract class Handler
    # Invoked once after authentication succeeds and before `ParameterStatus` is emitted.
    def on_startup(ctx : ConnectionContext) : Nil
    end

    # Handles a Simple Query (`'Q'`) message.
    abstract def on_simple_query(ctx : ConnectionContext, sql : String, writer : RowWriter) : Nil

    # Handles an Extended Query `Parse` (`'P'`) message.
    def on_parse(
      ctx : ConnectionContext,
      stmt_name : String,
      query : String,
      param_oids : Array(Int32),
    ) : PreparedStatement
      trimmed = query.strip.rstrip(';').strip
      if trimmed.empty?
        return PreparedStatement.new(stmt_name, "", param_oids, nil, empty_query: true)
      end
      max_idx = SqlUtils.max_param_index(trimmed)
      count = Math.max(param_oids.size, max_idx)
      resolved = Array(Int32).new(count) { |i| i < param_oids.size ? param_oids[i] : OID_UNKNOWN }
      PreparedStatement.new(stmt_name, trimmed, resolved)
    end

    # Handles `Describe` (`'D'`) for a prepared statement (`'S'`).
    # Returns `{param_oids, fields?}` (`nil` fields emits `NoData` `'n'`).
    def on_describe_statement(
      ctx : ConnectionContext,
      stmt : PreparedStatement,
    ) : {Array(Int32), Array(FieldDescription)?}
      described_oids = stmt.param_oids.map { |o| o == OID_UNKNOWN ? OID_TEXT : o }
      {described_oids, stmt.fields}
    end

    # Handles `Bind` (`'B'`). Subclasses may validate parameters or attach portal state.
    def on_bind(ctx : ConnectionContext, portal : Portal, stmt : PreparedStatement) : Nil
      if fields = stmt.fields
        portal.fields = fields.map_with_index do |f, idx|
          f.with_format(portal.format_for_column(idx))
        end
      end
    end

    # Handles `Describe` (`'D'`) for a portal (`'P'`).
    # Return `nil` to emit `NoData` (`'n'`).
    def on_describe_portal(ctx : ConnectionContext, portal : Portal) : Array(FieldDescription)?
      portal.fields
    end

    # Handles `Execute` (`'E'`) on a bound portal with optional `max_rows` limit (`0` = all).
    def on_execute(ctx : ConnectionContext, portal : Portal, max_rows : Int32, writer : RowWriter) : Nil
      raise QueryError.new("ERROR", "0A000", "Extended query execution is not implemented")
    end

    # Handles `Close` (`'C'`) for a statement (`'S'`) or portal (`'P'`).
    def on_close(ctx : ConnectionContext, target_type : Char, name : String) : Nil
    end

    # Optional hook invoked when a handler delegates `COPY ... FROM STDIN`.
    def on_copy_in(ctx : ConnectionContext, sql : String, reader : CopyInReader) : String
      raise QueryError.new("ERROR", "0A000", "COPY IN is not implemented")
    end

    # Invoked when a `CancelRequest` arrives for this connection's `(pid, secret_key)`.
    def on_cancel(ctx : ConnectionContext) : Nil
    end

    # Invoked once when the connection closes.
    def on_disconnect(ctx : ConnectionContext) : Nil
    end
  end

  # Ergonomic base handler that implements Simple Query, Extended Query
  # (`Parse`/`Bind`/`Describe`/`Execute`/`Close`), and `max_rows` portal pagination
  # on top of a single `#query` method.
  abstract class SimpleHandler < Handler
    # Executes a single SQL statement with optional bound text/decoded parameters.
    abstract def query(ctx : ConnectionContext, sql : String, params : Array(String?)) : QueryResult

    # Optional hook to describe columns during `Parse` / `Describe('S')` without
    # executing the statement. Return `nil` to infer columns lazily on `Describe('P')`.
    def describe_query(ctx : ConnectionContext, sql : String, param_oids : Array(Int32)) : Array(FieldDescription)?
      nil
    end

    # Optional override to return binary-encoded results when `portal.result_formats`
    # requests `FormatCode::Binary`. Defaults to delegating to `#query`.
    def execute_portal(ctx : ConnectionContext, portal : Portal) : QueryResult
      query(ctx, portal.query, portal.params_as_strings)
    end

    def on_simple_query(ctx : ConnectionContext, sql : String, writer : RowWriter) : Nil
      stmts = SqlUtils.split_statements(sql)
      if stmts.empty?
        writer.write_empty_query
        return
      end

      stmts.each do |stmt_sql|
        ctx.check_cancelled!
        if copy_in_statement?(stmt_sql)
          writer.copy_in(CopySpec.new) do |reader|
            on_copy_in(ctx, stmt_sql, reader)
          end
        else
          res = query(ctx, stmt_sql, [] of String?)
          writer.write_result(res, send_row_description: true)
        end
      end
    end

    def on_parse(
      ctx : ConnectionContext,
      stmt_name : String,
      query : String,
      param_oids : Array(Int32),
    ) : PreparedStatement
      stmt = super(ctx, stmt_name, query, param_oids)
      unless stmt.empty_query?
        stmt.fields = describe_query(ctx, stmt.query, stmt.param_oids)
      end
      stmt
    end

    def on_describe_portal(ctx : ConnectionContext, portal : Portal) : Array(FieldDescription)?
      return nil if portal.empty_query?
      if fields = portal.fields
        return fields.empty? ? nil : fields
      end

      res = portal.cached_result || begin
        r = execute_portal(ctx, portal)
        portal.cached_result = r
        r
      end
      return nil unless res.returns_rows?

      formatted = res.fields.map_with_index do |f, idx|
        f.with_format(portal.format_for_column(idx))
      end
      portal.fields = formatted
      formatted
    end

    def on_execute(ctx : ConnectionContext, portal : Portal, max_rows : Int32, writer : RowWriter) : Nil
      ctx.check_cancelled!

      if portal.empty_query?
        writer.write_empty_query
        return
      end

      res = portal.cached_result || begin
        r = execute_portal(ctx, portal)
        portal.cached_result = r
        r
      end

      if res.empty_query?
        portal.exhausted = true
        writer.write_empty_query
        return
      end

      unless res.returns_rows?
        portal.exhausted = true
        writer.write_command_complete(res.command_tag)
        return
      end

      if portal.exhausted?
        writer.write_command_complete("SELECT 0")
        return
      end

      total = res.rows.size
      sent = 0
      while portal.row_offset < total
        break if max_rows > 0 && sent >= max_rows
        ctx.check_cancelled!
        writer.write_row(res.rows[portal.row_offset])
        portal.row_offset += 1
        sent += 1
      end

      if portal.row_offset < total
        writer.write_portal_suspended
      else
        portal.exhausted = true
        tag = res.command_tag.starts_with?("SELECT") ? "SELECT #{sent}" : res.command_tag
        writer.write_command_complete(tag)
      end
    end

    private def copy_in_statement?(sql : String) : Bool
      /\ACOPY\b.+\bFROM\s+STDIN\b/im.matches?(sql)
    end
  end

  # Convenience `SimpleHandler` backed by a Crystal block.
  class BlockHandler < SimpleHandler
    @block : Proc(ConnectionContext, String, Array(String?), QueryResult)

    def initialize(&block : ConnectionContext, String, Array(String?) -> QueryResult)
      @block = block
    end

    def query(ctx : ConnectionContext, sql : String, params : Array(String?)) : QueryResult
      @block.call(ctx, sql, params)
    end
  end
end
