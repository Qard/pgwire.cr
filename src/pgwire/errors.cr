module PgWire
  # Base exception for all PostgreSQL wire protocol errors.
  class Error < Exception
  end

  # Raised when wire framing, message lengths, or protocol state transitions
  # are malformed or violate the PostgreSQL v3.0 specification.
  class ProtocolError < Error
  end

  # Raised on authentication or authorization failure during startup.
  class AuthError < Error
    getter sqlstate : String

    def initialize(message : String, @sqlstate : String = "28P01")
      super(message)
    end
  end

  # Structured PostgreSQL `ErrorResponse` (`'E'`) exception.
  #
  # Handlers may raise `PgWire::QueryError` to return a specific SQLSTATE,
  # severity, detail, and hint to connected PostgreSQL clients. `PgWire::Client`
  # also raises `PgWire::QueryError` when receiving an `'E'` frame.
  class QueryError < Error
    getter severity : String
    getter sqlstate : String
    getter server_message : String
    getter detail : String?
    getter hint : String?
    getter position : String?
    getter where : String?
    getter schema_name : String?
    getter table_name : String?
    getter column_name : String?
    getter constraint_name : String?

    def initialize(
      @severity : String,
      @sqlstate : String,
      @server_message : String,
      @detail : String? = nil,
      @hint : String? = nil,
      @position : String? = nil,
      @where : String? = nil,
      @schema_name : String? = nil,
      @table_name : String? = nil,
      @column_name : String? = nil,
      @constraint_name : String? = nil,
    )
      super("PG #{@severity} [#{@sqlstate}]: #{@server_message}")
    end
  end

  # Structured PostgreSQL `NoticeResponse` (`'N'`) payload.
  struct Notice
    getter severity : String
    getter sqlstate : String
    getter message : String
    getter detail : String?
    getter hint : String?

    def initialize(
      @severity : String = "NOTICE",
      @sqlstate : String = "00000",
      @message : String = "",
      @detail : String? = nil,
      @hint : String? = nil,
    )
    end
  end
end
