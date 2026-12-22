module PgWire
  # PostgreSQL wire protocol v3.0 startup and special request codes.
  PROTOCOL_VERSION_3  =    196_608_i32 # (3 << 16) | 0
  SSL_REQUEST_CODE    = 80_877_103_i32
  CANCEL_REQUEST_CODE = 80_877_102_i32
  GSSENC_REQUEST_CODE = 80_877_104_i32

  # PostgreSQL Authentication (`'R'`) sub-codes.
  AUTH_OK                 =  0_i32
  AUTH_CLEARTEXT_PASSWORD =  3_i32
  AUTH_MD5_PASSWORD       =  5_i32
  AUTH_SASL               = 10_i32
  AUTH_SASL_CONTINUE      = 11_i32
  AUTH_SASL_FINAL         = 12_i32

  # Standard PostgreSQL built-in type OIDs.
  OID_UNKNOWN     =    0_i32
  OID_BOOL        =   16_i32
  OID_BYTEA       =   17_i32
  OID_CHAR        =   18_i32
  OID_NAME        =   19_i32
  OID_INT8        =   20_i32
  OID_INT2        =   21_i32
  OID_INT4        =   23_i32
  OID_REGPROC     =   24_i32
  OID_TEXT        =   25_i32
  OID_OID         =   26_i32
  OID_JSON        =  114_i32
  OID_XML         =  142_i32
  OID_FLOAT4      =  700_i32
  OID_FLOAT8      =  701_i32
  OID_INET        =  869_i32
  OID_BPCHAR      = 1042_i32
  OID_VARCHAR     = 1043_i32
  OID_DATE        = 1082_i32
  OID_TIME        = 1083_i32
  OID_TIMESTAMP   = 1114_i32
  OID_TIMESTAMPTZ = 1184_i32
  OID_INTERVAL    = 1186_i32
  OID_TIMETZ      = 1266_i32
  OID_NUMERIC     = 1700_i32
  OID_UUID        = 2950_i32
  OID_JSONB       = 3802_i32

  # Standard PostgreSQL array type OIDs.
  OID_BOOL_ARRAY    = 1000_i32
  OID_INT2_ARRAY    = 1005_i32
  OID_INT4_ARRAY    = 1007_i32
  OID_TEXT_ARRAY    = 1009_i32
  OID_VARCHAR_ARRAY = 1015_i32
  OID_INT8_ARRAY    = 1016_i32
  OID_FLOAT4_ARRAY  = 1021_i32
  OID_FLOAT8_ARRAY  = 1022_i32
  OID_UUID_ARRAY    = 2951_i32
  OID_JSONB_ARRAY   = 3807_i32

  # PostgreSQL binary epoch offsets (2000-01-01 vs Unix 1970-01-01).
  PG_EPOCH_UNIX_DAYS   =              10_957_i32
  PG_EPOCH_UNIX_MICROS = 946_684_800_000_000_i64

  # Maps a PostgreSQL type OID to its fixed `typlen` (`-1` for variable-length).
  def self.oid_size(oid : Int32) : Int16
    case oid
    when OID_BOOL, OID_CHAR
      1_i16
    when OID_INT2
      2_i16
    when OID_INT4, OID_FLOAT4, OID_DATE, OID_OID, OID_REGPROC
      4_i16
    when OID_INT8, OID_FLOAT8, OID_TIME, OID_TIMESTAMP, OID_TIMESTAMPTZ
      8_i16
    when OID_TIMETZ
      12_i16
    when OID_UUID, OID_INTERVAL
      16_i16
    when OID_NAME
      64_i16
    else
      -1_i16
    end
  end

  # Wire format code for parameters and result columns.
  enum FormatCode : Int16
    Text   = 0_i16
    Binary = 1_i16

    def self.from_i16(code : Int16) : FormatCode
      case code
      when 0_i16 then Text
      when 1_i16 then Binary
      else            raise ProtocolError.new("Invalid PostgreSQL format code: #{code}")
      end
    end
  end

  # Transaction status indicator reported in `ReadyForQuery` (`'Z'`).
  enum TxStatus : UInt8
    Idle          = 73_u8 # 'I'
    InTransaction = 84_u8 # 'T'
    Failed        = 69_u8 # 'E'

    def to_char : Char
      value.chr
    end

    def self.from_char(ch : Char) : TxStatus
      case ch
      when 'I' then Idle
      when 'T' then InTransaction
      when 'E' then Failed
      else          raise ProtocolError.new("Invalid PostgreSQL transaction status: #{ch.inspect}")
      end
    end
  end

  # Single column entry inside a PostgreSQL `RowDescription` (`'T'`) message.
  struct FieldDescription
    getter name : String
    getter table_oid : Int32
    getter attr_num : Int16
    getter type_oid : Int32
    getter type_size : Int16
    getter type_modifier : Int32
    getter format_code : FormatCode

    def initialize(
      @name : String,
      @type_oid : Int32 = OID_TEXT,
      @attr_num : Int16 = 0_i16,
      @table_oid : Int32 = 0_i32,
      type_size : Int16? = nil,
      @type_modifier : Int32 = -1_i32,
      format_code : FormatCode | Int16 = FormatCode::Text,
    )
      @type_size = type_size || PgWire.oid_size(@type_oid)
      @format_code = format_code.is_a?(FormatCode) ? format_code : FormatCode.from_i16(format_code)
    end

    def with_format(format : FormatCode) : FieldDescription
      FieldDescription.new(
        name: @name,
        type_oid: @type_oid,
        attr_num: @attr_num,
        table_oid: @table_oid,
        type_size: @type_size,
        type_modifier: @type_modifier,
        format_code: format,
      )
    end
  end

  # Parameter type OID list from `ParameterDescription` (`'t'`).
  struct ParameterDescription
    getter oids : Array(Int32)

    def initialize(@oids : Array(Int32) = [] of Int32)
    end

    def size : Int32
      @oids.size
    end
  end

  # Buffered query result set with column descriptions, raw/text rows, and command tag.
  struct QueryResult
    getter fields : Array(FieldDescription)
    getter rows : Array(Array(Bytes?))
    getter command_tag : String
    getter? empty_query : Bool

    def initialize(
      @fields : Array(FieldDescription) = [] of FieldDescription,
      @rows : Array(Array(Bytes?)) = [] of Array(Bytes?),
      command_tag : String? = nil,
      @empty_query : Bool = false,
    )
      @command_tag = command_tag || (@fields.empty? ? "" : "SELECT #{@rows.size}")
    end

    # Builds a `QueryResult` from UTF-8 text rows.
    def self.text(
      fields : Array(FieldDescription),
      rows : Array(Array(String?)),
      command_tag : String? = nil,
    ) : QueryResult
      raw_rows = rows.map do |row|
        row.map { |cell| cell ? cell.to_slice : nil }
      end
      new(fields, raw_rows, command_tag || "SELECT #{rows.size}")
    end

    # Builds a non-row-returning command result (e.g. `"SET"`, `"BEGIN"`, `"INSERT 0 1"`).
    def self.command(tag : String) : QueryResult
      new([] of FieldDescription, [] of Array(Bytes?), tag)
    end

    # Builds an empty query response (`'I'`).
    def self.empty : QueryResult
      new([] of FieldDescription, [] of Array(Bytes?), "", empty_query: true)
    end

    def returns_rows? : Bool
      !@fields.empty?
    end

    def column_names : Array(String)
      @fields.map(&.name)
    end

    # Converts all non-nil cells to UTF-8 strings (convenient for text-format results).
    def string_rows : Array(Array(String?))
      @rows.map do |row|
        row.map { |cell| cell ? String.new(cell) : nil }
      end
    end
  end

  # Metadata for a prepared statement created by `Parse` (`'P'`).
  class PreparedStatement
    getter name : String
    getter query : String
    getter param_oids : Array(Int32)
    property fields : Array(FieldDescription)?
    getter? empty_query : Bool

    def initialize(
      @name : String,
      @query : String,
      @param_oids : Array(Int32) = [] of Int32,
      @fields : Array(FieldDescription)? = nil,
      @empty_query : Bool = false,
    )
    end
  end

  # Bound execution portal created by `Bind` (`'B'`).
  class Portal
    getter name : String
    getter statement_name : String
    getter query : String
    getter param_oids : Array(Int32)
    getter param_values : Array(Bytes?)
    getter param_formats : Array(FormatCode)
    getter result_formats : Array(FormatCode)
    property fields : Array(FieldDescription)?
    getter? empty_query : Bool

    # Pagination state used by default handlers when `Execute` specifies `max_rows > 0`.
    property row_offset : Int32 = 0
    property? exhausted : Bool = false
    property cached_result : QueryResult? = nil

    def initialize(
      @name : String,
      @statement_name : String,
      @query : String,
      @param_oids : Array(Int32) = [] of Int32,
      @param_values : Array(Bytes?) = [] of Bytes?,
      @param_formats : Array(FormatCode) = [] of FormatCode,
      @result_formats : Array(FormatCode) = [] of FormatCode,
      @fields : Array(FieldDescription)? = nil,
      @empty_query : Bool = false,
    )
    end

    def format_for_column(col_idx : Int32) : FormatCode
      Codec.resolve_format_code(@result_formats, col_idx)
    end

    def param_format(param_idx : Int32) : FormatCode
      Codec.resolve_format_code(@param_formats, param_idx)
    end

    def param_oid(param_idx : Int32) : Int32
      param_idx < @param_oids.size ? @param_oids[param_idx] : OID_UNKNOWN
    end

    # Decodes bound parameter at `idx` into a string representation, supporting
    # both text format and standard PostgreSQL binary scalar formats.
    def param_as_string(idx : Int32) : String?
      raw = @param_values[idx]
      return nil unless raw
      Codec.decode_param_to_string(raw, param_format(idx), param_oid(idx))
    end

    def params_as_strings : Array(String?)
      Array(String?).new(@param_values.size) { |i| param_as_string(i) }
    end
  end

  # Format specification for `CopyInResponse` (`'G'`) and `CopyOutResponse` (`'H'`).
  struct CopySpec
    # Overall copy format: `0` for text/CSV, `1` for binary.
    getter format : Int8
    # Per-column format codes (`0` for text, `1` for binary).
    getter column_formats : Array(Int16)

    def initialize(
      @format : Int8 = 0_i8,
      @column_formats : Array(Int16) = [] of Int16,
    )
    end
  end
end
