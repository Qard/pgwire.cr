require "./pgwire/errors"
require "./pgwire/types"
require "./pgwire/codec"
require "./pgwire/auth"
require "./pgwire/handler"
require "./pgwire/server"
require "./pgwire/client"

# Zero-dependency PostgreSQL Wire Protocol v3.0 server and client for Crystal.
module PgWire
  VERSION = "0.1.0"
end
