require "base64"
require "crypto/subtle"
require "digest/md5"
require "digest/sha256"
require "openssl/hmac"
require "openssl/pkcs5"
require "random/secure"
require "socket"

module PgWire
  # Metadata available to an `Authenticator` during connection startup.
  struct AuthContext
    getter user : String
    getter database : String
    getter startup_params : Hash(String, String)
    getter? ssl_active : Bool
    getter remote_address : Socket::IPAddress?

    def initialize(
      @user : String,
      @database : String,
      @startup_params : Hash(String, String) = {} of String => String,
      @ssl_active : Bool = false,
      @remote_address : Socket::IPAddress? = nil,
    )
    end
  end

  # Result returned by `Authenticator#authenticate`.
  struct AuthResult
    getter? authenticated : Bool
    getter error_message : String?
    getter sqlstate : String
    getter principal : String?
    getter extra_params : Hash(String, String)

    def initialize(
      @authenticated : Bool,
      @error_message : String? = nil,
      @sqlstate : String = "28P01",
      @principal : String? = nil,
      @extra_params : Hash(String, String) = {} of String => String,
    )
    end

    def self.ok(
      principal : String? = nil,
      extra_params : Hash(String, String) = {} of String => String,
    ) : AuthResult
      new(true, principal: principal, extra_params: extra_params)
    end

    def self.fail(
      message : String,
      sqlstate : String = "28P01",
    ) : AuthResult
      new(false, error_message: message, sqlstate: sqlstate)
    end
  end

  # Pluggable PostgreSQL v3 authentication interface.
  #
  # Implementations perform any challenge/response exchanges directly over `io`
  # and return an `AuthResult`. On success, `Server` emits `AuthenticationOk`.
  abstract class Authenticator
    abstract def authenticate(io : IO, ctx : AuthContext) : AuthResult
  end

  # Accepts all connections without requesting credentials (`AuthenticationOk`).
  class TrustAuthenticator < Authenticator
    def authenticate(io : IO, ctx : AuthContext) : AuthResult
      AuthResult.ok(principal: ctx.user)
    end
  end

  # Authenticates clients using PostgreSQL `AuthenticationCleartextPassword` (code 3).
  class CleartextAuthenticator < Authenticator
    @validator : Proc(AuthContext, String, AuthResult)

    # Validates against a single static password using constant-time comparison.
    def initialize(password : String)
      @validator = ->(ctx : AuthContext, supplied : String) do
        if Crypto::Subtle.constant_time_compare(supplied, password)
          AuthResult.ok(principal: ctx.user)
        else
          AuthResult.fail("password authentication failed for user \"#{ctx.user}\"")
        end
      end
    end

    # Validates using a custom callback returning `Bool` or `AuthResult`.
    def initialize(&validator : AuthContext, String -> AuthResult | Bool)
      @validator = ->(ctx : AuthContext, supplied : String) do
        res = validator.call(ctx, supplied)
        if res.is_a?(AuthResult)
          res
        elsif res
          AuthResult.ok(principal: ctx.user)
        else
          AuthResult.fail("password authentication failed for user \"#{ctx.user}\"")
        end
      end
    end

    def authenticate(io : IO, ctx : AuthContext) : AuthResult
      Codec.write_auth_cleartext_password(io)
      io.flush

      msg = Codec.read_message(io)
      return AuthResult.fail("connection closed during cleartext authentication") unless msg
      msg_type, payload = msg
      unless msg_type == 'p'
        return AuthResult.fail("expected password message ('p'), got #{msg_type.inspect}")
      end

      supplied = Codec.read_cstring(IO::Memory.new(payload, writable: false))
      @validator.call(ctx, supplied)
    end
  end

  # Authenticates clients using PostgreSQL `AuthenticationMD5Password` (code 5).
  #
  # Password lookup may return either a plaintext password or a pre-computed
  # PostgreSQL MD5 shadow hash of the form `"md5" + hex(md5(password + user))`.
  class Md5Authenticator < Authenticator
    @lookup : Proc(AuthContext, String?)

    def initialize(passwords : Hash(String, String))
      @lookup = ->(ctx : AuthContext) { passwords[ctx.user]? }
    end

    def initialize(&lookup : AuthContext -> String?)
      @lookup = lookup
    end

    # Computes PostgreSQL's stored MD5 hash: `"md5" + hex(md5(password + user))`.
    def self.hash_password(user : String, password : String) : String
      "md5" + Digest::MD5.hexdigest(password + user)
    end

    # Computes the client wire response for a plaintext password and 4-byte salt.
    def self.compute_response(user : String, password : String, salt : Bytes) : String
      compute_response_from_hash(hash_password(user, password), salt)
    end

    # Computes the client wire response from a stored `"md5<32-hex>"` hash and 4-byte salt.
    def self.compute_response_from_hash(md5_hash : String, salt : Bytes) : String
      raise ProtocolError.new("MD5 salt must be 4 bytes") unless salt.size == 4
      inner_hex = md5_hash.starts_with?("md5") ? md5_hash[3..] : md5_hash
      digest = Digest::MD5.new
      digest.update(inner_hex)
      digest.update(salt)
      "md5" + digest.hexfinal
    end

    def authenticate(io : IO, ctx : AuthContext) : AuthResult
      salt = Random::Secure.random_bytes(4)
      Codec.write_auth_md5_password(io, salt)
      io.flush

      msg = Codec.read_message(io)
      return AuthResult.fail("connection closed during MD5 authentication") unless msg
      msg_type, payload = msg
      unless msg_type == 'p'
        return AuthResult.fail("expected password message ('p'), got #{msg_type.inspect}")
      end

      supplied = Codec.read_cstring(IO::Memory.new(payload, writable: false))
      secret = @lookup.call(ctx)
      unless secret
        return AuthResult.fail("password authentication failed for user \"#{ctx.user}\"")
      end

      expected = if secret.starts_with?("md5") && secret.bytesize == 35
                   Md5Authenticator.compute_response_from_hash(secret, salt)
                 else
                   Md5Authenticator.compute_response(ctx.user, secret, salt)
                 end

      if Crypto::Subtle.constant_time_compare(supplied, expected)
        AuthResult.ok(principal: ctx.user)
      else
        AuthResult.fail("password authentication failed for user \"#{ctx.user}\"")
      end
    end
  end

  # RFC 5802 / RFC 7677 / PostgreSQL `SCRAM-SHA-256` authenticator and client exchange.
  class ScramSha256Authenticator < Authenticator
    MECHANISM          = "SCRAM-SHA-256"
    DEFAULT_ITERATIONS = 4096

    # Pre-computed SCRAM-SHA-256 server verifier credential (no plaintext stored).
    struct Credential
      getter salt : Bytes
      getter iterations : Int32
      getter stored_key : Bytes
      getter server_key : Bytes

      def initialize(
        @salt : Bytes,
        @iterations : Int32,
        @stored_key : Bytes,
        @server_key : Bytes,
      )
      end

      def self.from_password(
        password : String,
        salt : Bytes = Random::Secure.random_bytes(16),
        iterations : Int32 = DEFAULT_ITERATIONS,
      ) : Credential
        salted = ScramSha256Authenticator.pbkdf2_sha256(password, salt, iterations)
        client_key = OpenSSL::HMAC.digest(OpenSSL::Algorithm::SHA256, salted, "Client Key")
        stored_key = Digest::SHA256.digest(client_key)
        server_key = OpenSSL::HMAC.digest(OpenSSL::Algorithm::SHA256, salted, "Server Key")
        new(salt, iterations, stored_key, server_key)
      end
    end

    @lookup : Proc(AuthContext, Credential?)

    def initialize(passwords : Hash(String, String), iterations : Int32 = DEFAULT_ITERATIONS)
      @lookup = ->(ctx : AuthContext) do
        if pwd = passwords[ctx.user]?
          Credential.from_password(pwd, iterations: iterations)
        else
          nil
        end
      end
    end

    def initialize(credentials : Hash(String, Credential))
      @lookup = ->(ctx : AuthContext) { credentials[ctx.user]? }
    end

    def initialize(iterations : Int32 = DEFAULT_ITERATIONS, &lookup : AuthContext -> String | Credential | Nil)
      @lookup = ->(ctx : AuthContext) do
        case val = lookup.call(ctx)
        when Credential
          val
        when String
          Credential.from_password(val, iterations: iterations)
        else
          nil
        end
      end
    end

    def self.pbkdf2_sha256(password : String, salt : Bytes, iterations : Int32) : Bytes
      OpenSSL::PKCS5.pbkdf2_hmac(
        secret: password,
        salt: salt,
        iterations: iterations,
        algorithm: OpenSSL::Algorithm::SHA256,
        key_size: 32,
      )
    end

    def self.xor_bytes(a : Bytes, b : Bytes) : Bytes
      raise ProtocolError.new("XOR length mismatch (#{a.size} vs #{b.size})") unless a.size == b.size
      Bytes.new(a.size) { |i| a[i] ^ b[i] }
    end

    def authenticate(io : IO, ctx : AuthContext) : AuthResult
      # Step 1: Advertise SCRAM-SHA-256
      Codec.write_auth_sasl(io, [MECHANISM])
      io.flush

      # Step 2: Receive SASLInitialResponse ('p')
      msg1 = Codec.read_message(io)
      return AuthResult.fail("connection closed during SCRAM-SHA-256 startup") unless msg1
      msg1_type, payload1 = msg1
      unless msg1_type == 'p'
        return AuthResult.fail("expected SASLInitialResponse ('p'), got #{msg1_type.inspect}")
      end

      mechanism, initial_bytes = Codec.parse_sasl_initial_response(payload1)
      unless mechanism == MECHANISM
        return AuthResult.fail("unsupported SASL mechanism #{mechanism.inspect}")
      end
      unless initial_bytes && !initial_bytes.empty?
        return AuthResult.fail("missing SCRAM client-first-message")
      end

      client_first = String.new(initial_bytes)
      parsed_first = parse_client_first(client_first)
      unless parsed_first
        return AuthResult.fail("malformed SCRAM client-first-message")
      end
      gs2_header, client_first_bare, client_nonce = parsed_first

      # Reject channel-binding requirement when we only advertised SCRAM-SHA-256
      if gs2_header.starts_with?("p=")
        return AuthResult.fail("channel binding is not supported by SCRAM-SHA-256")
      end

      # Look up credential (use a dummy credential on miss to avoid leaking user existence)
      cred = @lookup.call(ctx)
      valid_user = !cred.nil?
      effective_cred = cred || Credential.new(
        salt: Random::Secure.random_bytes(16),
        iterations: DEFAULT_ITERATIONS,
        stored_key: Bytes.new(32, 0_u8),
        server_key: Bytes.new(32, 0_u8),
      )

      # Step 3: Send server-first-message via AuthenticationSASLContinue (code 11)
      server_nonce = client_nonce + Base64.strict_encode(Random::Secure.random_bytes(18))
      salt_b64 = Base64.strict_encode(effective_cred.salt)
      server_first = "r=#{server_nonce},s=#{salt_b64},i=#{effective_cred.iterations}"
      Codec.write_auth_sasl_continue(io, server_first)
      io.flush

      # Step 4: Receive SASLResponse ('p') containing client-final-message
      msg2 = Codec.read_message(io)
      return AuthResult.fail("connection closed during SCRAM-SHA-256 exchange") unless msg2
      msg2_type, payload2 = msg2
      unless msg2_type == 'p'
        return AuthResult.fail("expected SASLResponse ('p'), got #{msg2_type.inspect}")
      end

      client_final = String.new(payload2)
      parsed_final = parse_client_final(client_final)
      unless parsed_final
        return AuthResult.fail("malformed SCRAM client-final-message")
      end
      client_final_no_proof, channel_binding, final_nonce, proof_b64 = parsed_final

      expected_cb = Base64.strict_encode(gs2_header)
      unless channel_binding == expected_cb && final_nonce == server_nonce
        return AuthResult.fail("SCRAM channel binding or nonce mismatch")
      end

      client_proof = begin
        Base64.decode(proof_b64)
      rescue Base64::Error
        return AuthResult.fail("malformed SCRAM proof encoding")
      end

      unless client_proof.size == 32
        return AuthResult.fail("invalid SCRAM proof length")
      end

      # Step 5: Verify client proof against StoredKey
      auth_message = "#{client_first_bare},#{server_first},#{client_final_no_proof}"
      client_sig = OpenSSL::HMAC.digest(OpenSSL::Algorithm::SHA256, effective_cred.stored_key, auth_message)
      recovered_client_key = ScramSha256Authenticator.xor_bytes(client_proof, client_sig)
      recovered_stored_key = Digest::SHA256.digest(recovered_client_key)

      unless valid_user && Crypto::Subtle.constant_time_compare(recovered_stored_key, effective_cred.stored_key)
        return AuthResult.fail("password authentication failed for user \"#{ctx.user}\"")
      end

      # Step 6: Send server signature via AuthenticationSASLFinal (code 12)
      server_sig = OpenSSL::HMAC.digest(OpenSSL::Algorithm::SHA256, effective_cred.server_key, auth_message)
      server_final = "v=#{Base64.strict_encode(server_sig)}"
      Codec.write_auth_sasl_final(io, server_final)
      io.flush

      AuthResult.ok(principal: ctx.user)
    end

    # Parses `"<gs2-header><client-first-message-bare>"` into `{gs2_header, bare, client_nonce}`.
    private def parse_client_first(msg : String) : {String, String, String}?
      first_comma = msg.index(',')
      return nil unless first_comma
      second_comma = msg.index(',', first_comma + 1)
      return nil unless second_comma

      gs2_header = msg[0..second_comma]
      bare = msg[(second_comma + 1)..]
      return nil if bare.empty?

      client_nonce : String? = nil
      bare.split(',').each do |part|
        if part.starts_with?("r=")
          client_nonce = part[2..]
        end
      end
      return nil unless client_nonce && !client_nonce.empty?

      {gs2_header, bare, client_nonce}
    end

    # Parses `"c=...,r=...,p=..."` into `{without_proof, c_val, r_val, p_val}`.
    private def parse_client_final(msg : String) : {String, String, String, String}?
      proof_idx = msg.rindex(",p=")
      return nil unless proof_idx

      without_proof = msg[0...proof_idx]
      proof_b64 = msg[(proof_idx + 3)..]
      return nil if proof_b64.empty?

      c_val : String? = nil
      r_val : String? = nil
      without_proof.split(',').each do |part|
        if part.starts_with?("c=")
          c_val = part[2..]
        elsif part.starts_with?("r=")
          r_val = part[2..]
        end
      end
      return nil unless c_val && r_val

      {without_proof, c_val, r_val, proof_b64}
    end

    # Client-side SCRAM-SHA-256 state machine used by `PgWire::Client`.
    class ClientExchange
      @password : String
      @client_nonce : String
      @gs2_header : String = "n,,"
      @client_first_bare : String
      @expected_server_sig : Bytes? = nil

      def initialize(@password : String, client_nonce : String? = nil)
        @client_nonce = client_nonce || Base64.strict_encode(Random::Secure.random_bytes(18))
        @client_first_bare = "n=,r=#{@client_nonce}"
      end

      def client_first_message : Bytes
        "#{@gs2_header}#{@client_first_bare}".to_slice
      end

      # Processes server-first-message (`r=...,s=...,i=...`) and returns client-final-message.
      def process_server_first(server_first : String) : Bytes
        server_nonce : String? = nil
        salt_b64 : String? = nil
        iterations : Int32? = nil

        server_first.split(',').each do |part|
          if part.starts_with?("r=")
            server_nonce = part[2..]
          elsif part.starts_with?("s=")
            salt_b64 = part[2..]
          elsif part.starts_with?("i=")
            iterations = part[2..].to_i32?
          end
        end

        unless server_nonce && salt_b64 && iterations && iterations > 0
          raise ProtocolError.new("Malformed SCRAM-SHA-256 server-first-message: #{server_first.inspect}")
        end
        unless server_nonce.starts_with?(@client_nonce)
          raise ProtocolError.new("SCRAM-SHA-256 server nonce does not extend client nonce")
        end

        salt = Base64.decode(salt_b64)
        salted = ScramSha256Authenticator.pbkdf2_sha256(@password, salt, iterations)
        client_key = OpenSSL::HMAC.digest(OpenSSL::Algorithm::SHA256, salted, "Client Key")
        stored_key = Digest::SHA256.digest(client_key)
        server_key = OpenSSL::HMAC.digest(OpenSSL::Algorithm::SHA256, salted, "Server Key")

        cb_b64 = Base64.strict_encode(@gs2_header)
        client_final_no_proof = "c=#{cb_b64},r=#{server_nonce}"
        auth_message = "#{@client_first_bare},#{server_first},#{client_final_no_proof}"

        client_sig = OpenSSL::HMAC.digest(OpenSSL::Algorithm::SHA256, stored_key, auth_message)
        client_proof = ScramSha256Authenticator.xor_bytes(client_key, client_sig)
        @expected_server_sig = OpenSSL::HMAC.digest(OpenSSL::Algorithm::SHA256, server_key, auth_message)

        "#{client_final_no_proof},p=#{Base64.strict_encode(client_proof)}".to_slice
      end

      # Verifies server-final-message (`v=<base64-server-signature>`).
      def verify_server_final(server_final : String) : Nil
        expected = @expected_server_sig || raise ProtocolError.new("SCRAM state error: missing expected server signature")
        if server_final.starts_with?("e=")
          raise AuthError.new("SCRAM-SHA-256 server error: #{server_final[2..]}")
        end
        unless server_final.starts_with?("v=")
          raise ProtocolError.new("Malformed SCRAM-SHA-256 server-final-message: #{server_final.inspect}")
        end
        actual = Base64.decode(server_final[2..])
        unless Crypto::Subtle.constant_time_compare(actual, expected)
          raise AuthError.new("SCRAM-SHA-256 server signature verification failed")
        end
      end
    end
  end
end
