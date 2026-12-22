require "./spec_helper"

private class CopyAndCancelHandler < PgWire::Handler
  getter copied_rows = [] of String
  getter cancel_notified = Atomic(Bool).new(false)
  getter query_started = Channel(Nil).new(1)

  def on_simple_query(ctx : PgWire::ConnectionContext, sql : String, writer : PgWire::RowWriter) : Nil
    up = sql.strip.upcase
    if up.starts_with?("COPY ITEMS FROM STDIN")
      writer.copy_in(PgWire::CopySpec.new(0_i8, [0_i16, 0_i16])) do |reader|
        buf = IO::Memory.new
        reader.each_chunk { |chunk| buf.write(chunk) }
        lines = buf.to_s.lines.reject(&.empty?)
        @copied_rows.concat(lines)
        "COPY #{lines.size}"
      end
    elsif up.starts_with?("COPY ITEMS TO STDOUT")
      writer.copy_out(PgWire::CopySpec.new(0_i8, [0_i16, 0_i16])) do |out_w|
        @copied_rows.each { |line| out_w.write(line + "\n") }
        "COPY #{@copied_rows.size}"
      end
    elsif up == "SLEEP"
      @query_started.send(nil)
      200.times do
        ctx.check_cancelled!
        sleep 10.milliseconds
      end
      writer.write_command_complete("SELECT 0")
    else
      writer.write_result(PgWire::QueryResult.text(
        [PgWire::FieldDescription.new("count", PgWire::OID_INT4, 1_i16)],
        [[@copied_rows.size.to_s.as(String?)]],
      ))
    end
  end

  def on_cancel(ctx : PgWire::ConnectionContext) : Nil
    @cancel_notified.set(true)
  end
end

describe "PgWire COPY and CancelRequest" do
  it "streams COPY IN, handles COPY IN CopyFail, and streams COPY OUT" do
    handler = CopyAndCancelHandler.new
    server = PgWire::Server.new(handler, host: "127.0.0.1", port: 0)
    server.start
    begin
      client = PgWire::Client.connect("127.0.0.1", server.port)
      begin
        # 1. COPY IN succeeds
        tag = client.copy_in("COPY items FROM STDIN") do |w|
          w.write("1\twidget\n")
          w.write("2\tgadget\n")
          w.write("3\tbolt\n")
        end
        tag.should eq("COPY 3")
        handler.copied_rows.should eq(["1\twidget", "2\tgadget", "3\tbolt"])

        # 2. COPY OUT streams rows back
        received = IO::Memory.new
        out_tag = client.copy_out("COPY items TO STDOUT") do |chunk|
          received.write(chunk)
        end
        out_tag.should eq("COPY 3")
        received.to_s.should eq("1\twidget\n2\tgadget\n3\tbolt\n")

        # 3. COPY IN aborted via CopyFail recovers cleanly
        expect_raises(PgWire::QueryError) do
          client.copy_in("COPY items FROM STDIN") do |w|
            w.write("4\tpartial\n")
            raise "client aborted copy"
          end
        end

        # Connection still healthy after CopyFail
        client.simple_query("SELECT COUNT(*)").string_rows.should eq([["3"]])
      ensure
        client.close
      end
    ensure
      server.shutdown
    end
  end

  it "routes CancelRequest by (pid, secret_key) to interrupt an in-flight query with SQLSTATE 57014" do
    handler = CopyAndCancelHandler.new
    server = PgWire::Server.new(handler, host: "127.0.0.1", port: 0)
    server.start
    begin
      client = PgWire::Client.connect("127.0.0.1", server.port)
      begin
        done = Channel(PgWire::QueryError?).new(1)
        spawn do
          begin
            client.simple_query("SLEEP")
            done.send(nil)
          rescue ex : PgWire::QueryError
            done.send(ex)
          end
        end

        # Wait until handler actually starts executing SLEEP
        handler.query_started.receive
        client.cancel

        err = done.receive.not_nil!
        err.sqlstate.should eq("57014")
        handler.cancel_notified.get.should be_true

        # Connection recovers cleanly for subsequent queries
        client.simple_query("SELECT COUNT(*)").string_rows.should eq([["0"]])
      ensure
        client.close
      end
    ensure
      server.shutdown
    end
  end
end
