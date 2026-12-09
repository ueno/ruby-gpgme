# -*- encoding: utf-8 -*-
require 'test_helper'
require 'stringio'
require 'tmpdir'

# Regression tests for memory-safety bugs in ext/gpgme/gpgme_n.c.
describe "GPGME native extension" do
  before do
    skip unless ensure_keys GPGME::PROTOCOL_OpenPGP
  end

  def export_size(pattern)
    data = GPGME::Data.new
    GPGME::Ctx.new { |ctx| ctx.export_keys(pattern, data) }
    data.seek(0)
    data.read.bytesize
  end

  def compact_heap
    skip "GC compaction not supported" unless GC.respond_to?(:verify_compaction_references)
    begin
      GC.verify_compaction_references(expand_heap: true, toward: :empty)
    rescue ArgumentError
      GC.verify_compaction_references(toward: :empty)
    end
  rescue NotImplementedError
    skip "GC compaction not supported"
  end

  describe "read callback" do
    it "fails instead of overflowing when the callback returns too much" do
      callbacks = Object.new
      def callbacks.read(hook, length)
        "x" * (length * 4)
      end

      data = GPGME::Data.from_callbacks(callbacks)
      assert_raises(Errno::EINVAL) { data.read(16) }
    end
  end

  describe "write callback" do
    it "fails when the callback returns a negative or too large count" do
      [-1, -4, 100].each do |result|
        callbacks = Object.new
        callbacks.define_singleton_method(:write) { |_hook, _buffer, _len| result }
        data = GPGME::Data.from_callbacks(callbacks)
        error = result < 0 ? Errno::EIO : Errno::EINVAL
        assert_raises(error) { data.write("abc") }
      end
    end
  end

  describe "seek callback" do
    it "fails when the callback returns a negative position" do
      callbacks = Object.new
      def callbacks.read(_hook, _length) = nil
      def callbacks.seek(_hook, _offset, _whence) = -4
      data = GPGME::Data.from_callbacks(callbacks)
      assert_raises(Errno::EINVAL) { data.seek(0) }
    end
  end

  describe :gpgme_data_read do
    it "rejects a negative length" do
      data = GPGME::Data.new("A" * 4096)
      assert_raises(ArgumentError) { GPGME::gpgme_data_read(data, -1) }
    end
  end

  describe :gpgme_op_export_ext do
    it "exports every key in the pattern array" do
      shas = KEYS.first(3).map { |key| key[:sha] }
      expected = shas.sum { |sha| export_size(sha) }

      GPGME::Ctx.new do |ctx|
        data = GPGME::Data.new
        err = GPGME::gpgme_op_export_ext(ctx, shas, 0, data)
        assert_nil GPGME::error_to_exception(err)
        data.seek(0)
        assert_equal expected, data.read.bytesize
      end
    end
  end

  describe :gpgme_op_export_keys do
    it "exports every key in the key array" do
      skip unless GPGME.respond_to?(:gpgme_op_export_keys)
      shas = KEYS.first(3).map { |key| key[:sha] }
      expected = shas.sum { |sha| export_size(sha) }
      keys = shas.map { |sha| GPGME::Key.find(:public, sha).first }

      GPGME::Ctx.new do |ctx|
        data = GPGME::Data.new
        err = GPGME::gpgme_op_export_keys(ctx, keys, 0, data)
        assert_nil GPGME::error_to_exception(err)
        data.seek(0)
        assert_equal expected, data.read.bytesize
      end
    end
  end

  describe :gpgme_data_write do
    it "rejects a length larger than the buffer" do
      data = GPGME::Data.new
      assert_raises(ArgumentError) { data.write("ab", 4096) }
    end
  end

  describe "Data#write" do
    it "writes every byte of a multibyte string" do
      data = GPGME::Data.new
      data.write("日本語")
      data.seek(0)
      assert_equal "日本語".b, data.read
    end
  end

  describe :gpgme_data_new_from_mem do
    it "raises TypeError when the buffer is not a String" do
      assert_raises(TypeError) { GPGME::gpgme_data_new_from_mem([], 123, 3) }
    end
  end

  describe "callback getters" do
    it "return nil when no callback was set" do
      ctx = GPGME::Ctx.new
      %w[passphrase progress status].each do |name|
        getter = "gpgme_get_#{name}_cb"
        next unless GPGME.respond_to?(getter)
        func, hook = [], []
        GPGME.send(getter, ctx, func, hook)
        assert_nil func.first
        assert_nil hook.first
      end
      ctx.release
    end
  end

  describe "output arguments" do
    it "raise when they are not an Array" do
      # rb_ary_store on an embedded String writes through a pointer
      # taken from its bytes.
      out = "AAAAAAAABBBBBBBB"
      assert_raises(TypeError) { GPGME::gpgme_data_new(out) }
      assert_raises(TypeError) { GPGME::gpgme_data_new_from_mem(out, "x", 1) }
      assert_raises(TypeError) { GPGME::gpgme_new(out) }
      assert_raises(TypeError) { GPGME::gpgme_get_engine_info(out) }
      GPGME::Ctx.new do |ctx|
        assert_raises(TypeError) { GPGME::gpgme_get_passphrase_cb(ctx, out, []) }
        assert_raises(TypeError) { GPGME::gpgme_get_status_cb(ctx, [], out) }
        assert_raises(TypeError) { GPGME::gpgme_get_progress_cb(ctx, out, []) }
        assert_raises(TypeError) do
          GPGME::gpgme_get_key(ctx, KEYS.first[:sha], out, 0)
        end
        assert_raises(TypeError) { GPGME::gpgme_wait(ctx, out, 0) }
      end
    end
  end

  describe "callback arrays" do
    it "are checked when Ruby code replaces or empties them" do
      GPGME::Ctx.new do |ctx|
        ctx.instance_variable_set(:@passphrase_cb, "AAAAAAAABBBBBBBB")
        assert_raises(TypeError) { GPGME::gpgme_get_passphrase_cb(ctx, [], []) }

        ctx.set_status_callback(proc {}, :hook)
        ctx.instance_variable_get(:@status_cb).clear
        func, hook = [], []
        GPGME::gpgme_get_status_cb(ctx, func, hook)
        assert_equal [nil], func
        assert_equal [nil], hook
      end
    end
  end

  describe "results with NULL fields" do
    it "keep the error when signing without a secret key" do
      # The invalid signer has no fingerprint, and building its String
      # used to raise ArgumentError instead of UnusableSecretKey.
      Dir.mktmpdir do |home|
        GPGME::Ctx.new(pinentry_mode: GPGME::PINENTRY_MODE_LOOPBACK) do |ctx|
          ctx.set_engine_info(GPGME::PROTOCOL_OpenPGP, nil, home)
          assert_raises(GPGME::Error::UnusableSecretKey) do
            ctx.sign(GPGME::Data.new("hi"))
          end
          assert_equal [nil], ctx.sign_result.invalid_signers.map(&:fpr)
        end
      end
    end

    it "verify a CMS signature that carries no certificates" do
      skip "gpgsm not available" unless GPGME::Engine.check_version(GPGME::PROTOCOL_CMS)

      # Made with `openssl cms -sign -nocerts -nodetach` over "hello",
      # using a throwaway self-signed certificate.  libgpgme leaves the
      # fingerprint NULL because gpgsm can't find the signer, and
      # verify_result used to raise ArgumentError on it.
      sig = <<~B64.unpack1("m")
        MIICSgYJKoZIhvcNAQcCoIICOzCCAjcCAQExDTALBglghkgBZQMEAgEwFAYJKoZI
        hvcNAQcBoAcEBWhlbGxvMYICCzCCAgcCAQEwMjAaMRgwFgYDVQQDDA9ydWJ5LWdw
        Z21lIHRlc3QCFEx8OJARSzIknIXp+TqyxP1q1mmkMAsGCWCGSAFlAwQCAaCBrTAY
        BgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqGSIb3DQEJBTEPFw0yNjEyMDkw
        ODA3MDNaMC8GCSqGSIb3DQEJBDEiBCAs8k26X7CjDiboOyrFueKeGxYeXB+nQl5z
        BDNik4uYJDBCBgkqhkiG9w0BCQ8xNTAzMAsGCWCGSAFlAwQBKjALBglghkgBZQME
        ARYwCwYJYIZIAWUDBAECMAoGCCqGSIb3DQMHMA0GCSqGSIb3DQEBAQUABIIBAG/w
        tzhM7dfpbMfpyDy24/+5AtbewPv5XcQ5Q9jvl9/d20xxfR16eTAxhc3VvbtStjfv
        xUNgQskOiTS+3n5RBRIRKA4p/68hJMGM5aA2Al85c0+8cJTySfjO63nacbDyZzDb
        pyYhaDHvovm3nqS0FDkIP1Afefp/+D+U6rUhqS6Wy3Hv6I8LIPne+B1+Zp9uh4oY
        pmE/3tmlDRSNz/Lna8mSO+Xdt3Rpb8OahNl/8MEJZO8DlseaScR+bqFN8/dQiNyh
        7LL8J7GXTPYtL4tRRmlY4o99tX3SwKsYlp7aJ3JLjnatGKMLxUQMW9j446WWordB
        67eToPoFQXmMYA+7Yyg=
      B64

      Dir.mktmpdir do |home|
        GPGME::Ctx.new(protocol: GPGME::PROTOCOL_CMS) do |ctx|
          ctx.set_engine_info(GPGME::PROTOCOL_CMS, nil, home)
          plain = GPGME::Data.new
          ctx.verify(GPGME::Data.new(sig), nil, plain)
          plain.seek(0)
          assert_equal "hello", plain.read

          signatures = ctx.verify_result.signatures
          assert_equal 1, signatures.size
          signature = signatures.first
          assert_nil signature.fpr
          assert_equal GPGME::GPG_ERR_NO_PUBKEY, GPGME::gpgme_err_code(signature.status)
          assert_nil signature.from
          assert_nil signature.key
        end
      end
    end
  end

  describe "GC.compact" do
    it "does not move objects that libgpgme points to" do
      input = GPGME::Data.from_io(StringIO.new("Hello, compaction"))
      output = GPGME::Data.new
      GPGME::Ctx.new(armor: true) do |ctx|
        ctx.set_progress_callback(proc {})
        compact_heap
        ctx.sign(input, output, GPGME::SIG_MODE_CLEAR)
      end

      output.seek(0)
      assert_match(/Hello, compaction/, output.read)
    end

    it "does not allocate while updating the context table" do
      skip "GC compaction not supported" unless GC.respond_to?(:compact)
      # Creating and releasing contexts fills the table with deleted
      # entries, so the next insert would rebuild it.  Compaction used
      # to insert into the table and crash with "Cannot malloc during
      # GC".
      live = []
      begin
        300.times do |i|
          live << GPGME::Ctx.new
          live.shift.release if live.size > 5
          GC.compact if i % 3 == 0
        end
      rescue NotImplementedError
        skip "GC compaction not supported"
      ensure
        live.each(&:release)
      end
    end
  end

  describe "asynchronous operations" do
    it "keep their data objects alive until the operation finishes" do
      ctx = GPGME::Ctx.new
      err = GPGME::gpgme_op_export_start(ctx, KEYS.first[:sha], 0,
                                         GPGME::Data.new)
      assert_nil GPGME::error_to_exception(err)
      GC.start

      ret = GPGME::gpgme_wait(ctx, [], 1)
      assert_same ctx, ret
      ctx.release
    end

    it "keep the running operation's data when another start fails" do
      ctx = GPGME::Ctx.new
      err = GPGME::gpgme_op_export_start(ctx, KEYS.first[:sha], 0,
                                         GPGME::Data.new)
      assert_nil GPGME::error_to_exception(err)
      assert_raises(TypeError) do
        GPGME::gpgme_op_export_start(ctx, nil, 0, GPGME::Data.new)
      end
      GC.start

      ret = GPGME::gpgme_wait(ctx, [], 1)
      assert_same ctx, ret
      ctx.release
    end
  end

  describe "contexts with a pending operation" do
    it "can be released before the operation finishes" do
      ctx = GPGME::Ctx.new
      err = GPGME::gpgme_op_export_start(ctx, KEYS.first[:sha], 0,
                                         GPGME::Data.new)
      assert_nil GPGME::error_to_exception(err)
      ctx.release

      # libgpgme's global event loop must no longer list the context.
      other = GPGME::Ctx.new
      3.times { assert_nil GPGME::gpgme_wait(other, [], 0) }
      other.release
    end

    it "can be released after the operation finishes" do
      ctx = GPGME::Ctx.new
      err = GPGME::gpgme_op_export_start(ctx, KEYS.first[:sha], 0,
                                         GPGME::Data.new)
      assert_nil GPGME::error_to_exception(err)
      # Run the operation to the end without collecting it.
      other = GPGME::Ctx.new
      20.times { GPGME::gpgme_wait(other, [], 0); sleep 0.05 }
      ctx.release

      3.times { assert_nil GPGME::gpgme_wait(other, [], 0) }
      other.release
    end

    it "refuse other operations until gpgme_wait returns them" do
      ctx = GPGME::Ctx.new
      err = GPGME::gpgme_op_export_start(ctx, KEYS.first[:sha], 0,
                                         GPGME::Data.new)
      assert_nil GPGME::error_to_exception(err)

      # A synchronous or keylist operation would move the engine to the
      # private event loop, and gpgme_wait in release would then loop
      # forever.  A second asynchronous one is refused too.
      [
        -> { GPGME::gpgme_op_export(ctx, KEYS.first[:sha], 0, GPGME::Data.new) },
        -> { GPGME::gpgme_op_keylist_start(ctx, nil, 0) },
        -> { GPGME::gpgme_op_export_start(ctx, KEYS.first[:sha], 0,
                                          GPGME::Data.new) },
      ].each do |op|
        # GPG_ERR_INV_STATE, which GPGME doesn't define as a constant.
        assert_equal 156, GPGME::gpgme_err_code(op.call)
      end
      ctx.release

      # Once gpgme_wait returns the context, it can start another one.
      ctx = GPGME::Ctx.new
      err = GPGME::gpgme_op_export_start(ctx, KEYS.first[:sha], 0,
                                         GPGME::Data.new)
      assert_nil GPGME::error_to_exception(err)
      assert_same ctx, GPGME::gpgme_wait(ctx, [], 1)
      err = GPGME::gpgme_op_export(ctx, KEYS.first[:sha], 0, GPGME::Data.new)
      assert_nil GPGME::error_to_exception(err)
      ctx.release
    end

    it "can be released while a callback would raise" do
      reset = Class.new(StandardError)
      calls = 0
      callbacks = Object.new
      callbacks.define_singleton_method(:read) do |_hook, _length|
        calls += 1
        raise reset
      end
      ctx = GPGME::Ctx.new
      err = GPGME::gpgme_op_decrypt_start(ctx, GPGME::Data.from_callbacks(callbacks),
                                          GPGME::Data.new)
      assert_nil GPGME::error_to_exception(err)

      # Collecting the operation runs gpgme_wait, which would call the
      # read callback, but gpgme_release keeps it from running.  The test
      # doesn't let the callback raise through gpgme_wait first, because
      # that leaks a buffer in libgpgme and fails the leak check.
      ctx.release
      assert_equal 0, calls

      other = GPGME::Ctx.new
      3.times { assert_nil GPGME::gpgme_wait(other, [], 0) }
      other.release
    end

    it "are not freed by GC until gpgme_wait returns them" do
      refs = ObjectSpace::WeakMap.new
      key = Object.new
      -> do
        ctx = GPGME::Ctx.new
        err = GPGME::gpgme_op_export_start(ctx, KEYS.first[:sha], 0,
                                           GPGME::Data.new)
        assert_nil GPGME::error_to_exception(err)
        refs[key] = ctx
      end.call
      GC.start(full_mark: true, immediate_sweep: true)

      ctx = refs[key]
      refute_nil ctx
      status = []
      assert_same ctx, GPGME::gpgme_wait(ctx, status, 1)
      ctx.release
    end
  end

  describe :gpgme_wait do
    it "returns the existing Ctx object when waiting on any context" do
      # libgpgme's gpgme_wait(NULL, ...) dereferences NULL if any fd is
      # ready, so the operation must have no fds left before this test
      # calls it.  A write callback that returns 0 makes libgpgme fail
      # the operation, close all its fds and mark it done, all within
      # the wait call that ran the callback.
      written = false
      callbacks = Object.new
      callbacks.define_singleton_method(:write) do |_hook, _buffer, _length|
        written = true
        0
      end
      ctx = GPGME::Ctx.new
      err = GPGME::gpgme_op_export_start(ctx, KEYS.first[:sha], 0,
                                         GPGME::Data.from_callbacks(callbacks))
      assert_nil GPGME::error_to_exception(err)

      # Run the I/O by waiting on an idle context.
      idle = GPGME::Ctx.new
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 60
      until written
        if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
          idle.release
          ctx.release
          flunk "the export never wrote its output"
        end
        GPGME::gpgme_wait(idle, [], 0)
        sleep 0.01
      end
      idle.release

      status = []
      ret = GPGME::gpgme_wait(nil, status, 0)
      assert_same ctx, ret
      refute_nil GPGME::error_to_exception(status.first)

      ctx.release
      GC.start
    end
  end

  describe "argument conversions" do
    def converting(method, value, &block)
      obj = Object.new
      obj.define_singleton_method(method) do
        block.call
        value
      end
      obj
    end

    it "read a string after Ruby code in to_int has changed it" do
      sha = KEYS[1][:sha]
      expected = export_size(sha)

      %i[gpgme_op_export gpgme_op_export_start].each do |op|
        GPGME::Ctx.new do |ctx|
          # A long pattern lives in its own buffer, which replace frees.
          pattern = "x" * 5000
          mode = converting(:to_int, 0) { pattern.replace(sha) }
          data = GPGME::Data.new
          err = GPGME.send(op, ctx, pattern, mode, data)
          assert_nil GPGME::error_to_exception(err)
          if op == :gpgme_op_export_start
            status = []
            GPGME::gpgme_wait(ctx, status, 1)
            assert_nil GPGME::error_to_exception(status.first)
          end
          data.seek(0)
          assert_equal expected, data.read.bytesize
        end
      end
    end

    it "raise when Ruby code in a conversion releases the context" do
      calls = {
        gpgme_set_armor: ->(ctx, arg) { GPGME::gpgme_set_armor(ctx, arg) },
        gpgme_set_keylist_mode: ->(ctx, arg) { GPGME::gpgme_set_keylist_mode(ctx, arg) },
        gpgme_op_random_value: ->(ctx, arg) { GPGME::gpgme_op_random_value(ctx, arg) },
        gpgme_wait: ->(ctx, arg) { GPGME::gpgme_wait(ctx, [], arg) },
      }
      calls.each do |name, call|
        next unless GPGME.respond_to?(name)
        ctx = GPGME::Ctx.new
        arg = converting(:to_int, 1) { ctx.release }
        assert_raises(ArgumentError, name.to_s) { call.(ctx, arg) }
      end

      ctx = GPGME::Ctx.new
      pattern = converting(:to_str, "") { ctx.release }
      assert_raises(ArgumentError) do
        GPGME::gpgme_op_keylist_start(ctx, pattern, 0)
      end
    end
  end

  describe "array arguments" do
    it "raise without leaking when an element is not a String" do
      GPGME::Ctx.new do |ctx|
        assert_raises(TypeError) do
          GPGME::gpgme_op_export_ext(ctx, [KEYS.first[:sha], 1], 0,
                                     GPGME::Data.new)
        end
        assert_raises(TypeError) do
          GPGME::gpgme_op_keylist_ext_start(ctx, [KEYS.first[:sha], 1], 0)
        end
      end
    end

    it "raise without leaking when an element is not a Key" do
      skip unless GPGME.respond_to?(:gpgme_op_export_keys)
      key = GPGME::Key.find(:public, KEYS.first[:sha]).first
      GPGME::Ctx.new do |ctx|
        assert_raises(TypeError) do
          GPGME::gpgme_op_export_keys(ctx, [key, "x"], 0, GPGME::Data.new)
        end
        assert_raises(TypeError) { GPGME::gpgme_op_import_keys(ctx, [key, "x"]) }
      end
    end

    it "raise when the recipients of an encrypt are not an Array" do
      GPGME::Ctx.new do |ctx|
        %i[gpgme_op_encrypt gpgme_op_encrypt_start
           gpgme_op_encrypt_sign gpgme_op_encrypt_sign_start].each do |op|
          # An embedded String has the size of an Array, so a missing
          # type check would read its bytes as the element pointer.
          assert_raises(TypeError) do
            GPGME.send(op, ctx, "AAAAAAAABBBBBBBB", 0, GPGME::Data.new("x"),
                       GPGME::Data.new)
          end
          assert_raises(TypeError) do
            GPGME.send(op, ctx, [1], 0, GPGME::Data.new("x"), GPGME::Data.new)
          end
        end
      end
    end

    it "accept elements that convert with to_str" do
      sha = Object.new
      sha.define_singleton_method(:to_str) { KEYS.first[:sha].dup }
      expected = export_size(KEYS.first[:sha])

      GPGME::Ctx.new do |ctx|
        data = GPGME::Data.new
        err = GPGME::gpgme_op_export_ext(ctx, [sha], 0, data)
        assert_nil GPGME::error_to_exception(err)
        data.seek(0)
        assert_equal expected, data.read.bytesize
      end
    end
  end
end
