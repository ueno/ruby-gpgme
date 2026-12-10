# -*- encoding: utf-8 -*-
require 'test_helper'
require 'stringio'
require 'tmpdir'

# Blocking libgpgme calls run without the GVL.  These tests check that
# other threads keep running, that callbacks still work and raise, and
# that a context or data object can't be used by two threads at once.
describe "GVL release" do
  before do
    skip unless ensure_keys GPGME::PROTOCOL_OpenPGP
  end

  def now
    Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end

  # Yield a context whose gpg takes 0.5 s longer for every operation.
  def with_slow_gpg
    slow_gpg = File.expand_path('support/slow_gpg', __dir__)
    engine = GPGME::Engine.info.find { |e| e.protocol == GPGME::PROTOCOL_OpenPGP }
    ENV['SLOW_GPG_REAL'] = engine.file_name
    GPGME::Ctx.new(always_trust: true) do |ctx|
      GPGME::gpgme_ctx_set_engine_info(ctx, GPGME::PROTOCOL_OpenPGP, slow_gpg,
                                       engine.home_dir)
      yield ctx
    end
  ensure
    ENV.delete('SLOW_GPG_REAL')
  end

  # Return how many times another thread ticked, every 5 ms, while the
  # block ran.  The block should take at least 0.5 s, which allows about
  # 100 ticks.  A call that holds the GVL stops the ticker for as long
  # as it runs, so it allows close to none.
  def ticks_during
    # GC.stress makes every allocation hold the GVL for a full GC.
    skip "timing is meaningless under GC.stress" if GC.stress
    ticks = 0
    done = false
    ticker = Thread.new do
      until done
        sleep 0.005
        ticks += 1
      end
    end
    sleep 0.02
    start_ticks = ticks
    start = now
    yield
    elapsed = now - start
    count = ticks - start_ticks
    done = true
    ticker.join
    assert_operator elapsed, :>=, 0.5, "the slow gpg wrapper didn't run"
    count
  end

  # Return a Data object whose read callback calls the block, then
  # serves STRING.
  def callback_data(string, &block)
    callbacks = Object.new
    io = StringIO.new(string)
    callbacks.define_singleton_method(:read) do |_hook, length|
      block.call
      io.read(length)
    end
    callbacks.define_singleton_method(:seek) do |_hook, offset, whence|
      io.seek(offset, whence)
      io.pos
    end
    GPGME::Data.from_callbacks(callbacks)
  end

  # Encrypt TEXT and return the ciphertext, calling the block for every
  # status line gpg writes.  The data is in memory, so unlike a call
  # with callback_data, this one runs without the GVL and its callbacks
  # have to take it back.
  def encrypt_with_status_hook(text, &block)
    keys = GPGME::Key.find(:public, KEYS.first[:sha])
    hook = lambda { |_hook, _keyword, _args| block.call }
    GPGME::Ctx.new(always_trust: true, status_callback: hook) do |ctx|
      # Send every status line to the callback.
      GPGME::gpgme_set_ctx_flag(ctx, "full-status", "1")
      cipher = GPGME::Data.new
      ctx.encrypt(keys, GPGME::Data.new(text), cipher,
                  GPGME::ENCRYPT_ALWAYS_TRUST)
      cipher.to_s
    end
  end

  it "lets other threads run during encrypt and sign" do
    keys = GPGME::Key.find(:public, KEYS.first[:sha])
    with_slow_gpg do |ctx|
      ticks = ticks_during do
        ctx.encrypt_sign(keys, GPGME::Data.new(TEXT[:plain]), GPGME::Data.new,
                         GPGME::ENCRYPT_ALWAYS_TRUST)
      end
      assert_operator ticks, :>=, 20
    end
  end

  it "lets other threads run during decrypt" do
    crypto = GPGME::Crypto.new(always_trust: true)
    cipher = crypto.encrypt(TEXT[:plain], recipients: KEYS.first[:sha]).to_s
    with_slow_gpg do |ctx|
      ticks = ticks_during { ctx.decrypt(GPGME::Data.new(cipher)) }
      assert_operator ticks, :>=, 20
    end
  end

  it "lets other threads run during import" do
    with_slow_gpg do |ctx|
      ticks = ticks_during do
        ctx.import_keys(GPGME::Data.new(KEYS.first[:public]))
      end
      assert_operator ticks, :>=, 20
    end
  end

  it "keeps the GVL when GPGME.release_gvl is off" do
    assert GPGME.release_gvl?
    GPGME.release_gvl = false
    begin
      refute GPGME.release_gvl?
      with_slow_gpg do |ctx|
        ticks = ticks_during do
          ctx.import_keys(GPGME::Data.new(KEYS.first[:public]))
        end
        assert_operator ticks, :<, 20
      end
    ensure
      GPGME.release_gvl = true
    end
  end

  it "keeps the GVL for data that uses Ruby callbacks" do
    # libgpgme reads such data a few kilobytes at a time.  Without the
    # GVL, every read would have to wait for it.
    keys = GPGME::Key.find(:public, KEYS.first[:sha])
    reads = 0
    with_slow_gpg do |ctx|
      ticks = ticks_during do
        ctx.encrypt(keys, callback_data(TEXT[:plain]) { reads += 1 },
                    GPGME::Data.new, GPGME::ENCRYPT_ALWAYS_TRUST)
      end
      assert_operator ticks, :<, 20
    end
    assert_operator reads, :>, 0
  end

  it "keeps the GVL while an asynchronous operation is pending" do
    # gpgme_wait does the I/O of every pending operation with the GVL
    # held, and their objects aren't marked busy, so no call may run
    # without the GVL until gpgme_wait has returned them.
    pending = GPGME::Ctx.new
    err = GPGME::gpgme_op_export_start(pending, KEYS.first[:sha], 0,
                                       GPGME::Data.new)
    assert_nil GPGME::error_to_exception(err)
    with_slow_gpg do |ctx|
      ticks = ticks_during do
        ctx.import_keys(GPGME::Data.new(KEYS.first[:public]))
      end
      assert_operator ticks, :<, 20
    end

    assert_same pending, GPGME::gpgme_wait(pending, [], 1)
    pending.release
    with_slow_gpg do |ctx|
      ticks = ticks_during do
        ctx.import_keys(GPGME::Data.new(KEYS.first[:public]))
      end
      assert_operator ticks, :>=, 20
    end
  end

  it "releases the GVL again once a pending context is released" do
    # gpgme_release collects the pending operation, which gives back
    # its count.
    pending = GPGME::Ctx.new
    err = GPGME::gpgme_op_export_start(pending, KEYS.first[:sha], 0,
                                       GPGME::Data.new)
    assert_nil GPGME::error_to_exception(err)
    pending.release
    with_slow_gpg do |ctx|
      ticks = ticks_during do
        ctx.import_keys(GPGME::Data.new(KEYS.first[:public]))
      end
      assert_operator ticks, :>=, 20
    end
  end

  it "protects callbacks of a call that keeps the GVL" do
    pending = GPGME::Ctx.new
    err = GPGME::gpgme_op_export_start(pending, KEYS.first[:sha], 0,
                                       GPGME::Data.new)
    assert_nil GPGME::error_to_exception(err)
    begin
      GPGME::Ctx.new(always_trust: true) do |ctx|
        keys = ctx.keys(KEYS.first[:sha])
        fds = Dir.children("/dev/fd").size
        plain = callback_data(TEXT[:plain]) { raise IOError, "read" }
        # The exception must come back after the call, not unwind
        # through libgpgme, which would leave its fds open.
        assert_raises(IOError) do
          ctx.encrypt(keys, plain, GPGME::Data.new,
                      GPGME::ENCRYPT_ALWAYS_TRUST)
        end
        assert_equal fds, Dir.children("/dev/fd").size
      end
    ensure
      assert_same pending, GPGME::gpgme_wait(pending, [], 1)
      pending.release
    end
  end


  it "runs operations from many threads at once" do
    thread_safe = GPGME.thread_safe?
    GPGME.thread_safe = false
    begin
      threads = 4.times.map do |i|
        Thread.new do
          crypto = GPGME::Crypto.new(always_trust: true)
          5.times.map do |j|
            text = "message #{i}-#{j}"
            cipher = crypto.encrypt(text, recipients: KEYS.first[:sha],
                                    sign: true).to_s
            crypto.decrypt(cipher).to_s == text
          end
        end
      end
      assert_equal [true] * 20, threads.flat_map(&:value)
    ensure
      GPGME.thread_safe = thread_safe
    end
  end

  it "keeps working while another thread compacts the heap" do
    skip unless GC.respond_to?(:compact)
    done = false
    compactor = Thread.new do
      until done
        GC.compact
        sleep 0.001
      end
    end
    begin
      crypto = GPGME::Crypto.new(always_trust: true)
      10.times do |i|
        text = "message #{i}"
        cipher = encrypt_with_status_hook(text) { GC.start }
        assert_equal text, crypto.decrypt(cipher).to_s
        signed = crypto.encrypt(callback_data(text) { GC.start },
                                recipients: [KEYS.first[:sha]],
                                sign: true).to_s
        assert_equal text, crypto.decrypt(signed).to_s
      end
    ensure
      done = true
      compactor.join
    end
  end

  it "raises an exception from a read callback" do
    data = callback_data(TEXT[:plain]) { raise ArgumentError, "read failed" }
    crypto = GPGME::Crypto.new(always_trust: true)
    error = assert_raises(ArgumentError) do
      crypto.encrypt(data, recipients: KEYS.first[:sha])
    end
    assert_equal "read failed", error.message
  end

  it "raises an exception from a status callback" do
    calls = 0
    callback = lambda do |_hook, _keyword, _args|
      calls += 1
      raise IOError, "status failed"
    end
    keys = GPGME::Key.find(:public, KEYS.first[:sha])
    GPGME::Ctx.new(always_trust: true, status_callback: callback) do |ctx|
      # Send every status line to the callback.
      GPGME::gpgme_set_ctx_flag(ctx, "full-status", "1")
      error = assert_raises(IOError) do
        ctx.encrypt(keys, GPGME::Data.new(TEXT[:plain]), GPGME::Data.new,
                    GPGME::ENCRYPT_ALWAYS_TRUST)
      end
      assert_equal "status failed", error.message
      # No Ruby code runs after the first exception.
      assert_equal 1, calls
    end
  end

  it "supports throw from a callback" do
    result = catch(:stop) do
      encrypt_with_status_hook(TEXT[:plain]) { throw :stop, :thrown }
      :not_thrown
    end
    assert_equal :thrown, result
  end

  it "supports throw from a callback of a call that keeps the GVL" do
    data = callback_data(TEXT[:plain]) { throw :stop, :thrown }
    crypto = GPGME::Crypto.new(always_trust: true)
    result = catch(:stop) do
      crypto.encrypt(data, recipients: KEYS.first[:sha])
      :not_thrown
    end
    assert_equal :thrown, result
  end

  it "can use the context again after a callback raises" do
    GPGME::Ctx.new(always_trust: true) do |ctx|
      keys = ctx.keys(KEYS.first[:sha])
      data = callback_data(TEXT[:plain]) { raise "boom" }
      assert_raises(RuntimeError) do
        ctx.encrypt(keys, data, GPGME::Data.new, GPGME::ENCRYPT_ALWAYS_TRUST)
      end
      output = GPGME::Data.new
      ctx.encrypt(keys, GPGME::Data.new(TEXT[:plain]), output,
                  GPGME::ENCRYPT_ALWAYS_TRUST)
      refute_empty output.to_s
    end
  end

  it "reads data from a Ruby IO" do
    crypto = GPGME::Crypto.new(always_trust: true)
    cipher = crypto.encrypt(StringIO.new(TEXT[:plain]),
                            recipients: KEYS.first[:sha]).to_s
    output = StringIO.new
    crypto.decrypt(GPGME::Data.new(cipher), output: output)
    assert_equal TEXT[:plain], output.string
  end

  it "runs a nested operation from a callback" do
    crypto = GPGME::Crypto.new(always_trust: true)
    found = nil
    cipher = encrypt_with_status_hook(TEXT[:plain]) do
      found ||= GPGME::Key.find(:public, KEYS.last[:sha]).first
    end
    assert_equal KEYS.last[:sha], found.email
    assert_equal TEXT[:plain], crypto.decrypt(cipher).to_s
  end

  it "runs callbacks that switch fibers in the middle of a call" do
    # GPGME.thread_safe would make the second fiber wait for the first.
    thread_safe = GPGME.thread_safe?
    GPGME.thread_safe = false
    begin
      crypto = GPGME::Crypto.new(always_trust: true)
      encrypt_in_fiber = lambda do |text|
        paused = false
        Fiber.new do
          encrypt_with_status_hook(text) do
            unless paused
              paused = true
              Fiber.yield
            end
          end
        end
      end

      first = encrypt_in_fiber.call("first")
      second = encrypt_in_fiber.call("second")
      first.resume    # pauses inside its status callback
      second.resume   # starts while the first call is paused
      first_cipher = first.resume
      second_cipher = second.resume
      assert_equal "first", crypto.decrypt(first_cipher).to_s
      assert_equal "second", crypto.decrypt(second_cipher).to_s

      # The first call is gone, so a callback called straight from Ruby
      # must not find it.
      data = callback_data("x") { raise IOError, "direct" }
      assert_raises(IOError) { data.read(1) }
    ensure
      GPGME.thread_safe = thread_safe
    end
  end

  it "frees the context when Thread#raise interrupts a call" do
    stop = Class.new(StandardError)
    GPGME::Ctx.new do |ctx|
      started = Queue.new
      thread = Thread.new do
        started << true
        loop { ctx.get_key(KEYS.first[:sha]) }
      end
      # The thread is meant to die from the exception below.
      thread.report_on_exception = false
      started.pop
      sleep 0.05
      thread.raise(stop)
      assert_raises(stop) { thread.join }
      # The interrupted call no longer marks the context busy.
      assert_equal KEYS.first[:sha], ctx.get_key(KEYS.first[:sha]).email
    end
  end

  it "keeps a pending edit's callback when a later edit fails to start" do
    key = GPGME::Key.find(:public, KEYS.first[:sha]).first
    calls = 0
    edit = proc do |_hook, _status, _args, fd|
      calls += 1
      if fd >= 0
        io = IO.for_fd(fd, 'w', autoclose: false)
        io.write("quit\n")
        io.flush
      end
    end
    pending = GPGME::Ctx.new
    err = GPGME::gpgme_op_edit_start(pending, key, edit, nil, GPGME::Data.new)
    assert_nil GPGME::error_to_exception(err)
    edit = nil

    # From a callback of another operation, start a synchronous edit on
    # the same context whose output is busy, so it fails to start.  The
    # pending operation alone makes it fail with GPG_ERR_INV_STATE.
    failed = false
    cipher = GPGME::Data.new
    plain = callback_data(TEXT[:plain]) do
      next if failed
      err = GPGME::gpgme_op_edit(pending, key, proc {}, nil, cipher)
      # GPG_ERR_INV_STATE, which GPGME doesn't define as a constant.
      assert_equal 156, GPGME::gpgme_err_code(err)
      failed = true
    end
    GPGME::Ctx.new(always_trust: true) do |ctx|
      ctx.encrypt([key], plain, cipher, GPGME::ENCRYPT_ALWAYS_TRUST)
    end
    assert failed

    3.times { GC.start; Array.new(10_000) { [1, 2] } }
    assert_same pending, GPGME::gpgme_wait(pending, [], 1)
    assert_operator calls, :>, 0
    pending.release
  end

  it "handles Thread#raise in a callback after another callback raised" do
    # The raise has to arrive while the operation still runs.
    skip "timing is meaningless under GC.stress" if GC.stress
    first = Class.new(StandardError)
    later = Class.new(StandardError)
    keys = GPGME::Key.find(:public, KEYS.first[:sha])
    size = 32 << 20
    plain = GPGME::Data.new(Random.new(1).bytes(size))
    cipher = GPGME::Data.new
    failed = Queue.new
    main = Thread.current
    raiser = Thread.new do
      failed.pop
      main.raise(later)
    end

    GPGME::Ctx.new(always_trust: true) do |ctx|
      fds = Dir.children("/dev/fd").size
      # libgpgme ignores errors from the progress callback, so the
      # operation goes on and calls it again after the first one raised.
      # Those calls run no Ruby code, but must still take the exception
      # from Thread#raise instead of letting it unwind through libgpgme.
      ctx.set_progress_callback(proc do |*|
        if failed.empty?
          failed << true
          raise first
        end
      end)
      assert_raises(later) do
        GPGME::gpgme_op_encrypt(ctx, keys, GPGME::ENCRYPT_ALWAYS_TRUST,
                                plain, cipher)
        sleep 1 # Let the raise arrive if the call ended first.
      end
      raiser.join
      # The operation ran to the end and closed all its fds.
      assert_operator GPGME::gpgme_data_seek(cipher, 0, IO::SEEK_END), :>, size
      assert_equal fds, Dir.children("/dev/fd").size
    end
  end

  it "raises a later exception after a callback threw" do
    # The raise has to arrive while the operation still runs.
    skip "timing is meaningless under GC.stress" if GC.stress
    later = Class.new(StandardError)
    keys = GPGME::Key.find(:public, KEYS.first[:sha])
    plain = GPGME::Data.new(Random.new(1).bytes(32 << 20))
    thrown = Queue.new
    main = Thread.current
    raiser = Thread.new do
      thrown.pop
      main.raise(later)
    end

    GPGME::Ctx.new(always_trust: true) do |ctx|
      # The operation goes on after the progress callback throws.  The
      # exception from Thread#raise then arrives in a later callback and
      # replaces the throw, as when an ensure clause raises during one.
      ctx.set_progress_callback(proc do |*|
        if thrown.empty?
          thrown << true
          throw :stop
        end
      end)
      assert_raises(later) do
        catch(:stop) do
          GPGME::gpgme_op_encrypt(ctx, keys, GPGME::ENCRYPT_ALWAYS_TRUST,
                                  plain, GPGME::Data.new)
        end
        sleep 1 # Let the raise arrive if the call ended first.
      end
      raiser.join
    end
  end

  it "survives a signal handler that runs after a callback threw" do
    skip "needs SIGUSR1" unless Signal.list.key?('USR1')
    # A rescue in a signal handler clears the state that the throw left
    # behind, on Rubies without the fix for Bug #22415.  The call must
    # then raise instead of resuming a throw it no longer has.
    handled = 0
    old = Signal.trap('USR1') do
      handled += 1
      begin
        raise "handled"
      rescue RuntimeError
      end
    end
    thrown = Queue.new
    done = false
    killer = Thread.new do
      loop do
        thrown.pop
        break if done
        Process.kill('USR1', Process.pid)
      end
    end
    begin
      20.times do
        result = begin
          catch(:stop) do
            encrypt_with_status_hook(TEXT[:plain]) do
              thrown << true
              throw :stop, :thrown
            end
            :not_thrown
          end
        rescue RuntimeError => e
          assert_match(/signal handler/, e.message)
          :thrown
        end
        assert_equal :thrown, result
      end
    ensure
      done = true
      thrown << true
      killer.join
      Signal.trap('USR1', old || 'DEFAULT')
    end
    assert_operator handled, :>, 0
  end

  it "lets a callback use its own busy context after GC.compact" do
    skip "GC compaction not supported" unless GC.respond_to?(:verify_compaction_references)
    keys = GPGME::Key.find(:public, KEYS.first[:sha])
    with_slow_gpg do |ctx|
      result = nil
      ctx.set_progress_callback(proc do |*|
        next if result
        begin
          GPGME::gpgme_get_armor(ctx)
          result = :ok
        rescue ThreadError => e
          result = e
        end
      end)
      thread = Thread.new do
        GPGME::gpgme_op_encrypt(ctx, keys, GPGME::ENCRYPT_ALWAYS_TRUST,
                                GPGME::Data.new("x" * (4 << 20)),
                                GPGME::Data.new)
      end
      # The slow gpg wrapper waits 0.5 s before gpg starts, so this
      # compacts the heap after the call marked the context busy and
      # before the callback runs.
      sleep 0.2
      begin
        begin
          GC.verify_compaction_references(expand_heap: true, toward: :empty)
        rescue ArgumentError
          # Ruby 3.1 has no expand_heap keyword.
          GC.verify_compaction_references(toward: :empty)
        end
      rescue NotImplementedError
        thread.join
        skip "GC compaction not supported"
      end
      thread.join
      assert_equal :ok, result
    end
  end

  describe "a key listing" do
    # gpgme_op_keylist_next fetches 16 keys per call without the GVL.
    # Yield a context whose home directory holds 40 public keys, which
    # takes three calls.
    def with_many_keys
      engine = GPGME::Engine.info.find { |e| e.protocol == GPGME::PROTOCOL_OpenPGP }
      keys = File.binread(File.expand_path('files/many_keys_pub.gpg', __dir__))
      Dir.mktmpdir do |home|
        GPGME::Ctx.new do |ctx|
          GPGME::gpgme_ctx_set_engine_info(ctx, GPGME::PROTOCOL_OpenPGP,
                                           engine.file_name, home)
          ctx.import_keys(GPGME::Data.new(keys))
          yield ctx
        end
      end
    end

    def emails
      (1..40).map { |i| format('batch%02d@example.com', i) }
    end

    it "returns every key once" do
      with_many_keys do |ctx|
        assert_equal emails, ctx.keys.map(&:email).sort
      end
    end

    it "returns the end of the listing again when asked again" do
      with_many_keys do |ctx|
        ctx.keylist_start
        40.times { ctx.keylist_next }
        2.times { assert_raises(EOFError) { ctx.keylist_next } }
        ctx.keylist_end
      end
    end

    it "drops the keys it fetched ahead when another listing starts" do
      with_many_keys do |ctx|
        # The pattern matches 9 keys, so the first call fetches the
        # whole listing.  libgpgme 2.3.1 leaks its queue entries for
        # keys that it read and never handed out, and the leak check in
        # CI would report that.
        ctx.keylist_start('batch0')
        3.times { ctx.keylist_next }
        ctx.keylist_end
        assert_equal ['batch07@example.com'],
                     ctx.keys('batch07@example.com').map(&:email)

        # The same without ending the first listing.
        ctx.keylist_start('batch0')
        ctx.keylist_next
        assert_equal ['batch23@example.com'],
                     ctx.keys('batch23@example.com').map(&:email)
        assert_equal emails, ctx.keys.map(&:email).sort
      end
    end

    it "goes on after gpgme_get_key on the same context" do
      with_many_keys do |ctx|
        seen = []
        ctx.each_key do |key|
          seen << key.email
          assert_equal key.fingerprint, ctx.get_key(key.fingerprint).fingerprint
        end
        assert_equal emails, seen.sort
      end
    end
  end

  describe "an object in use" do
    # Start an encryption on another thread, and yield while its read
    # callback waits.
    def while_encrypting(ctx, input)
      entered = Queue.new
      release = Queue.new
      data = callback_data(TEXT[:plain]) do
        entered << true
        release.pop
      end
      keys = ctx.keys(KEYS.first[:sha])
      thread = Thread.new do
        ctx.encrypt(keys, input || data, GPGME::Data.new,
                    GPGME::ENCRYPT_ALWAYS_TRUST)
      end
      entered.pop
      begin
        yield data
      ensure
        # Let every later read go through until the thread finishes.
        release << true until thread.join(0.01)
      end
    end

    it "can't be used by another thread" do
      GPGME::Ctx.new(always_trust: true) do |ctx|
        while_encrypting(ctx, nil) do |data|
          error = assert_raises(ThreadError) { ctx.armor = true }
          assert_match(/GPGME::Ctx is in use/, error.message)
          assert_raises(ThreadError) { ctx.keys(KEYS.first[:sha]) }
          assert_raises(ThreadError) { data.read }
          assert_raises(ThreadError) { ctx.release }
        end
        # The context is free again once the operation ends.
        assert_equal 1, ctx.keys(KEYS.first[:sha]).size
      end
    end

    it "can't be released by a callback" do
      ctx = GPGME::Ctx.new(always_trust: true)
      keys = ctx.keys(KEYS.first[:sha])
      data = callback_data(TEXT[:plain]) { ctx.release }
      error = assert_raises(ThreadError) do
        ctx.encrypt(keys, data, GPGME::Data.new, GPGME::ENCRYPT_ALWAYS_TRUST)
      end
      assert_match(/in use/, error.message)
      ctx.release
    end

    it "is forgotten when a fiber is dropped in the middle of a call" do
      skip "needs fork" unless Process.respond_to?(:fork)
      # A dropped fiber leaves its libgpgme call unfinished for good, which
      # leaks memory on purpose.  Run it in a child that exits without
      # running at_exit handlers, so leak checkers don't see it.
      pid = fork do
        ok = begin
          GPGME.thread_safe = false
          keys = GPGME::Key.find(:public, KEYS.first[:sha])
          # Each Enumerator pauses a call inside a callback, and is
          # never resumed.  Half the calls run without the GVL, and the
          # other half keep it for their callback data.
          20.times do |i|
            enum = Enumerator.new do |y|
              if i.even?
                encrypt_with_status_hook(TEXT[:plain]) { y << true }
              else
                GPGME::Ctx.new(always_trust: true) do |ctx|
                  data = callback_data(TEXT[:plain]) { y << true }
                  ctx.encrypt(keys, data, GPGME::Data.new,
                              GPGME::ENCRYPT_ALWAYS_TRUST)
                end
              end
            end
            enum.next
          end
          4.times { GC.start }
          # New contexts may reuse the freed addresses.  This catches a
          # stale mark only if one does, so it can miss.
          50.times do
            GPGME::Ctx.new(always_trust: true) do |ctx|
              ctx.armor = true
              ctx.keys(KEYS.first[:sha])
            end
          end
          true
        rescue ThreadError => e
          warn e.message
          false
        end
        exit!(ok ? 0 : 1)
      end
      Process.wait(pid)
      assert $?.success?, "the child process found a stale busy mark"
    end
  end
end
