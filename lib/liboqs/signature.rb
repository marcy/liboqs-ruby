# frozen_string_literal: true

module LibOQS
  # A digital signature scheme, e.g. ML-DSA-65.
  #
  #   sig = LibOQS::Signature.new("ML-DSA-65")
  #   public_key, secret_key = sig.generate_keypair
  #   signature = sig.sign("message", secret_key)
  #   sig.verify("message", signature, public_key) # => true
  class Signature
    class << self
      # Names of all signature algorithms compiled into liboqs.
      def algorithms
        count = Native.oqs_sig_alg_count
        Array.new(count) { |i| Native.oqs_sig_alg_identifier(i) }
      end

      # Names of the algorithms enabled in this build of liboqs.
      def enabled_algorithms
        algorithms.select { |name| Native.oqs_sig_alg_is_enabled(name) }
      end
    end

    attr_reader :algorithm

    def initialize(algorithm)
      @algorithm = algorithm
      @sig = Native.oqs_sig_new(algorithm)
      raise Error, "unsupported signature algorithm: #{algorithm}" if @sig.null?

      ObjectSpace.define_finalizer(self, self.class.finalizer_for(@sig))
    end

    def self.finalizer_for(sig_ptr)
      proc { Native.oqs_sig_free(sig_ptr) }
    end

    def length_public_key
      @sig[:length_public_key]
    end

    def length_secret_key
      @sig[:length_secret_key]
    end

    def length_signature
      @sig[:length_signature]
    end

    # Returns [public_key, secret_key] as binary strings.
    def generate_keypair
      public_key = FFI::MemoryPointer.new(:uint8, length_public_key)
      secret_key = FFI::MemoryPointer.new(:uint8, length_secret_key)
      status = Native.oqs_sig_keypair(@sig, public_key, secret_key)
      check_status!(status, "keypair generation")
      [public_key.read_bytes(length_public_key),
       secret_key.read_bytes(length_secret_key)]
    end

    # Returns the signature of +message+ under +secret_key+.
    def sign(message, secret_key)
      expect_length!(secret_key, length_secret_key, "secret key")
      msg = FFI::MemoryPointer.new(:uint8, [message.bytesize, 1].max)
      msg.write_bytes(message) unless message.empty?
      sk = FFI::MemoryPointer.new(:uint8, length_secret_key)
      sk.write_bytes(secret_key)
      signature = FFI::MemoryPointer.new(:uint8, length_signature)
      signature_len = FFI::MemoryPointer.new(:size_t)
      status = Native.oqs_sig_sign(@sig, signature, signature_len, msg,
                                   message.bytesize, sk)
      check_status!(status, "signing")
      signature.read_bytes(signature_len.read(:size_t))
    end

    # Returns true if +signature+ is a valid signature of +message+
    # under +public_key+. A failed verification returns false rather
    # than raising.
    def verify(message, signature, public_key)
      expect_length!(public_key, length_public_key, "public key")
      msg = FFI::MemoryPointer.new(:uint8, [message.bytesize, 1].max)
      msg.write_bytes(message) unless message.empty?
      sig_buf = FFI::MemoryPointer.new(:uint8, [signature.bytesize, 1].max)
      sig_buf.write_bytes(signature) unless signature.empty?
      pk = FFI::MemoryPointer.new(:uint8, length_public_key)
      pk.write_bytes(public_key)
      status = Native.oqs_sig_verify(@sig, msg, message.bytesize, sig_buf,
                                     signature.bytesize, pk)
      status == Native::OQS_SUCCESS
    end

    private

    def check_status!(status, operation)
      return if status == Native::OQS_SUCCESS

      raise Error, "#{operation} failed for #{@algorithm} (status #{status})"
    end

    def expect_length!(value, expected, name)
      return if value.bytesize == expected

      raise ArgumentError,
            "#{name} must be #{expected} bytes, got #{value.bytesize}"
    end
  end
end
