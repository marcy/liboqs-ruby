# frozen_string_literal: true

module LibOQS
  # A key encapsulation mechanism (KEM), e.g. ML-KEM-768.
  #
  #   kem = LibOQS::KEM.new("ML-KEM-768")
  #   public_key, secret_key = kem.generate_keypair
  #   ciphertext, shared_secret = kem.encapsulate(public_key)
  #   kem.decapsulate(ciphertext, secret_key) == shared_secret # => true
  class KEM
    class << self
      # Names of all KEM algorithms compiled into liboqs.
      def algorithms
        count = Native.oqs_kem_alg_count
        Array.new(count) { |i| Native.oqs_kem_alg_identifier(i) }
      end

      # Names of the algorithms enabled in this build of liboqs.
      def enabled_algorithms
        algorithms.select { |name| Native.oqs_kem_alg_is_enabled(name) }
      end
    end

    attr_reader :algorithm

    def initialize(algorithm)
      @algorithm = algorithm
      @kem = Native.oqs_kem_new(algorithm)
      raise Error, "unsupported KEM algorithm: #{algorithm}" if @kem.null?

      ObjectSpace.define_finalizer(self, self.class.finalizer_for(@kem))
    end

    def self.finalizer_for(kem_ptr)
      proc { Native.oqs_kem_free(kem_ptr) }
    end

    def length_public_key
      @kem[:length_public_key]
    end

    def length_secret_key
      @kem[:length_secret_key]
    end

    def length_ciphertext
      @kem[:length_ciphertext]
    end

    def length_shared_secret
      @kem[:length_shared_secret]
    end

    # Returns [public_key, secret_key] as binary strings.
    def generate_keypair
      public_key = FFI::MemoryPointer.new(:uint8, length_public_key)
      secret_key = FFI::MemoryPointer.new(:uint8, length_secret_key)
      status = Native.oqs_kem_keypair(@kem, public_key, secret_key)
      check_status!(status, "keypair generation")
      [public_key.read_bytes(length_public_key),
       secret_key.read_bytes(length_secret_key)]
    end

    # Returns [ciphertext, shared_secret] for the given public key.
    def encapsulate(public_key)
      expect_length!(public_key, length_public_key, "public key")
      pk = FFI::MemoryPointer.new(:uint8, length_public_key)
      pk.write_bytes(public_key)
      ciphertext = FFI::MemoryPointer.new(:uint8, length_ciphertext)
      shared_secret = FFI::MemoryPointer.new(:uint8, length_shared_secret)
      status = Native.oqs_kem_encaps(@kem, ciphertext, shared_secret, pk)
      check_status!(status, "encapsulation")
      [ciphertext.read_bytes(length_ciphertext),
       shared_secret.read_bytes(length_shared_secret)]
    end

    # Returns the shared secret for the given ciphertext and secret key.
    def decapsulate(ciphertext, secret_key)
      expect_length!(ciphertext, length_ciphertext, "ciphertext")
      expect_length!(secret_key, length_secret_key, "secret key")
      ct = FFI::MemoryPointer.new(:uint8, length_ciphertext)
      ct.write_bytes(ciphertext)
      sk = FFI::MemoryPointer.new(:uint8, length_secret_key)
      sk.write_bytes(secret_key)
      shared_secret = FFI::MemoryPointer.new(:uint8, length_shared_secret)
      status = Native.oqs_kem_decaps(@kem, shared_secret, ct, sk)
      check_status!(status, "decapsulation")
      shared_secret.read_bytes(length_shared_secret)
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
