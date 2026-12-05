# frozen_string_literal: true

require "ffi"

module LibOQS
  # Low-level FFI bindings to the liboqs C library.
  #
  # The shared library is located in this order:
  #   1. The path in the LIBOQS_PATH environment variable (file or directory)
  #   2. A vendored copy under <gem root>/vendor/liboqs/lib
  #   3. The system library search path (liboqs.so / liboqs.dylib / oqs.dll)
  module Native
    extend FFI::Library

    # Mirrors the public fields of OQS_KEM in <oqs/kem.h>. The function
    # pointers that follow the length fields are not called from Ruby
    # (the OQS_KEM_* wrapper functions are used instead), so they are
    # only accounted for as opaque pointers.
    class KEMStruct < FFI::Struct
      layout :method_name, :pointer,
             :alg_version, :pointer,
             :claimed_nist_level, :uint8,
             :ind_cca, :bool,
             :length_public_key, :size_t,
             :length_secret_key, :size_t,
             :length_ciphertext, :size_t,
             :length_shared_secret, :size_t,
             :keypair, :pointer,
             :encaps, :pointer,
             :decaps, :pointer
    end

    # Mirrors the public fields of OQS_SIG in <oqs/sig.h>.
    class SigStruct < FFI::Struct
      layout :method_name, :pointer,
             :alg_version, :pointer,
             :claimed_nist_level, :uint8,
             :euf_cma, :bool,
             :sig_with_ctx_support, :bool,
             :length_public_key, :size_t,
             :length_secret_key, :size_t,
             :length_signature, :size_t,
             :keypair, :pointer,
             :sign, :pointer,
             :sign_with_ctx_str, :pointer,
             :verify, :pointer,
             :verify_with_ctx_str, :pointer
    end

    OQS_SUCCESS = 0

    class << self
      # Candidate library paths, most specific first.
      def library_candidates
        candidates = []

        if (env_path = ENV["LIBOQS_PATH"]) && !env_path.empty?
          if File.directory?(env_path)
            candidates.concat(Dir[File.join(env_path, "liboqs.{so,dylib,dll}")])
            candidates.concat(Dir[File.join(env_path, "lib", "liboqs.{so,dylib,dll}")])
          else
            candidates << env_path
          end
        end

        vendored = File.expand_path("../../vendor/liboqs/lib", __dir__)
        candidates.concat(Dir[File.join(vendored, "liboqs.{so,dylib,dll}")])

        candidates << "oqs"
        candidates << "liboqs"
        candidates.uniq
      end

      def load_library!
        errors = []
        library_candidates.each do |candidate|
          begin
            ffi_lib candidate
            return candidate
          rescue LoadError => e
            errors << "#{candidate}: #{e.message}"
          end
        end
        raise LoadError, "could not load liboqs. Tried:\n  #{errors.join("\n  ")}"
      end
    end

    load_library!

    # Common
    attach_function :oqs_init, :OQS_init, [], :void
    attach_function :oqs_kem_alg_count, :OQS_KEM_alg_count, [], :int
    attach_function :oqs_kem_alg_identifier, :OQS_KEM_alg_identifier, [:size_t], :string
    attach_function :oqs_kem_alg_is_enabled, :OQS_KEM_alg_is_enabled, [:string], :bool
    attach_function :oqs_sig_alg_count, :OQS_SIG_alg_count, [], :int
    attach_function :oqs_sig_alg_identifier, :OQS_SIG_alg_identifier, [:size_t], :string
    attach_function :oqs_sig_alg_is_enabled, :OQS_SIG_alg_is_enabled, [:string], :bool
    attach_function :oqs_mem_cleanse, :OQS_MEM_cleanse, [:pointer, :size_t], :void

    # KEM
    attach_function :oqs_kem_new, :OQS_KEM_new, [:string], KEMStruct.ptr
    attach_function :oqs_kem_keypair, :OQS_KEM_keypair,
                    [KEMStruct.ptr, :pointer, :pointer], :int
    attach_function :oqs_kem_encaps, :OQS_KEM_encaps,
                    [KEMStruct.ptr, :pointer, :pointer, :pointer], :int
    attach_function :oqs_kem_decaps, :OQS_KEM_decaps,
                    [KEMStruct.ptr, :pointer, :pointer, :pointer], :int
    attach_function :oqs_kem_free, :OQS_KEM_free, [KEMStruct.ptr], :void

    # Signature
    attach_function :oqs_sig_new, :OQS_SIG_new, [:string], SigStruct.ptr
    attach_function :oqs_sig_keypair, :OQS_SIG_keypair,
                    [SigStruct.ptr, :pointer, :pointer], :int
    attach_function :oqs_sig_sign, :OQS_SIG_sign,
                    [SigStruct.ptr, :pointer, :pointer, :pointer, :size_t, :pointer], :int
    attach_function :oqs_sig_verify, :OQS_SIG_verify,
                    [SigStruct.ptr, :pointer, :size_t, :pointer, :size_t, :pointer], :int
    attach_function :oqs_sig_free, :OQS_SIG_free, [SigStruct.ptr], :void

    oqs_init
  end
end
