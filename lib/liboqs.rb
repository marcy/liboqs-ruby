# frozen_string_literal: true

require_relative "liboqs/version"
require_relative "liboqs/native"
require_relative "liboqs/kem"
require_relative "liboqs/signature"

# Ruby bindings for liboqs, the Open Quantum Safe library of
# post-quantum cryptography (NIST-standardized ML-KEM, ML-DSA,
# SLH-DSA, and more). Modeled on liboqs-python.
#
#   kem = LibOQS::KEM.new("ML-KEM-768")
#   sig = LibOQS::Signature.new("ML-DSA-65")
module LibOQS
  class Error < StandardError; end
end
