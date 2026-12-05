# frozen_string_literal: true

require_relative "lib/liboqs/version"

Gem::Specification.new do |spec|
  spec.name = "liboqs"
  spec.version = LibOQS::VERSION
  spec.authors = ["Masashi Oyamada"]
  spec.summary = "Ruby bindings for liboqs (post-quantum cryptography)"
  spec.description = "FFI bindings to liboqs, the Open Quantum Safe " \
                     "library. Provides NIST-standardized post-quantum " \
                     "algorithms such as ML-KEM and ML-DSA from Ruby, " \
                     "in the style of liboqs-python."
  spec.license = "MIT"
  spec.required_ruby_version = ">= 3.1"

  spec.files = Dir["lib/**/*.rb", "README.md", "LICENSE.txt"]
  spec.require_paths = ["lib"]

  spec.add_dependency "ffi", "~> 1.16"

  spec.add_development_dependency "minitest", "~> 5.20"
  spec.add_development_dependency "rake", "~> 13.0"
end
