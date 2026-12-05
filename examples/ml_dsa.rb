# frozen_string_literal: true

# ML-DSA-65 signing round trip.
#
#   ruby -Ilib examples/ml_dsa.rb

require "liboqs"

sig = LibOQS::Signature.new("ML-DSA-65")
public_key, secret_key = sig.generate_keypair

message = "hello, post-quantum world"
signature = sig.sign(message, secret_key)

puts "algorithm:   #{sig.algorithm}"
puts "message:     #{message.inspect}"
puts "signature:   #{signature.bytesize} bytes"
puts "verified:    #{sig.verify(message, signature, public_key)}"
puts "tampered:    #{sig.verify('hello?', signature, public_key)}"
