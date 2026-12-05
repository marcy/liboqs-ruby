# frozen_string_literal: true

# ML-KEM-768 key encapsulation round trip.
#
#   ruby -Ilib examples/ml_kem.rb

require "liboqs"

kem = LibOQS::KEM.new("ML-KEM-768")
puts "algorithm:        #{kem.algorithm}"
puts "public key:       #{kem.length_public_key} bytes"
puts "secret key:       #{kem.length_secret_key} bytes"
puts "ciphertext:       #{kem.length_ciphertext} bytes"
puts "shared secret:    #{kem.length_shared_secret} bytes"

public_key, secret_key = kem.generate_keypair
ciphertext, shared_secret = kem.encapsulate(public_key)
recovered = kem.decapsulate(ciphertext, secret_key)

puts "secrets match:    #{shared_secret == recovered}"
