# frozen_string_literal: true

require_relative "test_helper"

class TestSignature < Minitest::Test
  def test_ml_dsa_65_round_trip
    sig = LibOQS::Signature.new("ML-DSA-65")
    assert_equal 1952, sig.length_public_key
    assert_equal 4032, sig.length_secret_key
    assert_equal 3309, sig.length_signature

    public_key, secret_key = sig.generate_keypair
    message = "post-quantum world"
    signature = sig.sign(message, secret_key)

    assert sig.verify(message, signature, public_key)
    refute sig.verify("tampered message", signature, public_key)
  end

  def test_ml_dsa_all_variants
    %w[ML-DSA-44 ML-DSA-65 ML-DSA-87].each do |name|
      sig = LibOQS::Signature.new(name)
      public_key, secret_key = sig.generate_keypair
      signature = sig.sign("hello", secret_key)
      assert sig.verify("hello", signature, public_key),
             "#{name} verification failed"
    end
  end

  def test_unknown_algorithm_raises
    assert_raises(LibOQS::Error) { LibOQS::Signature.new("No-Such-Sig") }
  end

  def test_enabled_algorithms_include_ml_dsa
    assert_includes LibOQS::Signature.enabled_algorithms, "ML-DSA-65"
  end
end
