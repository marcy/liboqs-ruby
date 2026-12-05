# frozen_string_literal: true

require_relative "test_helper"

class TestKEM < Minitest::Test
  def test_ml_kem_768_round_trip
    kem = LibOQS::KEM.new("ML-KEM-768")
    assert_equal 1184, kem.length_public_key
    assert_equal 2400, kem.length_secret_key
    assert_equal 1088, kem.length_ciphertext
    assert_equal 32, kem.length_shared_secret

    public_key, secret_key = kem.generate_keypair
    assert_equal kem.length_public_key, public_key.bytesize
    assert_equal kem.length_secret_key, secret_key.bytesize

    ciphertext, shared_secret_enc = kem.encapsulate(public_key)
    assert_equal kem.length_ciphertext, ciphertext.bytesize

    shared_secret_dec = kem.decapsulate(ciphertext, secret_key)
    assert_equal shared_secret_enc, shared_secret_dec
  end

  def test_ml_kem_all_variants
    %w[ML-KEM-512 ML-KEM-768 ML-KEM-1024].each do |name|
      kem = LibOQS::KEM.new(name)
      public_key, secret_key = kem.generate_keypair
      ciphertext, shared_secret = kem.encapsulate(public_key)
      assert_equal shared_secret, kem.decapsulate(ciphertext, secret_key),
                   "#{name} round trip failed"
    end
  end

  def test_unknown_algorithm_raises
    assert_raises(LibOQS::Error) { LibOQS::KEM.new("No-Such-KEM") }
  end

  def test_wrong_key_length_raises
    kem = LibOQS::KEM.new("ML-KEM-768")
    assert_raises(ArgumentError) { kem.encapsulate("too short") }
  end

  def test_enabled_algorithms_include_ml_kem
    assert_includes LibOQS::KEM.enabled_algorithms, "ML-KEM-768"
  end
end
