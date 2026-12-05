# liboqs (Ruby)

Ruby bindings for [liboqs](https://github.com/open-quantum-safe/liboqs),
the Open Quantum Safe library of post-quantum cryptography.
Modeled on [liboqs-python](https://github.com/open-quantum-safe/liboqs-python):
the algorithms themselves live in the C library; this gem is a thin
FFI wrapper around them.

Covers the NIST-standardized algorithms — ML-KEM (FIPS 203),
ML-DSA (FIPS 204), SLH-DSA (FIPS 205) — plus everything else the
installed liboqs build enables (Falcon, Classic McEliece, HQC, …).

## Requirements

- Ruby >= 3.1
- The liboqs shared library installed on the system

liboqs is looked up in this order:

1. `LIBOQS_PATH` environment variable (a library file, or a directory
   containing it, optionally under `lib/`)
2. A vendored copy in `vendor/liboqs/lib` inside this repository
   (handy for development)
3. The system library search path

To build liboqs from source:

```sh
git clone https://github.com/open-quantum-safe/liboqs.git
cmake -S liboqs -B liboqs/build -DBUILD_SHARED_LIBS=ON
cmake --build liboqs/build
sudo cmake --install liboqs/build
```

## Install

This gem is distributed from GitHub only (not RubyGems). In a Gemfile:

```ruby
gem "liboqs", git: "https://github.com/marcy/liboqs-ruby"
```

or clone and use from source:

```sh
git clone https://github.com/marcy/liboqs-ruby.git
cd liboqs-ruby
bundle install
```

The only runtime dependency is the `ffi` gem.

## Usage

### Key encapsulation (ML-KEM)

```ruby
require "liboqs"

kem = LibOQS::KEM.new("ML-KEM-768")
public_key, secret_key = kem.generate_keypair

ciphertext, shared_secret = kem.encapsulate(public_key)
kem.decapsulate(ciphertext, secret_key) == shared_secret # => true
```

### Signatures (ML-DSA)

```ruby
sig = LibOQS::Signature.new("ML-DSA-65")
public_key, secret_key = sig.generate_keypair

signature = sig.sign("message", secret_key)
sig.verify("message", signature, public_key) # => true
sig.verify("tampered", signature, public_key) # => false
```

### Listing algorithms

```ruby
LibOQS::KEM.enabled_algorithms       # => ["ML-KEM-512", "ML-KEM-768", ...]
LibOQS::Signature.enabled_algorithms # => ["ML-DSA-44", "ML-DSA-65", ...]
```

Runnable versions of these examples are in `examples/`.

## Development

```sh
bundle install
bundle exec rake test
```

## Security note

liboqs itself is a research/prototyping library. For production use,
prefer implementations that ship with platforms (OpenSSL 3.5, language
standard libraries) where available. Secret keys returned by this gem
are ordinary Ruby strings; handle them accordingly.

## License

MIT. liboqs is also MIT-licensed (see the liboqs project).
