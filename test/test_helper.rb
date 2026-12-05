# frozen_string_literal: true

$LOAD_PATH.unshift File.expand_path("../lib", __dir__)

require "minitest/autorun"

begin
  require "liboqs"
rescue LoadError => e
  warn "liboqs shared library not available, skipping all tests: #{e.message}"
  exit 0
end
