# frozen_string_literal: true

require_relative "lib/fluent/plugin/paymos/version"

Gem::Specification.new do |spec|
  spec.name = "fluent-plugin-paymos"
  spec.version = Fluent::Plugin::Paymos::VERSION
  spec.authors = ["Paymos Labs"]
  spec.email = ["alex@paymos.io"]

  spec.summary = "Fluentd v1 input plugin for verified Paymos payment, withdrawal, and payment channel webhooks"
  spec.description = "Receives, verifies (HMAC-SHA256 with dual-v1 secret rotation and replay protection), " \
                     "deduplicates, and emits structured Paymos webhook events into Fluentd pipelines."
  spec.homepage = "https://paymos.io/docs/webhooks"
  spec.license = "MIT"
  spec.required_ruby_version = ">= 3.2.0"

  spec.files = Dir.chdir(__dir__) do
    Dir["lib/**/*.rb", "README.md", "CHANGELOG.md", "LICENSE", "SECURITY.md"].sort
  end
  spec.require_paths = ["lib"]

  spec.add_runtime_dependency "fluentd", ">= 1.19.0", "< 2"

  spec.metadata = {
    "homepage_uri" => "https://paymos.io/docs/webhooks",
    "source_code_uri" => "https://github.com/Paymos-labs/fluent-plugin-paymos",
    "documentation_uri" => "https://paymos.io/docs/webhooks",
    "changelog_uri" => "https://github.com/Paymos-labs/fluent-plugin-paymos/releases",
    "bug_tracker_uri" => "https://github.com/Paymos-labs/fluent-plugin-paymos/issues",
    "rubygems_mfa_required" => "true"
  }
end
