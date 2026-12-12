# frozen_string_literal: true

require_relative "helper"

class ReleaseMetadataTest < Test::Unit::TestCase
  ROOT = File.expand_path("..", __dir__)

  def test_gemspec_metadata_and_single_runtime_dependency
    spec = Dir.chdir(ROOT) { Gem::Specification.load("fluent-plugin-paymos.gemspec") }
    assert_not_nil spec

    assert_equal "fluent-plugin-paymos", spec.name
    assert_equal "1.0.0", spec.version.to_s
    assert_equal Fluent::Plugin::Paymos::VERSION, spec.version.to_s
    assert_equal ["Paymos Labs"], spec.authors
    assert_equal ["alex@paymos.io"], spec.email
    assert_equal "https://paymos.io/docs/webhooks", spec.homepage
    assert_equal "MIT", spec.license

    assert_equal "https://paymos.io/docs/webhooks", spec.metadata["homepage_uri"]
    assert_equal "https://github.com/Paymos-labs/fluent-plugin-paymos", spec.metadata["source_code_uri"]
    assert_equal "https://paymos.io/docs/webhooks", spec.metadata["documentation_uri"]
    assert_equal "https://github.com/Paymos-labs/fluent-plugin-paymos/releases", spec.metadata["changelog_uri"]
    assert_equal "https://github.com/Paymos-labs/fluent-plugin-paymos/issues", spec.metadata["bug_tracker_uri"]
    assert_equal "true", spec.metadata["rubygems_mfa_required"]

    # Strictly ONE runtime dependency: fluentd >= 1.19.0, < 2 and Ruby >= 3.2.0
    assert_equal [">= 3.2.0"], spec.required_ruby_version.as_list
    assert_equal 1, spec.runtime_dependencies.length
    dep = spec.runtime_dependencies.first
    assert_equal "fluentd", dep.name
    assert_equal [">= 1.19.0", "< 2"], dep.requirement.as_list

    assert_include spec.files, "lib/fluent/plugin/in_paymos_webhook.rb"
    assert_include spec.files, "README.md"
    assert_include spec.files, "LICENSE"
    assert_include spec.files, "SECURITY.md"
    assert_include spec.files, "CHANGELOG.md"

    # Gemspec loads identical file list regardless of caller working directory (Dir.chdir(__dir__))
    gemspec_path = File.join(ROOT, "fluent-plugin-paymos.gemspec")
    other_cwd_spec = Dir.chdir(File.dirname(ROOT)) { Gem::Specification.load(gemspec_path) }
    assert_equal spec.files, other_cwd_spec.files
  end
end
