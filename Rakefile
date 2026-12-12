# frozen_string_literal: true

require "rake/testtask"

Rake::TestTask.new(:test) do |task|
  task.libs.push("lib", "test")
  task.test_files = FileList["test/**/test_*.rb"]
  task.verbose = true
  task.warning = true
end

task default: :test
