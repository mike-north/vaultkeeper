# The native release workflow must not attach a platform that did not pass its smoke test.
require 'minitest/autorun'
require 'yaml'

class NativeBinariesWorkflowTest < Minitest::Test
  def setup
    @workflow = YAML.load_file(File.expand_path('../.github/workflows/native-binaries.yml', __dir__))
    @jobs = @workflow.fetch('jobs')
  end

  def test_pr_matrix_has_all_six_native_targets
    build = @jobs.fetch('build')
    targets = build.fetch('strategy').fetch('matrix').fetch('include')
    assert_equal %w[
      aarch64-apple-darwin x86_64-apple-darwin
      x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu
      x86_64-unknown-linux-musl aarch64-unknown-linux-musl
    ].sort, targets.map { |target| target.fetch('target') }.sort
    assert_equal 6, targets.map { |target| target.fetch('artifact') }.uniq.length
    assert targets.all? { |target| target.fetch('runner').start_with?('macos-', 'ubuntu-') }
  end

  def test_packaged_artifact_is_smoked_before_upload
    steps = @jobs.fetch('build').fetch('steps')
    smoke = steps.index { |step| step['name'] == 'Smoke test packaged binary' }
    upload = steps.index { |step| step['uses']&.start_with?('actions/upload-artifact@') }
    refute_nil smoke
    refute_nil upload
    assert_operator smoke, :<, upload
    assert_includes steps[smoke].fetch('run'), '--version'
    assert_includes steps[smoke].fetch('run'), 'doctor'
    refute steps[smoke].key?('continue-on-error')
    refute steps[upload].key?('if')
    refute @jobs.fetch('build').key?('continue-on-error')
  end

  def test_publication_waits_for_the_entire_matrix_and_attestation
    publish = @jobs.fetch('publish')
    assert_includes Array(publish.fetch('needs')), 'build'
    steps = publish.fetch('steps')
    checkout = steps.index { |step| step['uses']&.start_with?('actions/checkout@') }
    download = steps.index { |step| step['uses']&.start_with?('actions/download-artifact@') }
    refute_nil checkout
    refute_nil download
    assert_operator checkout, :<, download
    verify = steps.index { |step| step['name'] == 'Verify release and tag' }
    attest = steps.index { |step| step['uses']&.start_with?('actions/attest-build-provenance@') }
    attach = steps.index { |step| step['name'] == 'Attach release artifacts' }
    refute_nil verify
    refute_nil attest
    refute_nil attach
    assert_operator verify, :<, attest
    assert_operator attest, :<, attach
    refute steps[verify].key?('continue-on-error')
    refute steps[attach].key?('continue-on-error')
    refute steps[attest].key?('continue-on-error')
    subjects = steps[attest].fetch('with').fetch('subject-path').lines.map(&:strip)
    assert_includes subjects, 'artifacts/vaultkeeper-*.tar.gz'
    assert_includes subjects, 'artifacts/SHA256SUMS'
    refute_match(/always\(\)/, publish.fetch('if'))
  end

  def test_release_checkout_and_attestation_event_identify_the_same_tag_commit
    source_steps = @jobs.fetch('source').fetch('steps')
    release_checkout = source_steps.find { |step| step['if'] == "github.event_name == 'release'" }
    assert_equal '${{ github.event.release.tag_name }}', release_checkout.fetch('with').fetch('ref')
    verify = source_steps.find { |step| step['name'] == 'Record and verify source' }.fetch('run')
    assert_includes verify, '"$commit" != "$GITHUB_SHA"'
    assert_includes verify, '"$GITHUB_REF" != "refs/tags/$TAG"'
    steps = @jobs.fetch('publish').fetch('steps')
    verify_release = steps.find { |step| step['name'] == 'Verify release and tag' }
    refute_nil verify_release
    assert_includes verify_release.fetch('run'), 'refs/tags/$TAG^{commit}'
    assert_includes verify_release.fetch('run'), 'gh release view "$TAG" --json isDraft --jq .isDraft'
    attach = steps.find { |step| step['name'] == 'Attach release artifacts' }
    refute_includes attach.fetch('run'), '--clobber'
  end

  def test_dispatch_is_dry_by_default
    triggers = @workflow.fetch(true)
    assert_equal true, triggers.fetch('workflow_dispatch').fetch('inputs').fetch('dry-run').fetch('default')
    assert triggers.key?('pull_request')
    assert_includes triggers.fetch('pull_request').fetch('paths'), '.cargo/**'
    assert triggers.key?('release')
    refute_match(/pull_request/, @jobs.fetch('publish').fetch('if'))
  end
end
