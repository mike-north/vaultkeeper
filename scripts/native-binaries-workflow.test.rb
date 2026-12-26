# The native release workflow must not attach a platform that did not pass its smoke test.
require 'minitest/autorun'
require 'open3'
require 'tmpdir'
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
    assert_includes publish.fetch('if'), "needs.build.result == 'success'"
    assert_includes publish.fetch('if'), 'inputs.dry-run == false'
  end

  # Changesets tags releases as <package>@<version>, and the native CLI shares the WASM version.
  def test_tag_step_accepts_only_wasm_release_tags
    %w[@vaultkeeper/wasm@0.7.0 @vaultkeeper/wasm@1.0.0-rc.1].each do |tag|
      status, output = run_source_step('Validate tag', 'EVENT' => 'push', 'TAG' => tag)
      assert status.success?, tag
      assert_equal "tag=#{tag}\n", output
    end
    [
      '', 'vaultkeeper-cli-v0.7.0', 'vaultkeeper@0.10.1', '@vaultkeeper/cli@0.4.1',
      '@vaultkeeper/wasm@0.7', '@vaultkeeper/wasm@latest', "@vaultkeeper/wasm@0.7.0\nx=y",
      'refs/tags/@vaultkeeper/wasm@0.7.0'
    ].each do |tag|
      status, output = run_source_step('Validate tag', 'EVENT' => 'push', 'TAG' => tag)
      refute status.success?, tag.inspect
      assert_empty output
    end
  end

  def test_pull_request_needs_no_tag
    status, output = run_source_step('Validate tag', 'EVENT' => 'pull_request', 'TAG' => '')
    assert status.success?
    assert_empty output
  end

  def test_publication_requires_the_event_commit_to_be_the_tag_commit
    head, = Open3.capture2('git', 'rev-parse', 'HEAD', chdir: __dir__)
    head = head.strip
    tag = '@vaultkeeper/wasm@0.7.0'
    release = {
      'EVENT' => 'push', 'DRY_RUN' => 'false', 'TAG' => tag,
      'GITHUB_SHA' => head, 'GITHUB_REF' => 'refs/heads/main'
    }
    manual = release.merge('EVENT' => 'workflow_dispatch', 'GITHUB_REF' => "refs/tags/#{tag}")
    other = { 'GITHUB_SHA' => '0' * 40 }
    accepted = [
      release, manual,
      manual.merge(other).merge('DRY_RUN' => 'true', 'GITHUB_REF' => 'refs/heads/main')
    ]
    accepted.each do |env|
      status, output = run_source_step('Record and verify source', env)
      assert status.success?, env.inspect
      assert_equal "commit=#{head}\n", output
    end
    rejected = [
      release.merge(other), manual.merge(other), manual.merge('GITHUB_REF' => 'refs/heads/main')
    ]
    rejected.each do |env|
      status, output = run_source_step('Record and verify source', env)
      refute status.success?, env.inspect
      assert_empty output
    end
  end

  def test_smoke_test_requires_the_released_version
    smoke = @jobs.fetch('build').fetch('steps').find { |step| step['name'] == 'Smoke test packaged binary' }
    assert_equal '${{ needs.source.outputs.tag }}', smoke.fetch('env').fetch('TAG')
    script = smoke.fetch('run').gsub('${{ matrix.artifact }}', 'archive')
    { '' => true, '@vaultkeeper/wasm@0.7.0' => true, '@vaultkeeper/wasm@0.7.1' => false }.each do |tag, passes|
      Dir.mktmpdir do |dir|
        File.write(File.join(dir, 'vaultkeeper'), "#!/bin/sh\necho 'vaultkeeper 0.7.0'\n")
        File.chmod(0o755, File.join(dir, 'vaultkeeper'))
        assert system('tar', '-czf', 'archive.tar.gz', 'vaultkeeper', chdir: dir)
        status, = run_script(script, { 'TAG' => tag, 'RUNNER_TEMP' => dir }, dir)
        assert_equal passes, status.success?, tag.inspect
      end
    end
  end

  def test_checkouts_and_release_steps_identify_the_same_tag
    checkout = @jobs.fetch('source').fetch('steps').find { |step| step['if'] == "github.event_name != 'pull_request'" }
    assert_equal 'refs/tags/${{ steps.tag.outputs.tag }}', checkout.fetch('with').fetch('ref')
    steps = @jobs.fetch('publish').fetch('steps')
    assert_equal 'refs/tags/${{ needs.source.outputs.tag }}', steps.first.fetch('with').fetch('ref')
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
    assert_includes @jobs.fetch('publish').fetch('if'), "github.event_name != 'pull_request'"
  end

  # GITHUB_TOKEN releases emit no workflow events, so the Release workflow must call this one.
  def test_release_workflow_calls_this_workflow
    triggers = @workflow.fetch(true)
    assert triggers.key?('workflow_call')
    refute triggers.key?('release')
    refute triggers.key?('push')
    assert_equal %w[dry-run tag], triggers.fetch('workflow_call').fetch('inputs').keys.sort
  end

  # A Release run also holds the vaultkeeper-binary artifact used by its own test job.
  def test_only_native_archives_are_downloaded_for_publication
    upload = @jobs.fetch('build').fetch('steps').find { |step| step['uses']&.start_with?('actions/upload-artifact@') }
    download = @jobs.fetch('publish').fetch('steps').find { |step| step['uses']&.start_with?('actions/download-artifact@') }
    pattern = download.fetch('with').fetch('pattern')
    assert File.fnmatch(pattern, upload.fetch('with').fetch('name'))
    refute File.fnmatch(pattern, 'vaultkeeper-binary')
  end

  private

  # Execute a workflow step's own script the way the runner's bash shell does.
  def run_script(script, env, dir)
    output = File.join(dir, 'github-output')
    File.write(output, '')
    _, _, status = Open3.capture3(
      env.merge('GITHUB_OUTPUT' => output), 'bash', '--noprofile', '--norc', '-eo', 'pipefail', '-c', script,
      chdir: dir
    )
    [status, File.read(output)]
  end

  def run_source_step(name, env)
    script = @jobs.fetch('source').fetch('steps').find { |step| step['name'] == name }.fetch('run')
    root = File.expand_path('..', __dir__)
    Dir.mktmpdir { |dir| run_script("cd \"$REPOSITORY\"\n#{script}", env.merge('REPOSITORY' => root), dir) }
  end
end
