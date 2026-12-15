import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile, readdir } from 'node:fs/promises';
import { parse } from 'yaml';

const root = new URL('../../', import.meta.url);

for (const directory of ['.github/workflows/', 'templates/bunny-deployment/.github/workflows/']) {
  for (const file of await readdir(new URL(directory, root))) {
    if (!/\.ya?ml$/.test(file)) continue;
    const path = directory + file;
    test(path + ' has valid YAML and pinned actions', async () => {
      const source = await readFile(new URL(path, root), 'utf8');
      const workflow = parse(source);
      assert.ok(workflow.on && workflow.jobs);
      assert.ok(!Object.hasOwn(workflow.on, 'pull_request_target'));
      for (const job of Object.values(workflow.jobs)) {
        for (const step of [job, ...(job.steps ?? [])]) {
          if (step.uses?.startsWith('devcontainers/ci@')) {
            assert.equal(step.env?.TMPDIR, '${{ github.workspace }}/.devcontainer/.tmp');
          }
          if (step.uses) assert.match(step.uses, /^(?:\.\/\S+|[\w./-]+@[0-9a-f]{40})$/);
        }
      }
      if (file === 'ci.yml') {
        const steps = workflow.jobs['production-image'].steps;
        const build = steps.findIndex((step) => step.run?.includes('sh scripts/check-image.sh'));
        const save = steps.findIndex((step) => step.run?.includes('sh scripts/prepare-release-inputs.sh'));
        const upload = steps.findIndex((step) => step.uses?.startsWith('actions/upload-artifact@'));
        assert.ok(build >= 0 && build < save && save < upload);
        for (const step of [steps[save], steps[upload]]) {
          assert.equal(step.if, "github.event_name == 'push' && github.ref == 'refs/heads/main'");
        }
        assert.equal(steps[upload].with['retention-days'], 30);
      }
      if (file === 'release.yml') {
        assert.deepEqual(Object.keys(workflow.on), ['push']);
        assert.deepEqual(Object.keys(workflow.on.push), ['tags']);
        assert.deepEqual(Object.keys(workflow.jobs), ['prepare', 'release']);
        const prepare = workflow.jobs.prepare;
        assert.deepEqual(prepare.permissions, { actions: 'read', contents: 'read' });
        assert.ok(prepare.steps.some((step) => step.run?.includes('python3 scripts/fetch-release-inputs.py')));
        assert.ok(prepare.steps.some((step) => step.run?.includes('GITHUB_STEP_SUMMARY')));
        const job = workflow.jobs.release;
        assert.equal(job.environment, 'Release');
        assert.equal(job.needs, 'prepare');
        const index = (text) => {
          const i = job.steps.findIndex((step) => step.run?.includes(text));
          assert.ok(i >= 0, text);
          return i;
        };
        assert.ok(index('git merge-base --is-ancestor HEAD origin/main') < index('sh scripts/check-release.sh'));
        assert.ok(index('sh scripts/check-release.sh') < index('docker push'));
        assert.ok(index('python3 scripts/fetch-release-inputs.py') < index('docker load'));
        assert.ok(index('docker load') < index('docker push'));
        assert.ok(job.steps.every((step) => !step.run?.includes('sh scripts/check-image.sh')));
        assert.ok(index('docker push') < index('gh release create'));
      }
      if (file === 'deploy-bunny.yml') {
        assert.deepEqual(Object.keys(workflow.on), ['workflow_dispatch']);
        assert.equal(workflow.jobs.deploy.environment, 'Bunny');
        assert.match(workflow.jobs.deploy.if, /github\.ref_type == 'branch' && github\.ref_name == github\.event\.repository\.default_branch/);
      }
    });
  }
}
