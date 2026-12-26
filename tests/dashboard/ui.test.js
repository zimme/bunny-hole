import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const html = await readFile(new URL('../../dashboard/index.html', import.meta.url), 'utf8');
const app = await readFile(new URL('../../dashboard/app.js', import.meta.url), 'utf8');

test('dashboard serves external assets and renders untrusted values as text', () => {
  assert.match(html, /src="\/dashboard\/app\.js" type="module"/);
  assert.doesNotMatch(html, /<script\s*>/i);
  assert.doesNotMatch(app, /\.innerHTML\s*=/);
  assert.match(app, /n\.textContent = value/);
});

test('grant form defaults to exact, temporary, loopback-only confirmed access', () => {
  assert.match(html, /id="grant-protocol"><option value="http">HTTP hostname<\/option><option value="tcp">TCP port range<\/option><option value="udp">UDP port range<\/option>/);
  assert.match(html, /<option value="confirm" selected>Confirm each route request<\/option>/);
  assert.match(html, /<option value="86400" selected>1 day<\/option>/);
  assert.match(html, /<option value="3600" selected>1 hour<\/option>/);
  assert.match(html, /id="grant-quota" type="number" min="1" max="64" value="1"/);
  assert.doesNotMatch(html, /id="grant-(?:private|persistent)"[^>]*checked/);
  assert.match(html, /id="grant-review" aria-live="polite"/);
});

test('reservation copy reflects connected route state without claiming dispatch is absent', () => {
  assert.match(html, /Route reservations/);
  assert.doesNotMatch(html, /Connector dispatch is not enabled yet/);
  assert.match(html, /Saved bindings and their status do not confirm a live tunnel/);
  assert.match(app, /item\.state/);
});

test('typed dashboard controls match the actual HTML elements', async () => {
  const declarations = await readFile(new URL('../../dashboard/types.d.ts', import.meta.url), 'utf8');
  const controls = [...declarations.matchAll(/"([^"]+)": HTMLElementTagNameMap\["(\w+)"\]/g)];
  assert.ok(controls.length > 0);
  for (const [, id, tag] of controls) {
    assert.match(html, new RegExp('<' + tag + '\\b[^>]*\\bid="' + id + '"'), id);
  }
});

test('onboarding includes copy buttons, concepts guide, and signature hint', () => {
  assert.match(html, /command="--copy"\s+commandfor="registration-challenge"/);
  assert.match(html, /command="--copy"\s+commandfor="owner-cmd"/);
  assert.match(html, /id="concepts-guide"/);
  assert.match(html, /id="signature-status"[^>]*aria-live="polite"/);
  assert.match(html, /aria-describedby="signature-status"/);
  assert.match(app, /signatureInput\.value\.replace\(\/\\s\+\/g,\s*""\)/);
});
