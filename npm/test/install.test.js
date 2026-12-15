'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const {selectPlatform, verify} = require('../scripts/install');
const {spawnSync} = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
test('selects only Linux amd64', () => { assert.equal(selectPlatform('linux','x64'),'bunny-hole-linux-amd64'); for (const [p,a] of [['darwin','x64'],['linux','arm64'],['win32','x64']]) assert.throws(()=>selectPlatform(p,a), /Unsupported/); });
test('rejects checksum mismatch', () => { const data=Buffer.from('fixture pinned binary'); const sum=crypto.createHash('sha256').update(data).digest('hex'); assert.doesNotThrow(()=>verify(data,sum)); assert.throws(()=>verify(data,'0'.repeat(64)), /checksum mismatch/); });
test('evaluation releases require explicit opt-in', () => {
  const {checkRelease} = require('../scripts/install');
  checkRelease('1.0.0');
  const candidate = '1.0.0-rc.11';
  checkRelease(candidate, '1');
  assert.throws(() => checkRelease(candidate));
  assert.throws(() => checkRelease('1.0.1'));
});

test('packed client matches the release manifest and contains only distribution files', () => {
  const manifest = require('../manifest.json');
  assert.equal(manifest.version, require('../package.json').version);
  assert.equal(manifest.filename, selectPlatform('linux', 'x64'));
  assert.match(manifest.sha256, /^[0-9a-f]{64}$/);
  const pack = spawnSync('npm', ['pack', '--offline', '--ignore-scripts', '--dry-run', '--json'], {
    cwd: path.join(__dirname, '..'), encoding: 'utf8',
  });
  assert.equal(pack.status, 0, pack.stderr);
  const [artifact] = JSON.parse(pack.stdout);
  assert.equal(artifact.version, manifest.version);
  assert.deepEqual(artifact.files.map(file => file.path).sort(), [
    'README.md', 'bin/bunny-hole.js', 'index.js', 'manifest.json', 'package.json', 'scripts/install.js',
  ]);
});

test('isolated offline fixture verifies handoff, cleanup and tamper rejection', async t => {
  const dir = fs.mkdtempSync(path.join(require('node:os').tmpdir(),'bunny-npm-'));
  t.after(() => fs.rmSync(dir,{recursive:true,force:true}));
  for (const file of ['scripts','bin','package.json','index.js']) {
    fs.cpSync(path.join(__dirname,'..',file),path.join(dir,file),{recursive:true});
  }
  const id = 'req_' + 'a'.repeat(32);
  const bytes = Buffer.from('#!/bin/sh\ncase "$1" in\n' +
    'stop) echo "$2" >> "' + dir + '/stops"; echo "$2 https://api.example.test Released";;\n' +
    'http) if [ "$2" = 3000 ]; then echo "' + id + ' serving api.example.test"; else echo "' + id + ' https://api.example.test Awaiting"; fi;;\n' +
    '*) printf "%s" "$*";;\nesac\n');
  const asset = path.join(dir,'fixture');
  fs.writeFileSync(asset,bytes);
  const manifest = {...require('../manifest.json'), sha256:crypto.createHash('sha256').update(bytes).digest('hex')};
  fs.writeFileSync(path.join(dir,'manifest.json'),JSON.stringify(manifest));
  const preload = path.join(dir,'platform.cjs');
  fs.writeFileSync(preload, "Object.defineProperty(process,'platform',{value:'linux'});Object.defineProperty(process,'arch',{value:'x64'});");
  const invoke = (...args) => spawnSync(process.execPath,['--require',preload,...args], {
    cwd:dir, encoding:'utf8', env:{BUNNY_HOLE_ALLOW_RC:'1',BUNNY_HOLE_BINARY_FILE:asset},
  });
  assert.equal(invoke('scripts/install.js').status,0);
  assert.equal(invoke('bin/bunny-hole.js','status').stdout,'status');
  const library = invoke('-e',"(async()=>{const {tunnel}=require('.');const t=await tunnel(3000,{name:'api'}); console.log(t.url);await Promise.all([t.close(),t.abort()]);await require('node:assert').rejects(tunnel(3001),/awaiting/);})()");
  assert.equal(library.status,0,library.stderr);
  assert.equal(library.stdout.trim(),'https://api.example.test');
  assert.equal(fs.readFileSync(path.join(dir,'stops'),'utf8'),id+'\n'+id+'\n');
  fs.appendFileSync(path.join(dir,'vendor',manifest.filename),'#changed');
  assert.notEqual(invoke('bin/bunny-hole.js','status').status,0);
});
