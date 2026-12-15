'use strict';
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const manifest = require('../manifest.json');
const limit = 64 * 1024 * 1024;
const destination = path.join(__dirname, '..', 'vendor', manifest.filename);

function selectPlatform(platform = process.platform, arch = process.arch) {
  if (platform !== 'linux' || arch !== 'x64') throw new Error('Unsupported Bunny Hole platform. Requires Linux x64.');
  return 'bunny-hole-linux-amd64';
}

function verify(data, expected) {
  const actual = crypto.createHash('sha256').update(data).digest('hex');
  if (!/^[a-f0-9]{64}$/.test(expected) || actual !== expected) throw new Error('Bunny Hole binary checksum mismatch');
}

function checkRelease(version, allow) {
  if (!/^\d+\.\d+\.0(?:-rc\.\d+)?$/.test(version)) throw new Error('Invalid release');
  if (version.includes('-rc.') && allow !== '1') throw new Error('RC install requires BUNNY_HOLE_ALLOW_RC=1');
}

function read(file) {
  const stat = fs.lstatSync(file);
  if (!stat.isFile() || stat.size > limit) throw new Error('Invalid Bunny Hole asset');
  const bytes = fs.readFileSync(file);
  verify(bytes, manifest.sha256);
  return bytes;
}

function executable() {
  if (selectPlatform() !== manifest.filename || require('../package.json').version !== manifest.version) {
    throw new Error('Bunny Hole release mismatch');
  }
  read(destination);
  return destination;
}

async function download() {
  const url = 'https://github.com/zimme/bunny-hole/releases/download/' + manifest.version + '/' + manifest.filename;
  const response = await fetch(url, { signal: AbortSignal.timeout(60000) });
  if (!response.ok || !response.url.startsWith('https://')) throw new Error('Release unavailable');
  const chunks = [];
  let size = 0;
  for await (const chunk of response.body) {
    size += chunk.length;
    if (size > limit) throw new Error('Release asset too large');
    chunks.push(chunk);
  }
  const bytes = Buffer.concat(chunks);
  verify(bytes, manifest.sha256);
  return bytes;
}

async function install() {
  selectPlatform();
  checkRelease(manifest.version, process.env.BUNNY_HOLE_ALLOW_RC);
  if (fs.existsSync(destination)) return executable();
  const file = process.env.BUNNY_HOLE_BINARY_FILE;
  const bytes = file ? read(file) : await download();
  fs.mkdirSync(path.dirname(destination), { recursive: true });
  fs.writeFileSync(destination, bytes, { mode: 0o755, flag: 'wx' });
  return executable();
}

if (require.main === module) install().catch(error => {
  console.error(error.code ? 'Bunny Hole installation failed' : error.message);
  process.exitCode = 1;
});
module.exports = { selectPlatform, verify, checkRelease, executable };
