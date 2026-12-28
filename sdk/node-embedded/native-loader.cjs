'use strict';

const { existsSync } = require('node:fs');
const { join } = require('node:path');

function detectPlatformTriple() {
  const { platform, arch } = process;
  if (platform === 'darwin' && arch === 'arm64') return 'darwin-arm64';
  if (platform === 'darwin' && arch === 'x64') return 'darwin-x64';
  if (platform === 'linux' && arch === 'x64') return 'linux-x64-gnu';
  if (platform === 'linux' && arch === 'arm64') return 'linux-arm64-gnu';
  if (platform === 'win32' && arch === 'x64') return 'win32-x64-msvc';
  if (platform === 'win32' && arch === 'arm64') return 'win32-arm64-msvc';
  throw new Error(`Unsupported platform for @hpql/embedded: ${platform}-${arch}`);
}

function loadNativeBinding() {
  const triple = detectPlatformTriple();
  const localCandidates = [
    join(__dirname, `hpql-embedded.${triple}.node`),
    join(__dirname, 'hpql-embedded.node'),
  ];
  for (const candidate of localCandidates) {
    if (existsSync(candidate)) {
      return require(candidate);
    }
  }
  const pkgName = `@hpql/embedded-${triple}`;
  try {
    return require(pkgName);
  } catch (err) {
    throw new Error(
      `Failed to load native addon for @hpql/embedded (${triple}). ` +
        `Tried local .node binaries and optional dependency ${pkgName}: ${err.message}`
    );
  }
}

module.exports = loadNativeBinding();
