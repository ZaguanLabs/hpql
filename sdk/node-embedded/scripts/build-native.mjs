#!/usr/bin/env node
import { copyFileSync, existsSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const release = process.argv.includes('--release');

const cargoArgs = ['build'];
if (release) cargoArgs.push('--release');
execFileSync('cargo', cargoArgs, { cwd: root, stdio: 'inherit' });

const profile = release ? 'release' : 'debug';
const targetDir = join(root, 'target', profile);
const libName =
  process.platform === 'darwin'
    ? 'libhpql_node_embedded.dylib'
    : process.platform === 'win32'
      ? 'hpql_node_embedded.dll'
      : 'libhpql_node_embedded.so';

const triple =
  process.platform === 'darwin' && process.arch === 'arm64'
    ? 'darwin-arm64'
    : process.platform === 'darwin' && process.arch === 'x64'
      ? 'darwin-x64'
      : process.platform === 'linux' && process.arch === 'x64'
        ? 'linux-x64-gnu'
        : process.platform === 'linux' && process.arch === 'arm64'
          ? 'linux-arm64-gnu'
          : process.platform === 'win32' && process.arch === 'x64'
            ? 'win32-x64-msvc'
            : process.platform === 'win32' && process.arch === 'arm64'
              ? 'win32-arm64-msvc'
              : `${process.platform}-${process.arch}`;

const src = join(targetDir, libName);
if (!existsSync(src)) {
  throw new Error(`Expected built cdylib at ${src}`);
}
const dst = join(root, `hpql-embedded.${triple}.node`);
copyFileSync(src, dst);
console.log(`Built ${dst}`);
