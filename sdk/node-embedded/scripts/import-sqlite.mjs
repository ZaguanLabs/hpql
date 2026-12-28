#!/usr/bin/env node
import { importSqlite } from '../index.mjs';

const args = process.argv.slice(2);
const noCompact = args.includes('--no-compact');
const positional = args.filter((a) => !a.startsWith('--'));

if (positional.length < 2) {
  console.error('Usage: node scripts/import-sqlite.mjs <source.sqlite> <dest.hpqldb> [--no-compact]');
  process.exit(1);
}

const [srcPath, dstPath] = positional;
const stats = importSqlite(srcPath, dstPath, { compact: !noCompact });
console.log(
  `Imported ${stats.rows} rows across ${stats.tables} tables, ${stats.indexes} indexes, ${stats.triggers} triggers in ${stats.durationMs.toFixed(1)} ms -> ${dstPath}`
);
