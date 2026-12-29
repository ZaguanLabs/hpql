import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const mod = require('./index.cjs');

export const Database = mod.Database;
export const PreparedStatement = mod.PreparedStatement;
export const PreparedSql = mod.PreparedSql;
export const Transaction = mod.Transaction;
export const BulkLoader = mod.BulkLoader;
export const TraversePlan = mod.TraversePlan;
export const HpqlError = mod.HpqlError;
export const importSqlite = mod.importSqlite;
export const importSqliteNative = mod.importSqliteNative;
export const importSqliteNativeAsync = mod.importSqliteNativeAsync;

export default mod;
