#!/usr/bin/env node
'use strict';

// EgoHub key management CLI (talks to Supabase directly using license-server/.env).
//
// Usage:
//   node keys.js create [count] [days] [note]   (days: 0 = lifetime, default 30)
//   node keys.js list
//   node keys.js reset <key>                    (unbind device / HWID)
//   node keys.js revoke <key>
//   node keys.js activate <key>
//   node keys.js extend <key> <days>
//   node keys.js delete <key>

const { loadEnv, getConfig, supabaseConfigError, DEFAULT_ENV_PATH } = require('./lib/config');
const { SupabaseStore } = require('./lib/store');
const { normalizeKey } = require('./lib/keys');
const {
  createLicenses,
  computeStats,
  withEffectiveStatus,
  resetHwid,
  setStatus,
  extendLicense,
  deleteLicense,
  parseCreateOptions,
} = require('./lib/licenses');

loadEnv(DEFAULT_ENV_PATH);
const config = getConfig(process.env);

function requireConfig() {
  const error = supabaseConfigError(config);
  if (error) {
    console.error(`Error: ${error}`);
    process.exit(1);
  }
}

function makeStore() {
  requireConfig();
  return new SupabaseStore({ url: config.supabaseUrl, serviceKey: config.serviceKey, table: config.table });
}

function printUsage() {
  console.log('Usage: node keys.js <command> [args]');
  console.log('');
  console.log('Commands:');
  console.log('  create [count] [days] [note]   Generate keys (days 0 = lifetime, default 30)');
  console.log('  list                           List all keys');
  console.log('  reset <key>                    Unbind the device (HWID) from a key');
  console.log('  revoke <key>                   Revoke a key');
  console.log('  activate <key>                 Re-activate a key');
  console.log('  extend <key> <days>            Add days to a key expiry');
  console.log('  delete <key>                   Permanently delete a key');
}

async function listKeys(store) {
  const rows = await store.listKeys();
  if (!rows.length) {
    console.log('No keys found.');
    return;
  }
  const stats = computeStats(rows);
  console.log(
    `${stats.total} key(s): ${stats.active} active, ${stats.revoked} revoked, ${stats.expired} expired, ${stats.bound} bound`,
  );
  rows.forEach((row, i) => {
    const status = withEffectiveStatus(row).effective_status;
    const expires = row.expires_at || 'lifetime';
    const device = row.hwid ? `${row.hwid.slice(0, 12)}…` : 'unbound';
    console.log(
      `  ${String(i + 1).padStart(2, ' ')}. ${row.key} | ${status} | ${device} | expires: ${expires} | note: ${row.note || '-'}`,
    );
  });
}

async function main() {
  const [command, ...args] = process.argv.slice(2);
  if (!command || command === 'help' || command === '--help' || command === '-h') {
    printUsage();
    process.exit(command ? 0 : 1);
  }

  const store = makeStore();

  switch (command) {
    case 'create': {
      const options = parseCreateOptions({ count: args[0], days: args[1], note: args.slice(2).join(' ') });
      if (options.error) {
        console.error(`Error: ${options.error}`);
        process.exit(1);
      }
      const rows = await createLicenses(store, options);
      console.log(`Created ${rows.length} key(s):`);
      for (const row of rows) {
        const expiry = row.expires_at ? `expires ${row.expires_at.slice(0, 10)}` : 'never expires';
        console.log(`  ${row.key}  (${expiry})`);
      }
      break;
    }
    case 'list': {
      await listKeys(store);
      break;
    }
    case 'reset': {
      if (!args[0]) return printUsage();
      const result = await resetHwid(store, args[0]);
      if (result.error) throw new Error(result.error);
      console.log(`HWID reset for ${normalizeKey(args[0])}`);
      break;
    }
    case 'revoke':
    case 'activate': {
      if (!args[0]) return printUsage();
      const result = await setStatus(store, args[0], command === 'revoke' ? 'revoked' : 'active');
      if (result.error) throw new Error(result.error);
      console.log(`Key ${normalizeKey(args[0])} ${command === 'revoke' ? 'revoked' : 'activated'}`);
      break;
    }
    case 'extend': {
      if (!args[0] || !args[1]) return printUsage();
      const result = await extendLicense(store, args[0], args[1]);
      if (result.error) throw new Error(result.error);
      console.log(`Key ${normalizeKey(args[0])} now expires ${result.row.expires_at}`);
      break;
    }
    case 'delete': {
      if (!args[0]) return printUsage();
      const result = await deleteLicense(store, args[0]);
      if (result.error) throw new Error(result.error);
      console.log(`Key ${normalizeKey(args[0])} deleted`);
      break;
    }
    default:
      console.error(`Unknown command: ${command}`);
      printUsage();
      process.exit(1);
  }
}

main().catch((err) => {
  console.error(`Error: ${err && err.message ? err.message : err}`);
  process.exit(1);
});
