#!/usr/bin/env node
// The `licit` command line, in Node with no dependencies. A port of
// `licit/cli.py`: same commands, options, output, exit codes and files on disk.
//
// Inferred · Node CLI builder (Claude Opus 5.5), 16 Dec 2026.
//
// Handles `login`, `logout` and `mcp` here, and sends every other command as
// one `tools/call` (`name="licit"`) to `POST <url>/mcp`, signed with this
// computer's device key. Runs no other program and reads no other credential.

import fs from 'node:fs';
import os from 'node:os';

import { bridgeMain } from './bridge.mjs';
import {
  CliError,
  DEFAULT_TIMEOUT_S,
  DeviceKey,
  EXIT_DENIED,
  EXIT_INVALID,
  EXIT_OK,
  EXIT_UNAVAILABLE,
  LicitClient,
  MAX_PAIR_RESPONSE_BYTES,
  b64u,
  configPath,
  cpLen,
  httpPost,
  isPrintableChar,
  keyId,
  keyPath,
  licitHome,
  loadClientFromHome,
  validateLicitUrl,
  writePrivateJson,
} from './client.mjs';
import { isMap, pyDumps, strictJson } from './json.mjs';
import { parsePositiveFloat } from './options.mjs';

const MAJOR = Number(process.versions.node.split('.')[0]);
if (MAJOR < 20) {
  process.stderr.write(`{"error":"invalid","message":"licit needs Node 20 or newer (this is ${process.versions.node})."}\n`);
  process.exit(EXIT_INVALID);
}

const DEFAULT_LOGIN_TIMEOUT_S = 300.0;
const DEFAULT_POLL_INTERVAL_S = 2.0;

// Byte for byte the same as CLI_HELP in licit/cli.py.
const CLI_HELP = `Usage: licit [options] <command> [args]

Licit gateway CLI. Outputs compact JSON (or plain help text) on stdout and
\`{"error": ...}\` on stderr.

Local commands:
  login --url URL [--label NAME]   Pair this device with a Licit front
  logout                           Delete this device's key and config
  mcp                              Run the stdio MCP bridge for an agent app

Gateway commands (checked server-side against your grants):
  licit tools                      List granted providers with tool counts
  licit <provider>                 List one provider's commands
  licit search <words>             Search your granted tools
  licit <provider> <resource> <verb> --help
  licit <provider> <resource> <verb> [arg] [--flag val] [--fields a,b] [--max-chars N]
  licit help [topic]               Read built-in Licit guides

Options:
  --url URL                        Override the configured Licit URL
  --timeout SEC                    Request timeout in seconds (default: 25)
  --pretty                         Pretty-print JSON output on stdout
  -h, --help                       Show this help

Exit codes:
  0 ok   2 invalid   3 not signed in   4 denied   5 unavailable
`;

const dumpJson = (obj, pretty) => pyDumps(obj, { pretty }) + '\n';
const monotonic = () => performance.now() / 1000;
const sleep = (s) => new Promise((r) => setTimeout(r, s * 1000));

/** Read `--name VALUE` or `--name=VALUE` at `tokens[idx]`; returns `[value, nextIdx]` or null. */
function takeValue(tokens, idx, name) {
  const tok = tokens[idx];
  if (tok === name) {
    if (idx + 1 >= tokens.length) throw new CliError('invalid', `${name} requires a value.`, EXIT_INVALID);
    return [tokens[idx + 1], idx + 2];
  }
  if (tok.startsWith(`${name}=`)) return [tok.slice(name.length + 1), idx + 1];
  return null;
}

function parseGlobalPrefix(argv) {
  const opts = { pretty: false, url: null, timeout: DEFAULT_TIMEOUT_S, help: false };
  let idx = 0;
  while (idx < argv.length) {
    const tok = argv[idx];
    if (tok === '--') {
      idx += 1;
      break;
    }
    if (tok === '-h' || tok === '--help') {
      opts.help = true;
      idx += 1;
      continue;
    }
    if (tok === '--pretty') {
      opts.pretty = true;
      idx += 1;
      continue;
    }
    let got = takeValue(argv, idx, '--url');
    if (got) {
      [opts.url, idx] = got;
      continue;
    }
    got = takeValue(argv, idx, '--timeout');
    if (got) {
      opts.timeout = parsePositiveFloat(got[0], '--timeout');
      idx = got[1];
      continue;
    }
    if (tok.startsWith('-') && tok !== '--fields' && tok !== '--max-chars' &&
        !tok.startsWith('--fields=') && !tok.startsWith('--max-chars=')) {
      throw new CliError('invalid', `Unknown global option \`${tok}\`.`, EXIT_INVALID);
    }
    break;
  }
  return [opts, argv.slice(idx)];
}

function stripPassthroughPretty(argv, opts) {
  const out = [];
  let afterDash = false;
  for (const tok of argv) {
    if (!afterDash && tok === '--') {
      afterDash = true;
      out.push(tok);
      continue;
    }
    if (!afterDash && tok === '--pretty') {
      opts.pretty = true;
      continue;
    }
    out.push(tok);
  }
  return out;
}

function defaultLabel() {
  let raw = '';
  try {
    raw = os.hostname().trim();
  } catch {
    raw = '';
  }
  const cleaned = [...raw].filter((ch) => isPrintableChar(ch) && !'\r\n\t'.includes(ch)).slice(0, 64).join('');
  return cleaned || 'device';
}

function validateLabel(label) {
  const cleaned = label.trim();
  if (!cleaned || cpLen(cleaned) > 64 || ![...cleaned].every((ch) => isPrintableChar(ch) && !'\r\n\t'.includes(ch))) {
    throw new CliError('invalid', 'Device label must be 1 to 64 printable characters.', EXIT_INVALID, {
      code: 'invalid_label',
    });
  }
  return cleaned;
}

const pairingTimeout = () =>
  new CliError('unavailable', 'Timed out waiting for device approval.', EXIT_UNAVAILABLE, { code: 'pairing_timeout' });

async function handleLogin(argv, opts, { env, stdout, stderr }) {
  let url = opts.url;
  let urlInArgs = false;
  let label = null;
  let loginTimeoutS = DEFAULT_LOGIN_TIMEOUT_S;
  let pollIntervalS = DEFAULT_POLL_INTERVAL_S;
  let pretty = opts.pretty;

  let idx = 0;
  while (idx < argv.length) {
    const tok = argv[idx];
    if (tok === '-h' || tok === '--help') {
      stdout.write('Usage: licit login --url URL [--label NAME] [--timeout SEC] [--poll-interval SEC] [--pretty]\n');
      return EXIT_OK;
    }
    if (tok === '--pretty') {
      pretty = true;
      idx += 1;
      continue;
    }
    let got = takeValue(argv, idx, '--url');
    if (!got && !tok.startsWith('-')) got = [tok, idx + 1]; // `licit login <address>` (Node client only)
    if (got) {
      if (urlInArgs) {
        throw new CliError('invalid', 'Give the address once: `licit login <address>` or `licit login --url <address>`.',
          EXIT_INVALID);
      }
      urlInArgs = true;
      [url, idx] = got;
      continue;
    }
    got = takeValue(argv, idx, '--label');
    if (got) {
      [label, idx] = got;
      continue;
    }
    got = takeValue(argv, idx, '--timeout');
    if (got) {
      loginTimeoutS = parsePositiveFloat(got[0], '--timeout');
      idx = got[1];
      continue;
    }
    got = takeValue(argv, idx, '--poll-interval');
    if (got) {
      pollIntervalS = parsePositiveFloat(got[0], '--poll-interval');
      idx = got[1];
      continue;
    }
    throw new CliError('invalid', `Unknown login option \`${tok}\`.`, EXIT_INVALID);
  }

  if (!url) {
    throw new CliError('invalid', '`--url` is required for `licit login`.', EXIT_INVALID, { code: 'missing_url' });
  }
  const [baseUrl] = validateLicitUrl(url);
  const cleanLabel = validateLabel(label !== null ? label : defaultLabel());

  const home = licitHome(env);
  const keyFile = keyPath(home);
  if (fs.existsSync(keyFile)) {
    throw new CliError('invalid', 'Device already has a key in LICIT_HOME; run `licit logout` first.', EXIT_INVALID, {
      code: 'already_logged_in',
    });
  }

  const key = DeviceKey.generate();
  const expectedId = keyId(key.publicBytes);
  const startBody = Buffer.from(
    pyDumps(new Map([['public_key', b64u(key.publicBytes)], ['label', cleanLabel]]), { sortKeys: true }),
    'ascii',
  );
  const [status, raw] = await httpPost({
    baseUrl,
    urlPath: '/pair/start',
    body: startBody,
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    timeoutS: opts.timeout,
    maxResponseBytes: MAX_PAIR_RESPONSE_BYTES,
  });
  if (status === 429) {
    throw new CliError('unavailable', 'Too many pairing requests; try again later.', EXIT_UNAVAILABLE, {
      code: 'rate_limited',
    });
  }
  if (status === 400) {
    throw new CliError('invalid', 'Pairing request rejected by front.', EXIT_INVALID, { code: 'pair_rejected' });
  }
  if (status !== 200) {
    throw new CliError('unavailable', `Pairing start failed (HTTP ${status}).`, EXIT_UNAVAILABLE, { code: 'pair_failed' });
  }
  let startResp;
  try {
    startResp = strictJson(raw);
  } catch {
    throw new CliError('unavailable', 'Invalid JSON from /pair/start.', EXIT_UNAVAILABLE, { code: 'invalid_response' });
  }
  const code = isMap(startResp) ? startResp.get('code') : undefined;
  if (!isMap(startResp) || startResp.get('device_id') !== expectedId || typeof code !== 'string' || !code.trim()) {
    throw new CliError('unavailable', 'Unexpected response from /pair/start.', EXIT_UNAVAILABLE, {
      code: 'invalid_response',
    });
  }
  const pairCode = code.trim();

  fs.mkdirSync(home, { recursive: true, mode: 0o700 });
  fs.chmodSync(home, 0o700);
  key.save(keyFile);
  writePrivateJson(configPath(home), new Map([['url', baseUrl], ['device_id', expectedId], ['label', cleanLabel]]));

  stderr.write(
    `Pairing code: ${pairCode}\n` +
      `Approve this device on your Licit host with code ${pairCode} (device ${expectedId}).\n` +
      'Waiting for approval...\n',
  );

  const client = new LicitClient(baseUrl, key, { timeoutS: opts.timeout });
  const deadline = monotonic() + loginTimeoutS;
  for (;;) {
    const remaining = deadline - monotonic();
    if (remaining <= 0) throw pairingTimeout();
    let pStatus;
    let pRaw;
    try {
      [pStatus, pRaw] = await client.postSigned('/pair/status', Buffer.from('{}', 'ascii'), {
        timeoutS: Math.min(opts.timeout, remaining),
        maxResponseBytes: MAX_PAIR_RESPONSE_BYTES,
      });
    } catch (exc) {
      if (exc instanceof CliError && exc.code === 'timeout' && monotonic() >= deadline) throw pairingTimeout();
      throw exc;
    }
    if (pStatus === 401) {
      throw new CliError('denied', 'Device pairing expired or was rejected.', EXIT_DENIED, { code: 'pairing_rejected' });
    }
    if (pStatus === 200) {
      let pObj;
      try {
        pObj = strictJson(pRaw);
      } catch {
        throw new CliError('unavailable', 'Invalid JSON from /pair/status.', EXIT_UNAVAILABLE, {
          code: 'invalid_response',
        });
      }
      if (isMap(pObj) && pObj.get('approved') === true) {
        stdout.write(dumpJson(new Map([
          ['ok', true], ['approved', true], ['device_id', expectedId], ['url', baseUrl], ['label', cleanLabel],
        ]), pretty));
        return EXIT_OK;
      }
    } else if (pStatus !== 429) {
      throw new CliError('unavailable', `Pairing status failed (HTTP ${pStatus}).`, EXIT_UNAVAILABLE, {
        code: 'pair_status_failed',
      });
    }
    const waitS = Math.min(pollIntervalS, deadline - monotonic());
    if (waitS <= 0) throw pairingTimeout();
    await sleep(waitS);
  }
}

function handleLogout(argv, opts, { env, stdout }) {
  let pretty = opts.pretty;
  for (const tok of argv) {
    if (tok === '-h' || tok === '--help') {
      stdout.write("Usage: licit logout [--pretty]\nDelete this device's key and config.\n");
      return EXIT_OK;
    }
    if (tok === '--pretty') {
      pretty = true;
      continue;
    }
    throw new CliError('invalid', `Unknown logout option \`${tok}\`.`, EXIT_INVALID);
  }
  const home = licitHome(env);
  let removed = false;
  for (const file of [keyPath(home), configPath(home)]) {
    try {
      fs.unlinkSync(file);
      removed = true;
    } catch (err) {
      if (!err || err.code !== 'ENOENT') throw err;
    }
  }
  stdout.write(dumpJson(new Map([['ok', true], ['logged_out', true], ['removed', removed]]), pretty));
  return EXIT_OK;
}

export async function main(args, { env = process.env, stdin = process.stdin, stdout = process.stdout,
  stderr = process.stderr } = {}) {
  try {
    const [opts, rest] = parseGlobalPrefix(args);
    if (opts.help || !rest.length) {
      stdout.write(CLI_HELP);
      return EXIT_OK;
    }
    const [command, ...cmdArgs] = rest;
    if (command === 'login') return await handleLogin(cmdArgs, opts, { env, stdout, stderr });
    if (command === 'logout') return handleLogout(cmdArgs, opts, { env, stdout });
    if (command === 'mcp') {
      return await bridgeMain(cmdArgs, { env, urlOverride: opts.url, timeoutS: opts.timeout, stdin, stdout, stderr });
    }
    const client = loadClientFromHome({ env, urlOverride: opts.url, timeoutS: opts.timeout });
    const passArgv = stripPassthroughPretty(rest, opts);
    const result = await client.callCommand(passArgv);
    if (result.size === 1 && typeof result.get('help') === 'string') {
      stdout.write(result.get('help'));
    } else {
      stdout.write(dumpJson(result, opts.pretty));
    }
    return EXIT_OK;
  } catch (exc) {
    if (exc instanceof CliError) {
      stderr.write(dumpJson(exc.toDict(), false));
      return exc.exitCode;
    }
    // Never print the error itself: it could carry file or key details.
    stderr.write('{"error":"internal","message":"Unexpected error."}\n');
    return 1;
  }
}

process.stdout.on('error', () => process.exit(process.exitCode ?? 0));
main(process.argv.slice(2)).then((code) => {
  process.exitCode = code;
});
