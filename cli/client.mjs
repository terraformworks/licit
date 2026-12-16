// Device-signed HTTP client for a Licit front. A port of `licit/cli.py`,
// `licit/wire.py` (device requests) and `licit/signing.py` to Node built-ins.
//
// Inferred · Node CLI builder (Claude Opus 5.5), 16 Dec 2026.

import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';

import { isInt, isMap, mget, pyDumps, strictJson, JsonError } from './json.mjs';

export const EXIT_OK = 0;
export const EXIT_INVALID = 2;
export const EXIT_NOT_SIGNED_IN = 3;
export const EXIT_DENIED = 4;
export const EXIT_UNAVAILABLE = 5;

export const MCP_PROTOCOL_VERSION = '2026-07-28';
export const MCP_VERSION_META_KEY = 'io.modelcontextprotocol/protocolVersion';
export const MCP_CAPABILITIES_META_KEY = 'io.modelcontextprotocol/clientCapabilities';
export const LICIT_TOOL_NAME = 'licit';

export const DEFAULT_TIMEOUT_S = 25.0;
export const CONNECT_TIMEOUT_S = 10.0;
export const MAX_RESPONSE_BYTES = 8 * 1024 * 1024;
export const MAX_PAIR_RESPONSE_BYTES = 64 * 1024;
const MAX_HINT_CHARS = 1200;
const SAFE_HEADER_RE = /^[\x21-\x7e \t]+$/;
const USER_AGENT = 'licit-cli-node/0.1.0';

const REQUEST_DOMAIN = Buffer.from('licit-device-v1\n', 'ascii');
const KEY_ID_HEX = 32;
const NONCE_RE = /^[0-9a-f]{32,64}$/;
const METHOD_RE = /^[A-Z]{3,7}$/;
const PATH_RE = /^\/[\x21-\x7e]{0,255}$/;
const ORIGIN_RE = /^https?:\/\/(?:[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?|\[[0-9a-f:]{2,39}\])(?::[0-9]{1,5})?$/;

/** Structured, secret-free CLI error carrying a fixed kind and exit code. */
export class CliError extends Error {
  constructor(kind, message, exitCode, { code = null, hint = null } = {}) {
    super(message);
    this.kind = kind;
    this.exitCode = exitCode;
    this.code = code;
    this.hint = hint;
  }

  toDict() {
    const out = new Map([['error', this.kind], ['message', this.message]]);
    if (this.code !== null) out.set('code', this.code);
    if (this.hint) out.set('hint', this.hint);
    return out;
  }
}

// ------------------------------------------------------------ text helpers

/** Length in code points, like Python's `len(str)`. */
export const cpLen = (s) => {
  let n = 0;
  for (const _ of s) n++;
  return n;
};
const cpSlice = (s, end) => [...s].slice(0, end).join('');
const NON_PRINTABLE_RE = /[\p{C}\p{Z}]/u;
/** Python's `str.isprintable()` for one character. */
export const isPrintableChar = (ch) => ch === ' ' || !NON_PRINTABLE_RE.test(ch);

// ------------------------------------------------------------ URLs

/** Python's `urllib.parse.urlsplit`, as far as Licit's checks need it. */
function urlsplit(url) {
  let rest = url.replace(/^[\x00-\x20]+/, '');
  let scheme = '';
  const colon = rest.indexOf(':');
  if (colon > 0 && /^[A-Za-z]/.test(rest) && /^[A-Za-z0-9+.-]+$/.test(rest.slice(0, colon))) {
    scheme = rest.slice(0, colon).toLowerCase();
    rest = rest.slice(colon + 1);
  }
  let netloc = '';
  if (rest.startsWith('//')) {
    let end = rest.length;
    for (const d of '/?#') {
      const at = rest.indexOf(d, 2);
      if (at >= 0 && at < end) end = at;
    }
    netloc = rest.slice(2, end);
    rest = rest.slice(end);
    if (netloc.includes('[') !== netloc.includes(']')) throw new Error('Invalid IPv6 URL');
  }
  let fragment = '';
  let query = '';
  const hash = rest.indexOf('#');
  if (hash >= 0) {
    fragment = rest.slice(hash + 1);
    rest = rest.slice(0, hash);
  }
  const q = rest.indexOf('?');
  if (q >= 0) {
    query = rest.slice(q + 1);
    rest = rest.slice(0, q);
  }
  const at = netloc.lastIndexOf('@');
  const hasUserinfo = at >= 0;
  const hostinfo = hasUserinfo ? netloc.slice(at + 1) : netloc;
  let hostname;
  let portText;
  const ob = hostinfo.indexOf('[');
  if (ob >= 0) {
    const bracketed = hostinfo.slice(ob + 1);
    const cb = bracketed.indexOf(']');
    hostname = cb >= 0 ? bracketed.slice(0, cb) : bracketed;
    const after = cb >= 0 ? bracketed.slice(cb + 1) : '';
    const pc = after.indexOf(':');
    portText = pc >= 0 ? after.slice(pc + 1) : '';
    if (!/^[0-9a-fA-F:.]+(%.*)?$/.test(hostname)) throw new Error('Invalid IPv6 URL');
  } else {
    const pc = hostinfo.indexOf(':');
    hostname = pc >= 0 ? hostinfo.slice(0, pc) : hostinfo;
    portText = pc >= 0 ? hostinfo.slice(pc + 1) : '';
  }
  hostname = hostname ? hostname.toLowerCase() : null;
  return {
    scheme,
    netloc,
    path: rest,
    query,
    fragment,
    hasUserinfo,
    hostname,
    portText,
    port() {
      if (!portText) return null;
      if (!/^[0-9]+$/.test(portText)) throw new Error('bad port');
      const p = Number(portText);
      if (p > 65535) throw new Error('bad port');
      return p;
    },
  };
}

function parseIPv4(s) {
  const parts = s.split('.');
  if (parts.length !== 4) return null;
  const out = [];
  for (const p of parts) {
    if (!/^[0-9]{1,3}$/.test(p) || (p.length > 1 && p[0] === '0') || Number(p) > 255) return null;
    out.push(Number(p));
  }
  return out;
}

function parseIPv6(s) {
  const addr = s.split('%')[0];
  if (!/^[0-9a-f:.]+$/.test(addr)) return null;
  let tail4 = null;
  let body = addr;
  const lastColon = addr.lastIndexOf(':');
  if (addr.slice(lastColon + 1).includes('.')) {
    tail4 = parseIPv4(addr.slice(lastColon + 1));
    if (!tail4) return null;
    body = addr.slice(0, lastColon + 1) + '0:0';
  }
  const halves = body.split('::');
  if (halves.length > 2) return null;
  const toGroups = (h) => (h === '' ? [] : h.split(':'));
  const head = toGroups(halves[0]);
  const tail = halves.length === 2 ? toGroups(halves[1]) : [];
  const fill = 8 - head.length - tail.length;
  if ((halves.length === 1 && fill !== 0) || (halves.length === 2 && fill < 1)) return null;
  const groups = [...head, ...Array(halves.length === 2 ? fill : 0).fill('0'), ...tail];
  if (groups.length !== 8 || !groups.every((g) => /^[0-9a-f]{1,4}$/.test(g))) return null;
  const nums = groups.map((g) => parseInt(g, 16));
  if (tail4) {
    nums[6] = (tail4[0] << 8) | tail4[1];
    nums[7] = (tail4[2] << 8) | tail4[3];
  }
  return nums;
}

function isLoopbackHost(host) {
  const low = host.toLowerCase();
  if (low === 'localhost') return true;
  const v4 = parseIPv4(low);
  if (v4) return v4[0] === 127;
  const v6 = parseIPv6(low);
  if (!v6) return false;
  if (v6.slice(0, 7).every((g) => g === 0) && v6[7] === 1) return true;
  // IPv4-mapped ::ffff:127.x.x.x (Python 3.13 treats these as loopback).
  return v6.slice(0, 5).every((g) => g === 0) && v6[5] === 0xffff && v6[6] >> 8 === 127;
}

const invalidUrl = (message = 'Invalid URL.', code = 'invalid_url') =>
  new CliError('invalid', message, EXIT_INVALID, { code });

/** Validate a Licit front base URL. Returns `[normalizedBaseUrl, pathPrefix]`. */
export function validateLicitUrl(url) {
  if (typeof url !== 'string' || !url || /[\r\n\x00 \t]/.test(url)) throw invalidUrl();
  let parsed;
  try {
    parsed = urlsplit(url);
  } catch {
    throw invalidUrl();
  }
  if (parsed.hasUserinfo || parsed.netloc.includes('@')) {
    throw invalidUrl('URL must not contain credentials.', 'userinfo_forbidden');
  }
  if (parsed.fragment || parsed.query) throw invalidUrl('URL must not contain a query or fragment.');
  if (!parsed.hostname) throw invalidUrl('URL is missing a host.');
  try {
    parsed.port();
  } catch {
    throw invalidUrl('URL has an invalid port.');
  }
  const scheme = parsed.scheme;
  if (!(scheme === 'https' || (scheme === 'http' && isLoopbackHost(parsed.hostname)))) {
    throw invalidUrl('HTTPS URL is required (plain HTTP is allowed only for loopback).', 'https_required');
  }
  let rawPath = parsed.path.replace(/\/+$/, '');
  if (rawPath.endsWith('/mcp')) rawPath = rawPath.slice(0, -4);
  return [`${scheme}://${parsed.netloc}${rawPath}`, rawPath];
}

/** `wire.normalize_origin`: `scheme://host[:port]`, lower-case, default port dropped. */
export function normalizeOrigin(url) {
  const parts = urlsplit(url.trim());
  if (!['http', 'https'].includes(parts.scheme) || !parts.hostname || parts.hasUserinfo) {
    throw new Error('origin must be an http(s) URL without userinfo');
  }
  let host = parts.hostname.toLowerCase();
  if (host.includes(':')) host = `[${host}]`;
  const port = parts.port();
  const def = parts.scheme === 'https' ? 443 : 80;
  const origin = `${parts.scheme}://${host}` + (port !== null && port !== def ? `:${port}` : '');
  if (!ORIGIN_RE.test(origin)) throw new Error('bad origin');
  return origin;
}

/** Where to connect for a validated base URL. */
function targetOf(baseUrl) {
  const p = urlsplit(baseUrl);
  const port = p.port();
  return {
    https: p.scheme === 'https',
    host: p.hostname,
    port: port ?? (p.scheme === 'https' ? 443 : 80),
    prefix: p.path,
  };
}

// ------------------------------------------------------------ home and files

/** `LICIT_HOME`, or `~/.config/licit`. */
export function licitHome(env = process.env) {
  const override = (env.LICIT_HOME || '').trim();
  if (override) {
    if (override === '~') return os.homedir();
    if (override.startsWith('~/')) return path.join(os.homedir(), override.slice(2));
    return override;
  }
  return path.join(os.homedir(), '.config', 'licit');
}

export const keyPath = (home) => path.join(home, 'device.key');
export const configPath = (home) => path.join(home, 'config.json');

export function writePrivateJson(file, obj) {
  const data = pyDumps(obj, { sortKeys: true }) + '\n';
  const tmp = path.join(path.dirname(file), `.${path.basename(file)}.${randomBytes(6).toString('hex')}.tmp`);
  const fd = fs.openSync(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600);
  try {
    fs.writeSync(fd, data);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmp, file);
}

const notSignedIn = () =>
  new CliError('not_signed_in', 'Not logged in; run `licit login --url <url>`.', EXIT_NOT_SIGNED_IN, {
    code: 'not_signed_in',
  });

/** Read `config.json` without reading any secret. */
export function loadConfig(home) {
  const file = configPath(home);
  let st;
  try {
    st = fs.statSync(file);
  } catch {
    throw notSignedIn();
  }
  if (!st.isFile()) throw notSignedIn();
  let obj;
  try {
    obj = strictJson(fs.readFileSync(file));
  } catch {
    throw new CliError(
      'invalid',
      'Config file is unreadable or malformed; run `licit logout` and `licit login`.',
      EXIT_INVALID,
      { code: 'bad_config' },
    );
  }
  const url = mget(obj, 'url');
  if (!isMap(obj) || typeof url !== 'string' || !url.trim()) {
    throw new CliError('invalid', 'Config file is missing a valid `url`.', EXIT_INVALID, { code: 'bad_config' });
  }
  return obj;
}

// ------------------------------------------------------------ Ed25519 keys

const PKCS8_ED25519_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

/** An Ed25519 device key. Never prints its key material. */
export class DeviceKey {
  #key;

  constructor(keyObject) {
    this.#key = keyObject;
    const spki = createPublicKey(keyObject).export({ format: 'der', type: 'spki' });
    this.publicBytes = Buffer.from(spki.subarray(spki.length - 32));
  }

  static generate() {
    return new DeviceKey(generateKeyPairSync('ed25519').privateKey);
  }

  static fromSeed(seed) {
    if (seed.length !== 32) throw new Error('an Ed25519 seed is exactly 32 bytes');
    const der = Buffer.concat([PKCS8_ED25519_PREFIX, seed]);
    try {
      return new DeviceKey(createPrivateKey({ key: der, format: 'der', type: 'pkcs8' }));
    } finally {
      der.fill(0);
    }
  }

  /** The 32-byte seed, written as hex by `save` only. */
  #seed() {
    const der = this.#key.export({ format: 'der', type: 'pkcs8' });
    if (der.length !== 48 || !der.subarray(0, 16).equals(PKCS8_ED25519_PREFIX)) {
      der.fill(0);
      throw new Error('unexpected private key encoding');
    }
    const seed = Buffer.from(der.subarray(16));
    der.fill(0);
    return seed;
  }

  sign(message) {
    return sign(null, message, this.#key);
  }

  /** `signing.save_private_key`: hex seed and a newline, new 0600 file, never overwrites. */
  save(file) {
    const seed = this.#seed();
    const data = Buffer.from(seed.toString('hex') + '\n', 'ascii');
    seed.fill(0);
    const fd = fs.openSync(file, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600);
    try {
      fs.writeSync(fd, data);
    } finally {
      fs.closeSync(fd);
      data.fill(0);
    }
  }

  toString() {
    return `DeviceKey(kid=${keyId(this.publicBytes)})`;
  }

  toJSON() {
    return this.toString();
  }

  [Symbol.for('nodejs.util.inspect.custom')]() {
    return this.toString();
  }
}

/** First 32 hex characters of SHA-256(public key). */
export function keyId(publicKey) {
  if (publicKey.length !== 32) throw new Error('a public key is exactly 32 bytes');
  return createHash('sha256').update(publicKey).digest('hex').slice(0, KEY_ID_HEX);
}

const keyError = (message, code) => new CliError('not_signed_in', message, EXIT_NOT_SIGNED_IN, { code });

/**
 * `signing.load_private_key` plus the CLI's error mapping. Refuses a symlink,
 * a non-file, and a file that group or others can read; checks run on the open
 * file so it can't be swapped between check and read.
 */
export function loadDeviceKey(home) {
  const file = keyPath(home);
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0);
  let fd;
  try {
    fd = fs.openSync(file, flags);
  } catch (err) {
    if (err && err.code === 'ENOENT') throw notSignedIn();
    if (err && (err.code === 'EACCES' || err.code === 'EPERM')) {
      throw keyError(`Device key file ${file} cannot be read by you; check its owner and run \`chmod 600 ${file}\`.`,
        'bad_key_permissions');
    }
    throw keyError('Device key could not be loaded; run `licit logout` and `licit login`.', 'bad_device_key');
  }
  let raw;
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) {
      throw keyError(`Device key file ${file} is not a regular file; run \`licit logout\` and \`licit login\`.`,
        'bad_key_permissions');
    }
    if (st.mode & 0o077) {
      throw keyError(`Device key file ${file} can be read by other users; run \`chmod 600 ${file}\` and try again.`,
        'bad_key_permissions');
    }
    raw = Buffer.alloc(256);
    const n = fs.readSync(fd, raw, 0, 256, null);
    raw = raw.subarray(0, n);
  } catch (err) {
    if (err instanceof CliError) throw err;
    throw keyError('Device key could not be loaded; run `licit logout` and `licit login`.', 'bad_device_key');
  } finally {
    fs.closeSync(fd);
  }
  let seed = null;
  try {
    const text = raw.toString('latin1').trim();
    if (/^[\x00-\x7f]*$/.test(text) && /^[0-9a-fA-F]{64}$/.test(text)) seed = Buffer.from(text, 'hex');
  } finally {
    raw.fill(0);
  }
  if (!seed) throw keyError('Device key could not be loaded; run `licit logout` and `licit login`.', 'bad_device_key');
  try {
    return DeviceKey.fromSeed(seed);
  } catch {
    throw keyError('Device key could not be loaded; run `licit logout` and `licit login`.', 'bad_device_key');
  } finally {
    seed.fill(0);
  }
}

// ------------------------------------------------------------ wire

export function b64u(buf) {
  return Buffer.from(buf).toString('base64url');
}

/** `wire.sign_request`: the four `licit-*` headers for one device request. */
export function signRequest(key, { origin, method, urlPath, body, now, nonce }) {
  if (!Number.isInteger(now) || now <= 0) throw new Error('now must be positive unix seconds');
  if (!NONCE_RE.test(nonce)) throw new Error('bad nonce');
  if (normalizeOrigin(origin) !== origin) throw new Error('bad origin');
  if (!METHOD_RE.test(method)) throw new Error('bad method');
  if (!PATH_RE.test(urlPath)) throw new Error('bad path');
  const timestamp = String(now);
  const bodyHash = createHash('sha256').update(body).digest('hex');
  const input = Buffer.concat([
    REQUEST_DOMAIN,
    Buffer.from([origin, method, urlPath, timestamp, nonce, bodyHash].join('\n'), 'ascii'),
  ]);
  return {
    'licit-device': keyId(key.publicBytes),
    'licit-timestamp': timestamp,
    'licit-nonce': nonce,
    'licit-signature': b64u(key.sign(input)),
  };
}

// ------------------------------------------------------------ HTTP

const timedOut = () => new CliError('unavailable', 'Request timed out.', EXIT_UNAVAILABLE, { code: 'timeout' });
const unreachable = () =>
  new CliError('unavailable', 'Licit front is unreachable.', EXIT_UNAVAILABLE, { code: 'network_unavailable' });

/**
 * POST once. Never follows redirects, uses no proxy, gives up on connecting
 * after 10 s and on the whole request after `timeoutS`. Returns `[status, bodyBuffer]`.
 */
export function httpPost({ baseUrl, urlPath, body, headers, timeoutS, maxResponseBytes }) {
  const target = targetOf(baseUrl);
  const reqPath = target.prefix + urlPath;
  if (!/^\/[\x21-\x7e]*$/.test(reqPath)) return Promise.reject(invalidUrl());
  const mod = target.https ? https : http;
  return new Promise((resolve, reject) => {
    let settled = false;
    let connected = false;
    const timers = [];
    const done = (fn, val) => {
      if (settled) return;
      settled = true;
      timers.forEach(clearTimeout);
      fn(val);
    };
    const req = mod.request({
      host: target.host,
      port: target.port,
      path: reqPath,
      method: 'POST',
      agent: new mod.Agent({ keepAlive: false, maxSockets: 1 }),
      headers: {
        ...headers,
        'Content-Length': String(body.length),
        'User-Agent': USER_AGENT,
        Connection: 'close',
      },
    });
    const abort = (err) => {
      done(reject, err);
      req.destroy();
    };
    timers.push(setTimeout(() => abort(connected ? timedOut() : unreachable()), timeoutS * 1000));
    timers.push(setTimeout(() => {
      if (!connected) abort(unreachable());
    }, Math.min(CONNECT_TIMEOUT_S, timeoutS) * 1000));
    req.on('socket', (sock) => {
      sock.once(target.https ? 'secureConnect' : 'connect', () => {
        connected = true;
      });
    });
    req.on('error', () => done(reject, unreachable()));
    req.on('response', (res) => {
      const status = res.statusCode ?? 0;
      if (status >= 300 && status < 400) {
        abort(new CliError('unavailable', 'HTTP redirect refused.', EXIT_UNAVAILABLE, { code: 'redirect_refused' }));
        return;
      }
      const chunks = [];
      let total = 0;
      res.on('data', (chunk) => {
        total += chunk.length;
        if (total > maxResponseBytes) {
          abort(new CliError('unavailable', 'Gateway response exceeded size limit.', EXIT_UNAVAILABLE, {
            code: 'response_oversized',
          }));
          return;
        }
        chunks.push(chunk);
      });
      res.on('end', () => done(resolve, [status, Buffer.concat(chunks)]));
      res.on('error', () => done(reject, unreachable()));
      res.on('aborted', () => done(reject, unreachable()));
    });
    req.end(body);
  });
}

// ------------------------------------------------------------ MCP headers and errors

export function encodeMcpHeaderValue(value) {
  const needsB64 =
    !value ||
    value[0] === ' ' || value[0] === '\t' ||
    value.at(-1) === ' ' || value.at(-1) === '\t' ||
    (value.startsWith('=?base64?') && value.endsWith('?=')) ||
    /[^\x21-\x7e \t]/.test(value);
  if (!needsB64) return value;
  return `=?base64?${Buffer.from(value, 'utf8').toString('base64')}?=`;
}

/** July 2026 MCP routing headers matching `core/mcp.py`. */
export function buildMcpHeaders(payload) {
  const method = mget(payload, 'method');
  if (typeof method !== 'string' || !method || ' \t'.includes(method[0]) || ' \t'.includes(method.at(-1)) ||
      !SAFE_HEADER_RE.test(method)) {
    throw new CliError('invalid', 'Invalid MCP method.', EXIT_INVALID);
  }
  const params = mget(payload, 'params');
  const meta = isMap(params) ? params.get('_meta') : undefined;
  const ver = isMap(meta) && typeof meta.get(MCP_VERSION_META_KEY) === 'string'
    ? meta.get(MCP_VERSION_META_KEY) : MCP_PROTOCOL_VERSION;
  const headers = { 'MCP-Protocol-Version': ver, 'Mcp-Method': method };
  if (method === 'tools/call') {
    if (!isMap(params) || typeof params.get('name') !== 'string') {
      throw new CliError('invalid', 'Missing tool name for tools/call.', EXIT_INVALID);
    }
    headers['Mcp-Name'] = encodeMcpHeaderValue(params.get('name'));
  }
  return headers;
}

function safeHint(data) {
  if (!isMap(data)) return null;
  const raw = data.get('hint');
  if (typeof raw !== 'string') return null;
  const cleaned = [...raw].map((ch) => (isPrintableChar(ch) ? ch : ' ')).join('').trim();
  return cleaned ? cpSlice(cleaned, MAX_HINT_CHARS) : null;
}

const numEq = (v, n) => (typeof v === 'number' && v === n) || (v && typeof v === 'object' && 'value' in v && v.value === n);

function mapRpcError(err) {
  const code = err.get('code');
  const rawMsg = err.get('message');
  const msg = typeof rawMsg === 'string' && rawMsg.trim() ? rawMsg.trim() : 'Gateway error';
  const safeMsg = cpSlice(msg, 200);
  const hint = safeHint(err.get('data'));
  if (numEq(code, -32602)) {
    if (safeMsg === 'Unavailable operation') {
      return new CliError('denied', safeMsg, EXIT_DENIED, { code: 'unavailable_operation', hint });
    }
    return new CliError('invalid', safeMsg, EXIT_INVALID, { code: 'invalid_params', hint });
  }
  for (const c of [-32700, -32600, -32601, -32020, -32022]) {
    if (numEq(code, c)) {
      return new CliError('invalid', safeMsg, EXIT_INVALID, { code: `rpc_${pyDumps(code)}` });
    }
  }
  if (numEq(code, -32029)) return new CliError('unavailable', safeMsg, EXIT_UNAVAILABLE, { code: 'rate_limited' });
  if (numEq(code, -32603)) {
    return new CliError('unavailable', safeMsg, EXIT_UNAVAILABLE, { code: 'gateway_unavailable' });
  }
  return new CliError('unavailable', safeMsg, EXIT_UNAVAILABLE, { code: 'rpc_error' });
}

// ------------------------------------------------------------ command encoding (core/command.py)

const MAX_COMMAND_CHARS = 8192;
const MAX_COMMAND_TOKENS = 128;
const SHELL_OP_TOKENS = new Set(['|', '||', '&', '&&', ';', ';;', '<', '<<', '<<<', '>', '>>', '>|', '>&', '<&',
  '&>', '&>>', '2>&1', '1>&2']);
const REDIRECT_TOKEN_RE = /^(?:[0-9]{0,2}[<>]{1,2}|&>|>&|<&)/;
const SAFE_UNQUOTED_RE = /^[A-Za-z0-9_@%+=:,./-]+$/;

const commandError = (message, code) => new CliError('invalid', message, EXIT_INVALID, { code });

/** `core.command.encode_command_argv`: one POSIX-quoted `command` string. */
export function encodeCommandArgv(argv) {
  if (argv.length > MAX_COMMAND_TOKENS) throw commandError('Too many command arguments.', 'too_many_tokens');
  let total = 0;
  for (const tok of argv) {
    total += cpLen(tok) + 1;
    if (total > MAX_COMMAND_CHARS) throw commandError('Command exceeds length limit.', 'command_too_long');
    if (/[\x00\r\n]/.test(tok)) {
      throw commandError('Control characters and newlines are forbidden in commands.', 'shell_syntax_forbidden');
    }
    if (SHELL_OP_TOKENS.has(tok) || REDIRECT_TOKEN_RE.test(tok)) {
      throw commandError('Compound or shell syntax (|, &, ;, >, <, `, $()) is forbidden.', 'shell_syntax_forbidden');
    }
    if (tok.includes('`') || tok.includes('$(') || tok.includes('${')) {
      throw commandError('Shell command substitution (`...`, $(), ${}) is forbidden.', 'shell_syntax_forbidden');
    }
  }
  const parts = argv.map((tok) => {
    if (!tok) return "''";
    if (SAFE_UNQUOTED_RE.test(tok)) return tok;
    if (!tok.includes("'")) return `'${tok}'`;
    return `'${tok.replaceAll("'", `'"'"'`)}'`;
  });
  const joined = parts.join(' ');
  if (cpLen(joined) > MAX_COMMAND_CHARS) throw commandError('Command exceeds length limit.', 'command_too_long');
  return joined;
}

// ------------------------------------------------------------ client

/** Python's `not raw.strip()` for bytes (ASCII whitespace only). */
export const isBlank = (raw) => /^[ \t\n\r\x0b\x0c]*$/.test(raw.toString('latin1'));

export class LicitClient {
  #key;

  constructor(baseUrl, key, { timeoutS = DEFAULT_TIMEOUT_S } = {}) {
    const [normalized, prefix] = validateLicitUrl(baseUrl);
    let origin;
    try {
      origin = normalizeOrigin(normalized);
    } catch {
      throw new CliError('invalid', 'Invalid URL origin.', EXIT_INVALID, { code: 'invalid_url' });
    }
    this.baseUrl = normalized;
    this.origin = origin;
    this.prefix = prefix;
    this.#key = key;
    this.deviceId = keyId(key.publicBytes);
    this.timeoutS = timeoutS;
    this.nextId = 0;
  }

  toString() {
    return `LicitClient(url=${this.baseUrl}, device_id=${this.deviceId})`;
  }

  /** Sign and POST `body` to `<baseUrl><urlPath>` with a fresh timestamp and nonce. */
  postSigned(urlPath, body, { extraHeaders = {}, timeoutS, maxResponseBytes = MAX_RESPONSE_BYTES } = {}) {
    const fullPath = this.prefix + urlPath;
    if (!PATH_RE.test(fullPath)) return Promise.reject(invalidUrl());
    const now = Math.max(1, Math.floor(Date.now() / 1000));
    const nonce = randomBytes(16).toString('hex');
    const sig = signRequest(this.#key, { origin: this.origin, method: 'POST', urlPath: fullPath, body, now, nonce });
    return httpPost({
      baseUrl: this.baseUrl,
      urlPath,
      body,
      headers: { 'Content-Type': 'application/json', Accept: 'application/json', ...extraHeaders, ...sig },
      timeoutS: timeoutS ?? this.timeoutS,
      maxResponseBytes,
    });
  }

  /** Device-sign and POST one JSON-RPC payload to `/mcp` with July 2026 headers. */
  postMcp(payload) {
    let headers;
    try {
      headers = buildMcpHeaders(payload);
    } catch (err) {
      return Promise.reject(err);
    }
    const body = Buffer.from(pyDumps(payload), 'ascii');
    return this.postSigned('/mcp', body, { extraHeaders: headers });
  }

  async rpc(method, { toolName = null, args = null } = {}) {
    this.nextId += 1;
    const rpcId = this.nextId;
    const params = new Map([
      ['_meta', new Map([[MCP_VERSION_META_KEY, MCP_PROTOCOL_VERSION], [MCP_CAPABILITIES_META_KEY, new Map()]])],
    ]);
    if (method === 'tools/call') {
      if (typeof toolName !== 'string' || !toolName) throw new CliError('invalid', 'Tool name is required.', EXIT_INVALID);
      params.set('name', toolName);
      params.set('arguments', args ?? new Map());
    }
    const payload = new Map([['jsonrpc', '2.0'], ['id', rpcId], ['method', method], ['params', params]]);
    const [status, raw] = await this.postMcp(payload);
    const blank = isBlank(raw);
    if (status === 401) {
      throw new CliError('not_signed_in', 'Device not authorized; run `licit login`.', EXIT_NOT_SIGNED_IN, {
        code: 'unauthorized',
      });
    }
    if (status === 403) throw new CliError('denied', 'Access denied by gateway.', EXIT_DENIED, { code: 'forbidden' });
    if (status === 429 && blank) {
      throw new CliError('unavailable', 'Rate limit exceeded.', EXIT_UNAVAILABLE, { code: 'rate_limited' });
    }
    if (blank) {
      throw new CliError('unavailable', `Empty response from gateway (HTTP ${status}).`, EXIT_UNAVAILABLE, {
        code: 'empty_response',
      });
    }
    let resp;
    try {
      resp = strictJson(raw);
    } catch {
      throw new CliError('unavailable', `Invalid JSON response from gateway (HTTP ${status}).`, EXIT_UNAVAILABLE, {
        code: 'invalid_response',
      });
    }
    if (!isMap(resp) || resp.get('jsonrpc') !== '2.0') {
      throw new CliError('unavailable', `Unexpected non-JSON-RPC response (HTTP ${status}).`, EXIT_UNAVAILABLE, {
        code: 'invalid_response',
      });
    }
    const err = resp.get('error');
    if (isMap(err)) throw mapRpcError(err);
    const respId = resp.get('id');
    if (typeof respId !== 'number' || respId !== rpcId) {
      throw new CliError('unavailable', 'Gateway JSON-RPC response id mismatch.', EXIT_UNAVAILABLE, {
        code: 'id_mismatch',
      });
    }
    const result = resp.get('result');
    if (!isMap(result)) {
      throw new CliError('unavailable', 'Gateway JSON-RPC response missing result object.', EXIT_UNAVAILABLE, {
        code: 'invalid_response',
      });
    }
    return result;
  }

  /** Encode `argv` and invoke the gateway's single `licit` tool. */
  async callCommand(argv) {
    const encoded = encodeCommandArgv(argv);
    const result = await this.rpc('tools/call', { toolName: LICIT_TOOL_NAME, args: new Map([['command', encoded]]) });
    if (result.get('isError') === true) {
      throw new CliError('unavailable', 'Tool execution failed.', EXIT_UNAVAILABLE, { code: 'tool_error' });
    }
    const structured = result.get('structuredContent');
    if (isMap(structured)) return structured;
    const content = result.get('content');
    if (Array.isArray(content) && content.length) {
      const first = content[0];
      if (isMap(first) && typeof first.get('text') === 'string') {
        const text = first.get('text');
        // Python encodes to UTF-8 first; a lone surrogate fails there and falls through.
        if (!/[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/.test(text)) {
          try {
            const parsed = strictJson(Buffer.from(text, 'utf8'));
            if (isMap(parsed)) return parsed;
          } catch (e) {
            if (!(e instanceof JsonError)) throw e;
          }
        }
        return new Map([['text', text]]);
      }
    }
    return result;
  }
}

export function loadClientFromHome({ env = process.env, urlOverride = null, timeoutS = DEFAULT_TIMEOUT_S } = {}) {
  const home = licitHome(env);
  const cfg = loadConfig(home);
  const key = loadDeviceKey(home);
  const url = typeof urlOverride === 'string' && urlOverride.trim() ? urlOverride.trim() : cfg.get('url');
  return new LicitClient(url, key, { timeoutS });
}

export { isInt };
