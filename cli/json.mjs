// JSON the way Python's `json` module reads and writes it, so the Node client
// prints and sends the same bytes as the Python client (`licit/cli.py`).
//
// Inferred · Node CLI builder (Claude Opus 5.5), 16 Dec 2026.
//
// Objects are `Map`s (insertion order kept, including number-like keys).
// Integers are JS numbers when safe, `BigInt` otherwise. Numbers written with a
// fraction or exponent are `PyFloat`, printed the way Python's `repr(float)` does.

export const MAX_JSON_DEPTH = 32;

export class PyFloat {
  constructor(value) {
    this.value = value;
  }
}

export class JsonError extends Error {}

// --------------------------------------------------------------- decoding

function detectEncoding(b) {
  if (b.length >= 4 && ((b[0] === 0 && b[1] === 0 && b[2] === 0xfe && b[3] === 0xff) ||
      (b[0] === 0xff && b[1] === 0xfe && b[2] === 0 && b[3] === 0))) return 'utf-32';
  if (b.length >= 2 && ((b[0] === 0xfe && b[1] === 0xff) || (b[0] === 0xff && b[1] === 0xfe))) {
    return b[0] === 0xfe ? 'utf-16be' : 'utf-16le';
  }
  if (b.length >= 3 && b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf) return 'utf-8-sig';
  if (b.length >= 4) {
    if (!b[0]) return b[1] ? 'utf-16be' : 'utf-32';
    if (!b[1]) return b[2] || b[3] ? 'utf-16le' : 'utf-32';
  } else if (b.length === 2) {
    if (!b[0]) return 'utf-16be';
    if (!b[1]) return 'utf-16le';
  }
  return 'utf-8';
}

function decodeBytes(bytes) {
  const enc = detectEncoding(bytes);
  if (enc === 'utf-32') throw new JsonError('bad json'); // TextDecoder has no UTF-32
  try {
    if (enc === 'utf-8-sig') return new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(3));
    return new TextDecoder(enc, { fatal: true }).decode(bytes);
  } catch {
    throw new JsonError('bad json');
  }
}

const WS = new Set([0x20, 0x09, 0x0a, 0x0d]);
const NUMBER_RE = /-?(?:0|[1-9][0-9]*)(\.[0-9]+)?([eE][-+]?[0-9]+)?/y;

/**
 * Parse like `licit.wire.strict_json`: duplicate keys, NaN/Infinity, non-finite
 * numbers and nesting past 32 levels are refused. Accepts bytes or a string.
 */
export function strictJson(input) {
  const text = typeof input === 'string' ? input : decodeBytes(input);
  let i = 0;
  const n = text.length;
  const fail = () => {
    throw new JsonError('bad json');
  };
  const skipWs = () => {
    while (i < n && WS.has(text.charCodeAt(i))) i++;
  };

  function parseString() {
    // text[i] === '"'
    i++;
    let out = '';
    let start = i;
    for (;;) {
      if (i >= n) fail();
      const c = text.charCodeAt(i);
      if (c === 0x22) {
        out += text.slice(start, i);
        i++;
        return out;
      }
      if (c < 0x20) fail();
      if (c === 0x5c) {
        out += text.slice(start, i);
        i++;
        if (i >= n) fail();
        const e = text[i];
        i++;
        switch (e) {
          case '"': out += '"'; break;
          case '\\': out += '\\'; break;
          case '/': out += '/'; break;
          case 'b': out += '\b'; break;
          case 'f': out += '\f'; break;
          case 'n': out += '\n'; break;
          case 'r': out += '\r'; break;
          case 't': out += '\t'; break;
          case 'u': {
            const hex = text.slice(i, i + 4);
            if (!/^[0-9a-fA-F]{4}$/.test(hex)) fail();
            out += String.fromCharCode(parseInt(hex, 16));
            i += 4;
            break;
          }
          default: fail();
        }
        start = i;
        continue;
      }
      i++;
    }
  }

  function parseNumber() {
    NUMBER_RE.lastIndex = i;
    const m = NUMBER_RE.exec(text);
    if (!m || m.index !== i) fail();
    i += m[0].length;
    if (m[1] !== undefined || m[2] !== undefined) {
      const v = Number(m[0]);
      if (!Number.isFinite(v)) fail();
      return new PyFloat(v);
    }
    const v = Number(m[0]);
    if (Number.isSafeInteger(v)) return v === 0 ? 0 : v;
    return BigInt(m[0]);
  }

  function parseValue(depth) {
    if (depth > MAX_JSON_DEPTH) fail();
    skipWs();
    if (i >= n) fail();
    const c = text[i];
    if (c === '{') {
      i++;
      const obj = new Map();
      skipWs();
      if (text[i] === '}') {
        i++;
        return obj;
      }
      for (;;) {
        skipWs();
        if (text[i] !== '"') fail();
        const key = parseString();
        skipWs();
        if (text[i] !== ':') fail();
        i++;
        const value = parseValue(depth + 1);
        if (obj.has(key)) fail();
        obj.set(key, value);
        skipWs();
        if (text[i] === ',') {
          i++;
          continue;
        }
        if (text[i] === '}') {
          i++;
          return obj;
        }
        fail();
      }
    }
    if (c === '[') {
      i++;
      const arr = [];
      skipWs();
      if (text[i] === ']') {
        i++;
        return arr;
      }
      for (;;) {
        arr.push(parseValue(depth + 1));
        skipWs();
        if (text[i] === ',') {
          i++;
          continue;
        }
        if (text[i] === ']') {
          i++;
          return arr;
        }
        fail();
      }
    }
    if (c === '"') return parseString();
    if (text.startsWith('true', i)) {
      i += 4;
      return true;
    }
    if (text.startsWith('false', i)) {
      i += 5;
      return false;
    }
    if (text.startsWith('null', i)) {
      i += 4;
      return null;
    }
    if (c === '-' || (c >= '0' && c <= '9')) return parseNumber();
    fail(); // includes NaN / Infinity
  }

  const value = parseValue(1);
  skipWs();
  if (i !== n) fail();
  return value;
}

// --------------------------------------------------------------- encoding

function pyFloatRepr(x) {
  if (x === 0) return Object.is(x, -0) ? '-0.0' : '0.0';
  const sign = x < 0 ? '-' : '';
  const [mant, expText] = Math.abs(x).toExponential().split('e');
  const digits = mant.replace('.', '');
  const decpt = Number(expText) + 1;
  if (decpt <= -4 || decpt > 16) {
    const e = decpt - 1;
    const ae = String(Math.abs(e)).padStart(2, '0');
    const body = digits.length > 1 ? `${digits[0]}.${digits.slice(1)}` : digits;
    return `${sign}${body}e${e < 0 ? '-' : '+'}${ae}`;
  }
  if (decpt <= 0) return `${sign}0.${'0'.repeat(-decpt)}${digits}`;
  if (decpt >= digits.length) return `${sign}${digits}${'0'.repeat(decpt - digits.length)}.0`;
  return `${sign}${digits.slice(0, decpt)}.${digits.slice(decpt)}`;
}

/** A JSON string literal as Python's `json.dumps(..., ensure_ascii=True)` writes it. */
export function pyString(s) {
  let out = '"';
  for (let k = 0; k < s.length; k++) {
    const c = s.charCodeAt(k);
    if (c === 0x22) out += '\\"';
    else if (c === 0x5c) out += '\\\\';
    else if (c === 0x0a) out += '\\n';
    else if (c === 0x0d) out += '\\r';
    else if (c === 0x09) out += '\\t';
    else if (c === 0x08) out += '\\b';
    else if (c === 0x0c) out += '\\f';
    else if (c < 0x20 || c > 0x7e) out += '\\u' + c.toString(16).padStart(4, '0');
    else out += s[k];
  }
  return out + '"';
}

function entriesOf(obj, sortKeys) {
  const entries = obj instanceof Map ? [...obj.entries()] : Object.entries(obj);
  if (sortKeys) {
    // Python sorts str keys by code point; compare UTF-16 safely by code points.
    entries.sort((a, b) => {
      const x = [...a[0]];
      const y = [...b[0]];
      for (let k = 0; k < Math.min(x.length, y.length); k++) {
        const d = x[k].codePointAt(0) - y[k].codePointAt(0);
        if (d) return d;
      }
      return x.length - y.length;
    });
  }
  return entries;
}

/**
 * `json.dumps` with Python's defaults: ensure_ascii, and either compact
 * separators (",", ":") or `indent=2` with (",", ": ").
 */
export function pyDumps(value, { pretty = false, sortKeys = false } = {}) {
  const enc = (v, level) => {
    if (v === null || v === undefined) return 'null';
    if (v === true) return 'true';
    if (v === false) return 'false';
    if (typeof v === 'string') return pyString(v);
    if (typeof v === 'bigint') return v.toString();
    if (typeof v === 'number') {
      if (!Number.isFinite(v)) throw new JsonError('non-finite number');
      return Number.isInteger(v) ? String(v === 0 ? 0 : v) : pyFloatRepr(v);
    }
    if (v instanceof PyFloat) {
      if (!Number.isFinite(v.value)) throw new JsonError('non-finite number');
      return pyFloatRepr(v.value);
    }
    if (Array.isArray(v)) {
      if (!v.length) return '[]';
      const items = v.map((x) => enc(x, level + 1));
      if (!pretty) return `[${items.join(',')}]`;
      const pad = '\n' + '  '.repeat(level + 1);
      return `[${pad}${items.join(',' + pad)}\n${'  '.repeat(level)}]`;
    }
    if (typeof v === 'object') {
      const entries = entriesOf(v, sortKeys);
      if (!entries.length) return '{}';
      const items = entries.map(([k, x]) => `${pyString(k)}${pretty ? ': ' : ':'}${enc(x, level + 1)}`);
      if (!pretty) return `{${items.join(',')}}`;
      const pad = '\n' + '  '.repeat(level + 1);
      return `{${pad}${items.join(',' + pad)}\n${'  '.repeat(level)}}`;
    }
    throw new JsonError('not a JSON value');
  };
  return enc(value, 0);
}

// --------------------------------------------------------------- helpers

export const isMap = (v) => v instanceof Map;
/** A Python `int` (not bool, not float). */
export const isInt = (v) => (typeof v === 'number' && Number.isInteger(v)) || typeof v === 'bigint';
export const mget = (m, k) => (m instanceof Map ? m.get(k) : undefined);
