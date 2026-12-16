// Small option helpers shared by the `licit` command and `licit mcp`.
//
// Inferred · Node CLI builder (Claude Opus 5.5), 16 Dec 2026.

import { CliError, EXIT_INVALID } from './client.mjs';

// Python's float() literal grammar (underscores between digits allowed).
const D = '[0-9](?:_?[0-9])*';
const FLOAT_RE = new RegExp(`^[+-]?(?:${D}(?:\\.(?:${D})?)?|\\.${D})(?:[eE][+-]?${D})?$`);
const SPECIAL_RE = /^[+-]?(?:inf|infinity|nan)$/i;

/** `cli._parse_positive_float`: a positive finite number, or an `invalid` error naming the flag. */
export function parsePositiveFloat(raw, flag) {
  const text = raw.trim();
  const bad = () => new CliError('invalid', `${flag} must be a positive number.`, EXIT_INVALID);
  if (SPECIAL_RE.test(text)) throw bad();
  if (!FLOAT_RE.test(text)) throw bad();
  const val = Number(text.replaceAll('_', ''));
  if (!Number.isFinite(val) || val <= 0) throw bad();
  return val;
}
