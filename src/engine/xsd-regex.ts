// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

import { RE2JS } from 're2js';

/**
 * XML Schema regular expressions, translated for RE2.
 *
 * - An XML Schema regex is anchored: `bc` matches `bc` and not `abcd`. The
 *   pattern is wrapped as `^(?:…)$`, so a top-level alternation cannot
 *   escape the anchors.
 * - `\i \I \c \C` (XML name characters) become ASCII classes, as in the
 *   reference engine.
 * - Character class subtraction (`[a-z-[aeiou]]`) is refused rather than
 *   approximated. A refused pattern is an Indeterminate.
 *
 * The pattern comes from policy and the value from the request, so matching
 * must not be able to block the event loop. A backtracking `RegExp` can take
 * exponential time on a pattern such as `(a+)+b`. RE2 (here `re2js`, a
 * dependency-free JavaScript port of Go's `regexp`) matches in time linear
 * in the input, as the Rust package's `regex` crate does, and like it refuses
 * backreferences and lookaround: such a pattern does not compile, which is
 * an Indeterminate.
 */

/** A compiled pattern. */
export interface XsdRegex {
  test(input: string): boolean;
}

/** Translates and compiles; `undefined` when the pattern is refused or invalid. */
export function compileXsd(pattern: string): XsdRegex | undefined {
  if (hasClassSubtraction(pattern)) return undefined;
  let translated = '^(?:';
  for (let i = 0; i < pattern.length; i += 1) {
    const c = pattern[i]!;
    if (c !== '\\') {
      translated += c;
      continue;
    }
    const next = pattern[i + 1];
    if (next === undefined) {
      translated += '\\';
      break;
    }
    i += 1;
    if (next === 'i') translated += '[A-Za-z_:]';
    else if (next === 'I') translated += '[^A-Za-z_:]';
    else if (next === 'c') translated += '[A-Za-z0-9_:.\\-]';
    else if (next === 'C') translated += '[^A-Za-z0-9_:.\\-]';
    else translated += '\\' + next;
  }
  translated += ')$';
  try {
    return RE2JS.compile(translated);
  } catch {
    return undefined;
  }
}

/** An opening bracket, anything but a closing one, then `-[`. */
function hasClassSubtraction(pattern: string): boolean {
  for (let i = 0; i < pattern.length; i += 1) {
    if (pattern[i] !== '[') continue;
    const body = pattern.slice(i + 1);
    const end = body.indexOf(']');
    const inside = end < 0 ? body : body.slice(0, end);
    if (inside.includes('-[')) return true;
  }
  return false;
}
