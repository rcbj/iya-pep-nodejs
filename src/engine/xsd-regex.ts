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
 *   reference engine. Inside a character class, `\i` and `\c` become the
 *   class's members.
 * - `\d`, `\w` and `\s` are Unicode, as the Rust package's `regex` crate has
 *   them. RE2 reads them as ASCII, so they are written out as Unicode
 *   classes: `\d` is `\p{Nd}`, `\s` is the White_Space property, and `\w` is
 *   Alphabetic, marks, decimal digits, connector punctuation and the two
 *   join controls.
 * - Character class subtraction (`[a-z-[aeiou]]`) is refused rather than
 *   approximated. A negated escape inside a class (`[\W]`, `[\S]`, `[\I]`,
 *   `[\C]`) cannot be written as a union in RE2, so it is refused too. A
 *   refused pattern is an Indeterminate.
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

/**
 * The members of the `regex` crate's Unicode `\w`, as RE2 class items. The
 * Alphabetic property is the letters, `Nl` and Other_Alphabetic; the
 * Other_Alphabetic code points outside `M` are the circled and squared
 * Latin letters, listed here.
 */
const WORD_ITEMS =
  '\\p{L}\\p{M}\\p{Nd}\\p{Nl}\\p{Pc}\\x{200C}\\x{200D}' +
  '\\x{24B6}-\\x{24E9}\\x{1F130}-\\x{1F149}\\x{1F150}-\\x{1F169}\\x{1F170}-\\x{1F189}';

/** The members of the White_Space property, the `regex` crate's Unicode `\s`. */
const SPACE_ITEMS =
  '\\t\\n\\x0B\\f\\r \\x{85}\\x{A0}\\x{1680}\\x{2000}-\\x{200A}\\x{2028}\\x{2029}\\x{202F}\\x{205F}\\x{3000}';

const NAME_START_ITEMS = 'A-Za-z_:';
const NAME_ITEMS = 'A-Za-z0-9_:.\\-';

/** Translates for RE2; `undefined` when the pattern is refused. */
export function translateXsd(pattern: string): string | undefined {
  if (hasClassSubtraction(pattern)) return undefined;
  let out = '^(?:';
  let inClass = false;
  let classStart = 0;
  for (let i = 0; i < pattern.length; i += 1) {
    const c = pattern[i]!;
    if (c !== '\\') {
      if (!inClass && c === '[') {
        inClass = true;
        out += c;
        if (pattern[i + 1] === '^') {
          out += '^';
          i += 1;
        }
        classStart = out.length;
        continue;
      }
      // A `]` first in a class is a member, as RE2 and the regex crate read it.
      if (inClass && c === ']' && out.length > classStart) inClass = false;
      out += c;
      continue;
    }
    const next = pattern[i + 1];
    if (next === undefined) {
      out += '\\';
      break;
    }
    i += 1;
    if (inClass) {
      switch (next) {
        case 'i':
          out += NAME_START_ITEMS;
          break;
        case 'c':
          out += NAME_ITEMS;
          break;
        case 'd':
          out += '\\p{Nd}';
          break;
        case 'D':
          out += '\\P{Nd}';
          break;
        case 'w':
          out += WORD_ITEMS;
          break;
        case 's':
          out += SPACE_ITEMS;
          break;
        case 'I':
        case 'C':
        case 'W':
        case 'S':
          return undefined;
        default:
          out += '\\' + next;
      }
      continue;
    }
    switch (next) {
      case 'i':
        out += `[${NAME_START_ITEMS}]`;
        break;
      case 'I':
        out += `[^${NAME_START_ITEMS}]`;
        break;
      case 'c':
        out += `[${NAME_ITEMS}]`;
        break;
      case 'C':
        out += `[^${NAME_ITEMS}]`;
        break;
      case 'd':
        out += '\\p{Nd}';
        break;
      case 'D':
        out += '\\P{Nd}';
        break;
      case 'w':
        out += `[${WORD_ITEMS}]`;
        break;
      case 'W':
        out += `[^${WORD_ITEMS}]`;
        break;
      case 's':
        out += `[${SPACE_ITEMS}]`;
        break;
      case 'S':
        out += `[^${SPACE_ITEMS}]`;
        break;
      default:
        out += '\\' + next;
    }
  }
  return out + ')$';
}

/** Translates and compiles; `undefined` when the pattern is refused or invalid. */
export function compileXsd(pattern: string): XsdRegex | undefined {
  const translated = translateXsd(pattern);
  if (translated === undefined) return undefined;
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
