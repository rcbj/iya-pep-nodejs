// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

/**
 * XML Schema regular expressions, translated for `RegExp`.
 * An XML Schema regex is anchored. `\i \I \c \C` become ASCII classes.
 * Character class subtraction is refused.
 */

export function compileXsd(pattern: string): RegExp | undefined {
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
    return new RegExp(translated, 'u');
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
