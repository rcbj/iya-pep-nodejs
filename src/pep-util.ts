// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

/** A dotted property path's first segment. */
export function rootOf(property: string): string {
  const dot = property.indexOf('.');
  return dot < 0 ? property : property.slice(0, dot);
}
