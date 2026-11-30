// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

import type { Expr, MatchExpr, Target } from './expr.ts';
import type { Bag } from './function.ts';
import type { Value } from './value.ts';

type Key = string;

function keyOf(value: Value): Key | undefined {
  if (value.k === 'string') return `s:${value.s}`;
  if (value.k === 'anyUri') return `u:${value.s}`;
  if (value.k === 'integer') return `i:${value.i.toString()}`;
  if (value.k === 'boolean') return `b:${value.b ? '1' : '0'}`;
  return undefined;
}

interface Group {
  designator: number;
  byKey: Map<Key, number[]>;
  members: number[];
}

export class TargetIndex {
  private readonly groups: Group[];
  private readonly unkeyed: number[];
  readonly len: number;
  private constructor(groups: Group[], unkeyed: number[], len: number) {
    this.groups = groups;
    this.unkeyed = unkeyed;
    this.len = len;
  }

  static build(targets: Target[]): TargetIndex | undefined {
    const groups: Group[] = [];
    const unkeyed: number[] = [];
    let len = 0;
    for (const target of targets) {
      const child = len;
      len += 1;
      const keyed = keysOf(target);
      if (!keyed) {
        unkeyed.push(child);
        continue;
      }
      let at = groups.findIndex((g) => g.designator === keyed.designator);
      if (at < 0) {
        groups.push({ designator: keyed.designator, byKey: new Map(), members: [] });
        at = groups.length - 1;
      }
      const group = groups[at]!;
      group.members.push(child);
      for (const key of keyed.keys) {
        const children = group.byKey.get(key) ?? [];
        if (children[children.length - 1] !== child) children.push(child);
        group.byKey.set(key, children);
      }
    }
    const keyed = groups.reduce((n, g) => n + g.members.length, 0);
    if (keyed < 2) return undefined;
    return new TargetIndex(groups, unkeyed, len);
  }

  candidates(bag: (designator: number) => Bag): Set<number> {
    const set = new Set<number>();
    for (const child of this.unkeyed) set.add(child);
    for (const group of this.groups) {
      try {
        const values = bag(group.designator);
        for (const value of values.values) {
          const key = keyOf(value);
          if (key === undefined) continue;
          for (const child of group.byKey.get(key) ?? []) set.add(child);
        }
      } catch {
        for (const child of group.members) set.add(child);
      }
    }
    return set;
  }
}

function keysOf(target: Target): { designator: number; keys: Key[] } | undefined {
  for (const anyOf of target) {
    let designator: number | undefined;
    const keys: Key[] = [];
    let ok = true;
    for (const allOf of anyOf) {
      const found = qualifying(allOf);
      if (!found) {
        ok = false;
        break;
      }
      if (designator === undefined) designator = found.id;
      else if (designator !== found.id) {
        ok = false;
        break;
      }
      keys.push(found.key);
    }
    if (ok && designator !== undefined) return { designator, keys };
  }
  return undefined;
}

function qualifying(allOf: MatchExpr[]): { id: number; key: Key } | undefined {
  for (const match of allOf) {
    if (match.func.k !== 'equal') continue;
    const ty = match.func.ty;
    if (ty !== 'string' && ty !== 'anyURI' && ty !== 'integer' && ty !== 'boolean') continue;
    if (match.attribute.k !== 'designator' || match.attribute.mustBePresent) continue;
    if (match.literal.k !== 'literal') continue;
    const first = match.literal.bag.values[0];
    if (!first) continue;
    const key = keyOf(first);
    if (key === undefined) continue;
    return { id: match.attribute.id, key };
  }
  return undefined;
}

export type { Expr };
