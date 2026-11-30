// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

import type { Expr } from './expr.ts';
import { compileXsd, type XsdRegex } from './xsd-regex.ts';
import {
  type TypeName,
  type Value,
  FAMILY,
  I128_MIN,
  addMonths,
  addSeconds,
  compare,
  equal,
  fitI128,
  isOrdered,
  parse,
  typeName,
  valueText,
  write,
  x500Equal,
} from './value.ts';

export type StatusKind = 'missing-attribute' | 'syntax-error' | 'processing-error';

export class Indet extends Error {
  readonly status: StatusKind;
  constructor(status: StatusKind, message: string) {
    super(message);
    this.name = 'Indet';
    this.status = status;
  }
  static processing(message: string): Indet {
    return new Indet('processing-error', message);
  }
  static syntax(message: string): Indet {
    return new Indet('syntax-error', message);
  }
  static missing(message: string): Indet {
    return new Indet('missing-attribute', message);
  }
}

export function statusUri(status: StatusKind): string {
  return `urn:oasis:names:tc:xacml:1.0:status:${status}`;
}

export class Bag {
  readonly ty: TypeName;
  readonly values: Value[];
  constructor(ty: TypeName, values: Value[]) {
    this.ty = ty;
    this.values = values;
  }
  static empty(ty: TypeName): Bag {
    return new Bag(ty, []);
  }
  static one(ty: TypeName, value: Value): Bag {
    return new Bag(ty, [value]);
  }
  static boolean(b: boolean): Bag {
    return Bag.one('boolean', { k: 'boolean', b });
  }
  static fromVec(ty: TypeName, values: Value[]): Bag {
    return new Bag(ty, values);
  }
  get length(): number {
    return this.values.length;
  }
  single(): Value {
    if (this.values.length !== 1) throw Indet.processing('a single-value argument was given a bag of zero or several');
    return this.values[0]!;
  }
  asBoolean(): boolean {
    if (this.ty === 'boolean' && this.values.length === 1 && this.values[0]!.k === 'boolean') return this.values[0]!.b;
    throw Indet.processing('expected exactly one boolean');
  }
}

export type Pattern = { k: 'dynamic' } | { k: 'ready'; re: XsdRegex } | { k: 'invalid' };
export type Cmp = 'gt' | 'ge' | 'lt' | 'le';
export type Arith = 'add' | 'subtract' | 'multiply';
export type TextTest = 'contains' | 'startsWith' | 'endsWith';
export type HigherOrder = 'anyOf' | 'allOf' | 'anyOfAny' | 'allOfAll' | 'allOfAny' | 'anyOfAll';

export type Func =
  | { k: 'equal'; ty: TypeName }
  | { k: 'compare'; cmp: Cmp }
  | { k: 'makeBag'; ty: TypeName }
  | { k: 'bagSize' }
  | { k: 'oneAndOnly'; ty: TypeName }
  | { k: 'isIn' }
  | { k: 'intersection'; ty: TypeName }
  | { k: 'union'; ty: TypeName }
  | { k: 'atLeastOne' }
  | { k: 'subset' }
  | { k: 'setEquals' }
  | { k: 'and' }
  | { k: 'or' }
  | { k: 'not' }
  | { k: 'nOf' }
  | { k: 'integerArith'; op: Arith }
  | { k: 'integerAbs' }
  | { k: 'integerDivide' }
  | { k: 'integerMod' }
  | { k: 'doubleArith'; op: Arith }
  | { k: 'doubleAbs' }
  | { k: 'doubleDivide' }
  | { k: 'round' }
  | { k: 'floor' }
  | { k: 'doubleToInteger' }
  | { k: 'integerToDouble' }
  | { k: 'text'; test: TextTest }
  | { k: 'substring' }
  | { k: 'normalizeSpace' }
  | { k: 'normalizeToLowerCase' }
  | { k: 'concatenate' }
  | { k: 'stringFrom'; ty: TypeName }
  | { k: 'fromString'; ty: TypeName }
  | { k: 'temporalArith'; subject: TypeName; sign: number }
  | { k: 'regexpMatch'; ty: TypeName; pattern: Pattern }
  | { k: 'rfc822NameMatch' }
  | { k: 'x500NameMatch' }
  | { k: 'higherOrder'; kind: HigherOrder }
  | { k: 'map' }
  | { k: 'xpathNodeCount' };

const PREFIX = 'urn:oasis:names:tc:xacml:';

export function lookup(uri: string): Func | undefined {
  if (!uri.startsWith(PREFIX)) return undefined;
  const rest = uri.slice(PREFIX.length);
  const at = rest.indexOf(':function:');
  if (at < 0) return undefined;
  const version = rest.slice(0, at);
  const name = rest.slice(at + ':function:'.length);
  const found = byName(name);
  if (!found || found[1] !== version) return undefined;
  return found[0];
}

function byName(name: string): [Func, string] | undefined {
  const fixed: Record<string, [Func, string]> = {
    and: [{ k: 'and' }, '1.0'],
    or: [{ k: 'or' }, '1.0'],
    not: [{ k: 'not' }, '1.0'],
    'n-of': [{ k: 'nOf' }, '1.0'],
    'integer-add': [{ k: 'integerArith', op: 'add' }, '1.0'],
    'integer-subtract': [{ k: 'integerArith', op: 'subtract' }, '1.0'],
    'integer-multiply': [{ k: 'integerArith', op: 'multiply' }, '1.0'],
    'integer-abs': [{ k: 'integerAbs' }, '1.0'],
    'integer-divide': [{ k: 'integerDivide' }, '1.0'],
    'integer-mod': [{ k: 'integerMod' }, '1.0'],
    'double-add': [{ k: 'doubleArith', op: 'add' }, '1.0'],
    'double-subtract': [{ k: 'doubleArith', op: 'subtract' }, '1.0'],
    'double-multiply': [{ k: 'doubleArith', op: 'multiply' }, '1.0'],
    'double-abs': [{ k: 'doubleAbs' }, '1.0'],
    'double-divide': [{ k: 'doubleDivide' }, '1.0'],
    round: [{ k: 'round' }, '1.0'],
    floor: [{ k: 'floor' }, '1.0'],
    'double-to-integer': [{ k: 'doubleToInteger' }, '1.0'],
    'integer-to-double': [{ k: 'integerToDouble' }, '1.0'],
    'string-contains': [{ k: 'text', test: 'contains' }, '3.0'],
    'string-starts-with': [{ k: 'text', test: 'startsWith' }, '3.0'],
    'string-ends-with': [{ k: 'text', test: 'endsWith' }, '3.0'],
    'anyURI-contains': [{ k: 'text', test: 'contains' }, '3.0'],
    'anyURI-starts-with': [{ k: 'text', test: 'startsWith' }, '3.0'],
    'anyURI-ends-with': [{ k: 'text', test: 'endsWith' }, '3.0'],
    'string-substring': [{ k: 'substring' }, '3.0'],
    'anyURI-substring': [{ k: 'substring' }, '3.0'],
    'string-normalize-space': [{ k: 'normalizeSpace' }, '1.0'],
    'string-normalize-to-lower-case': [{ k: 'normalizeToLowerCase' }, '1.0'],
    'string-concatenate': [{ k: 'concatenate' }, '3.0'],
    'dateTime-add-dayTimeDuration': [{ k: 'temporalArith', subject: 'dateTime', sign: 1 }, '3.0'],
    'dateTime-add-yearMonthDuration': [{ k: 'temporalArith', subject: 'dateTime', sign: 1 }, '3.0'],
    'dateTime-subtract-dayTimeDuration': [{ k: 'temporalArith', subject: 'dateTime', sign: -1 }, '3.0'],
    'dateTime-subtract-yearMonthDuration': [{ k: 'temporalArith', subject: 'dateTime', sign: -1 }, '3.0'],
    'date-add-yearMonthDuration': [{ k: 'temporalArith', subject: 'date', sign: 1 }, '3.0'],
    'date-subtract-yearMonthDuration': [{ k: 'temporalArith', subject: 'date', sign: -1 }, '3.0'],
    'rfc822Name-match': [{ k: 'rfc822NameMatch' }, '1.0'],
    'x500Name-match': [{ k: 'x500NameMatch' }, '1.0'],
    'any-of': [{ k: 'higherOrder', kind: 'anyOf' }, '3.0'],
    'all-of': [{ k: 'higherOrder', kind: 'allOf' }, '3.0'],
    'any-of-any': [{ k: 'higherOrder', kind: 'anyOfAny' }, '3.0'],
    'all-of-all': [{ k: 'higherOrder', kind: 'allOfAll' }, '1.0'],
    'all-of-any': [{ k: 'higherOrder', kind: 'allOfAny' }, '1.0'],
    'any-of-all': [{ k: 'higherOrder', kind: 'anyOfAll' }, '1.0'],
    map: [{ k: 'map' }, '3.0'],
    'xpath-node-count': [{ k: 'xpathNodeCount' }, '3.0'],
  };
  const known = fixed[name];
  if (known) return known;
  if (name.startsWith('string-from-')) {
    const ty = familyType(name.slice('string-from-'.length));
    if (ty) return [{ k: 'stringFrom', ty }, '3.0'];
  }
  for (const ty of FAMILY) {
    const prefix = `${typeName(ty)}-`;
    if (!name.startsWith(prefix)) continue;
    const suffix = name.slice(prefix.length);
    const familyVersion = ty === 'dayTimeDuration' || ty === 'yearMonthDuration' ? '3.0' : '1.0';
    if (suffix === 'from-string') return [{ k: 'fromString', ty }, '3.0'];
    if (suffix === 'regexp-match') {
      if (ty === 'string') return [{ k: 'regexpMatch', ty, pattern: { k: 'dynamic' } }, '1.0'];
      if (ty === 'anyURI' || ty === 'rfc822Name' || ty === 'x500Name' || ty === 'dnsName' || ty === 'ipAddress') {
        return [{ k: 'regexpMatch', ty, pattern: { k: 'dynamic' } }, '2.0'];
      }
      return undefined;
    }
    if (suffix === 'equal') return [{ k: 'equal', ty }, familyVersion];
    if (suffix === 'greater-than' && isOrdered(ty)) return [{ k: 'compare', cmp: 'gt' }, familyVersion];
    if (suffix === 'greater-than-or-equal' && isOrdered(ty)) return [{ k: 'compare', cmp: 'ge' }, familyVersion];
    if (suffix === 'less-than' && isOrdered(ty)) return [{ k: 'compare', cmp: 'lt' }, familyVersion];
    if (suffix === 'less-than-or-equal' && isOrdered(ty)) return [{ k: 'compare', cmp: 'le' }, familyVersion];
    if (suffix === 'bag') return [{ k: 'makeBag', ty }, familyVersion];
    if (suffix === 'bag-size') return [{ k: 'bagSize' }, familyVersion];
    if (suffix === 'one-and-only') return [{ k: 'oneAndOnly', ty }, familyVersion];
    if (suffix === 'is-in') return [{ k: 'isIn' }, familyVersion];
    if (suffix === 'intersection') return [{ k: 'intersection', ty }, familyVersion];
    if (suffix === 'union') return [{ k: 'union', ty }, familyVersion];
    if (suffix === 'at-least-one-member-of') return [{ k: 'atLeastOne' }, familyVersion];
    if (suffix === 'subset') return [{ k: 'subset' }, familyVersion];
    if (suffix === 'set-equals') return [{ k: 'setEquals' }, familyVersion];
  }
  return undefined;
}

function familyType(name: string): TypeName | undefined {
  return FAMILY.find((ty) => ty === name);
}

export function isLazy(func: Func): boolean {
  return func.k === 'and' || func.k === 'or' || func.k === 'nOf' || func.k === 'higherOrder' || func.k === 'map';
}

export function returns(func: Func): TypeName | undefined {
  switch (func.k) {
    case 'equal':
    case 'compare':
    case 'isIn':
    case 'atLeastOne':
    case 'subset':
    case 'setEquals':
    case 'and':
    case 'or':
    case 'not':
    case 'nOf':
    case 'text':
    case 'regexpMatch':
    case 'rfc822NameMatch':
    case 'x500NameMatch':
    case 'higherOrder':
      return 'boolean';
    case 'makeBag':
    case 'oneAndOnly':
    case 'intersection':
    case 'union':
    case 'fromString':
      return func.ty;
    case 'bagSize':
    case 'integerArith':
    case 'integerAbs':
    case 'integerDivide':
    case 'integerMod':
    case 'doubleToInteger':
    case 'xpathNodeCount':
      return 'integer';
    case 'doubleArith':
    case 'doubleAbs':
    case 'doubleDivide':
    case 'round':
    case 'floor':
    case 'integerToDouble':
      return 'double';
    case 'substring':
    case 'normalizeSpace':
    case 'normalizeToLowerCase':
    case 'concatenate':
    case 'stringFrom':
      return 'string';
    case 'temporalArith':
      return func.subject;
    case 'map':
      return undefined;
  }
}

function arity(args: Bag[], n: number): void {
  if (args.length !== n) throw Indet.processing('a function was given the wrong number of arguments');
}

function integer(v: Value): bigint {
  if (v.k !== 'integer') throw Indet.processing('expected an integer');
  return v.i;
}

function double(v: Value): number {
  if (v.k !== 'double') throw Indet.processing('expected a double');
  return v.d;
}

function text(v: Value): string {
  const s = valueText(v);
  if (s === undefined) throw Indet.processing('expected a string');
  return s;
}

function contains(values: Value[], candidate: Value): boolean {
  return values.some((v) => equal(v, candidate));
}

function subset(left: Value[], right: Value[]): boolean {
  return left.every((v) => contains(right, v));
}

function stringBag(s: string): Bag {
  return Bag.one('string', { k: 'string', s });
}

export function call(func: Func, args: Bag[]): Bag {
  switch (func.k) {
    case 'equal': {
      arity(args, 2);
      return Bag.boolean(equal(args[0]!.single(), args[1]!.single()));
    }
    case 'compare': {
      arity(args, 2);
      const order = compare(args[0]!.single(), args[1]!.single());
      if (order === null) throw Indet.processing('the two values are not comparable');
      const yes =
        func.cmp === 'gt' ? order === 1 : func.cmp === 'ge' ? order !== -1 : func.cmp === 'lt' ? order === -1 : order !== 1;
      return Bag.boolean(yes);
    }
    case 'makeBag': {
      const values = args.map((a) => a.single());
      return Bag.fromVec(func.ty, values);
    }
    case 'bagSize': {
      arity(args, 1);
      return Bag.one('integer', { k: 'integer', i: BigInt(args[0]!.length) });
    }
    case 'oneAndOnly': {
      arity(args, 1);
      if (args[0]!.length === 0) throw Indet.missing('one-and-only was given an empty bag');
      return Bag.one(func.ty, args[0]!.single());
    }
    case 'isIn': {
      arity(args, 2);
      return Bag.boolean(contains(args[1]!.values, args[0]!.single()));
    }
    case 'intersection': {
      arity(args, 2);
      const out: Value[] = [];
      for (const v of args[0]!.values) {
        if (contains(args[1]!.values, v) && !contains(out, v)) out.push(v);
      }
      return Bag.fromVec(func.ty, out);
    }
    case 'union': {
      arity(args, 2);
      const out: Value[] = [];
      for (const arg of args) {
        for (const v of arg.values) if (!contains(out, v)) out.push(v);
      }
      return Bag.fromVec(func.ty, out);
    }
    case 'atLeastOne': {
      arity(args, 2);
      return Bag.boolean(args[0]!.values.some((v) => contains(args[1]!.values, v)));
    }
    case 'subset': {
      arity(args, 2);
      return Bag.boolean(subset(args[0]!.values, args[1]!.values));
    }
    case 'setEquals': {
      arity(args, 2);
      return Bag.boolean(subset(args[0]!.values, args[1]!.values) && subset(args[1]!.values, args[0]!.values));
    }
    case 'not': {
      arity(args, 1);
      const v = args[0]!.single();
      if (v.k !== 'boolean') throw Indet.processing('not expects a boolean');
      return Bag.boolean(!v.b);
    }
    case 'integerArith': {
      arity(args, 2);
      const a = integer(args[0]!.single());
      const b = integer(args[1]!.single());
      const result = func.op === 'add' ? fitI128(a + b) : func.op === 'subtract' ? fitI128(a - b) : fitI128(a * b);
      if (result === undefined) throw Indet.processing('integer arithmetic overflowed 128 bits');
      return Bag.one('integer', { k: 'integer', i: result });
    }
    case 'integerAbs': {
      arity(args, 1);
      const a = integer(args[0]!.single());
      const result = a === I128_MIN ? undefined : a < 0n ? -a : a;
      if (result === undefined) throw Indet.processing('integer arithmetic overflowed 128 bits');
      return Bag.one('integer', { k: 'integer', i: result });
    }
    case 'integerDivide':
    case 'integerMod': {
      arity(args, 2);
      const a = integer(args[0]!.single());
      const b = integer(args[1]!.single());
      if (b === 0n) throw Indet.processing('division by zero');
      if (a === I128_MIN && b === -1n) {
        if (func.k === 'integerDivide') throw Indet.processing('integer arithmetic overflowed 128 bits');
        return Bag.one('integer', { k: 'integer', i: 0n });
      }
      const result = func.k === 'integerDivide' ? a / b : a % b;
      return Bag.one('integer', { k: 'integer', i: result });
    }
    case 'doubleArith': {
      arity(args, 2);
      const a = double(args[0]!.single());
      const b = double(args[1]!.single());
      const result = func.op === 'add' ? a + b : func.op === 'subtract' ? a - b : a * b;
      return Bag.one('double', { k: 'double', d: result });
    }
    case 'doubleAbs':
    case 'round':
    case 'floor': {
      arity(args, 1);
      const a = double(args[0]!.single());
      let result: number;
      if (func.k === 'doubleAbs') result = Math.abs(a);
      else if (func.k === 'floor') result = Math.floor(a);
      else if (!Number.isFinite(a)) result = a;
      else {
        const floor = Math.floor(a);
        const difference = a - floor;
        if (difference > 0.5 || (difference === 0.5 && floor % 2 !== 0)) result = floor + 1;
        else result = floor;
      }
      return Bag.one('double', { k: 'double', d: result });
    }
    case 'doubleDivide': {
      arity(args, 2);
      const a = double(args[0]!.single());
      const b = double(args[1]!.single());
      if (b === 0) throw Indet.processing('division by zero');
      return Bag.one('double', { k: 'double', d: a / b });
    }
    case 'doubleToInteger': {
      arity(args, 1);
      const t = Math.trunc(double(args[0]!.single()));
      if (!Number.isFinite(t) || Math.abs(t) >= 1.7e38) throw Indet.processing('double-to-integer cannot convert this value');
      return Bag.one('integer', { k: 'integer', i: BigInt(t) });
    }
    case 'integerToDouble': {
      arity(args, 1);
      return Bag.one('double', { k: 'double', d: Number(integer(args[0]!.single())) });
    }
    case 'text': {
      arity(args, 2);
      const needle = text(args[0]!.single());
      const haystack = text(args[1]!.single());
      const yes =
        func.test === 'contains'
          ? haystack.includes(needle)
          : func.test === 'startsWith'
            ? haystack.startsWith(needle)
            : haystack.endsWith(needle);
      return Bag.boolean(yes);
    }
    case 'substring': {
      arity(args, 3);
      return stringBag(substring(text(args[0]!.single()), integer(args[1]!.single()), integer(args[2]!.single())));
    }
    case 'normalizeSpace':
    case 'normalizeToLowerCase': {
      arity(args, 1);
      const s = text(args[0]!.single());
      return stringBag(func.k === 'normalizeSpace' ? rustTrimText(s) : s.toLowerCase());
    }
    case 'concatenate': {
      let out = '';
      for (const arg of args) out += text(arg.single());
      return stringBag(out);
    }
    case 'stringFrom': {
      arity(args, 1);
      const written = write(func.ty, args[0]!.single());
      if (written === undefined) throw Indet.processing('the value is not of the type');
      return stringBag(written);
    }
    case 'fromString': {
      arity(args, 1);
      const parsed = parse(func.ty, text(args[0]!.single()));
      if (parsed === undefined) throw Indet.syntax('not a valid lexical form');
      return Bag.one(func.ty, parsed);
    }
    case 'temporalArith': {
      arity(args, 2);
      const left = args[0]!.single();
      if (left.k !== 'temporal') throw Indet.processing('expected a date or dateTime');
      const right = args[1]!.single();
      let result;
      if (right.k === 'yearMonth') {
        const months = right.m * BigInt(func.sign);
        result = addMonths(left.t, months);
      } else if (right.k === 'dayTime') result = addSeconds(left.t, func.sign * right.s);
      else throw Indet.processing('expected a duration');
      if (!result) throw Indet.processing('the date is out of range');
      return Bag.one(func.subject, { k: 'temporal', t: result });
    }
    case 'regexpMatch': {
      arity(args, 2);
      const source = text(args[0]!.single());
      const subject = write(func.ty, args[1]!.single());
      if (subject === undefined) throw Indet.processing('the value is not of the type');
      let matched: boolean;
      if (func.pattern.k === 'ready') matched = func.pattern.re.test(subject);
      else if (func.pattern.k === 'invalid') throw Indet.processing('the regular expression is refused or invalid');
      else {
        const re = compileXsd(source);
        if (!re) throw Indet.processing('the regular expression is refused or invalid');
        matched = re.test(subject);
      }
      return Bag.boolean(matched);
    }
    case 'rfc822NameMatch': {
      arity(args, 2);
      const pattern = text(args[0]!.single());
      const name = args[1]!.single();
      if (name.k !== 'rfc822') throw Indet.processing('expected an rfc822Name');
      const at = pattern.lastIndexOf('@');
      let matched: boolean;
      if (at >= 0) matched = pattern.slice(0, at) === name.local && pattern.slice(at + 1).toLowerCase() === name.domain;
      else if (pattern.startsWith('.')) matched = name.domain.endsWith(pattern.toLowerCase());
      else matched = name.domain === pattern.toLowerCase();
      return Bag.boolean(matched);
    }
    case 'x500NameMatch': {
      arity(args, 2);
      const pattern = args[0]!.single();
      const subject = args[1]!.single();
      if (pattern.k !== 'x500' || subject.k !== 'x500') throw Indet.processing('expected two x500Names');
      const matched =
        pattern.rdns.length <= subject.rdns.length &&
        x500Equal(pattern.rdns, subject.rdns.slice(subject.rdns.length - pattern.rdns.length));
      return Bag.boolean(matched);
    }
    case 'xpathNodeCount':
      throw Indet.processing('XPath is not evaluated by this engine');
    case 'and':
    case 'or':
    case 'nOf':
    case 'higherOrder':
    case 'map':
      throw Indet.processing('a lazy function cannot be applied to values');
  }
}

function substring(subject: string, from: bigint, to: bigint): string {
  const units = utf16(subject);
  const len = BigInt(units.length);
  const end = to === -1n ? len : to;
  if (from < 0n || from > len || end > len || (to !== -1n && to < from)) {
    throw Indet.processing('substring indices out of range');
  }
  const start = Number(from);
  const stop = Number(end > from ? end : from);
  return fromUtf16Lossy(units.slice(start, stop));
}

function utf16(s: string): number[] {
  const out: number[] = [];
  for (let i = 0; i < s.length; i += 1) out.push(s.charCodeAt(i));
  return out;
}

function fromUtf16Lossy(units: number[]): string {
  let out = '';
  for (let i = 0; i < units.length; i += 1) {
    const u = units[i]!;
    const high = u >= 0xd800 && u <= 0xdbff;
    const low = u >= 0xdc00 && u <= 0xdfff;
    if (high && i + 1 < units.length) {
      const n = units[i + 1]!;
      if (n >= 0xdc00 && n <= 0xdfff) {
        out += String.fromCharCode(u, n);
        i += 1;
        continue;
      }
    }
    if (high || low) out += '\uFFFD';
    else out += String.fromCharCode(u);
  }
  return out;
}

function rustTrimText(s: string): string {
  let a = 0;
  let b = s.length;
  const ws = (i: number): boolean => {
    const cp = s.charCodeAt(i);
    return (
      cp === 0x09 ||
      cp === 0x0a ||
      cp === 0x0b ||
      cp === 0x0c ||
      cp === 0x0d ||
      cp === 0x20 ||
      cp === 0x85 ||
      cp === 0xa0 ||
      cp === 0x1680 ||
      (cp >= 0x2000 && cp <= 0x200a) ||
      cp === 0x2028 ||
      cp === 0x2029 ||
      cp === 0x202f ||
      cp === 0x205f ||
      cp === 0x3000
    );
  };
  while (a < b && ws(a)) a += 1;
  while (b > a && ws(b - 1)) b -= 1;
  return s.slice(a, b);
}

export function callLazy(func: Func, args: Expr[], evalExpr: (expr: Expr) => Bag): Bag {
  if (func.k === 'and') {
    for (const arg of args) if (!evalExpr(arg).asBoolean()) return Bag.boolean(false);
    return Bag.boolean(true);
  }
  if (func.k === 'or') {
    for (const arg of args) if (evalExpr(arg).asBoolean()) return Bag.boolean(true);
    return Bag.boolean(false);
  }
  if (func.k === 'nOf') {
    const first = args[0];
    if (!first) throw Indet.processing('n-of needs its count');
    const count = evalExpr(first);
    if (!(count.ty === 'integer' && count.values.length === 1 && count.values[0]!.k === 'integer')) {
      throw Indet.processing("n-of's count must be one integer");
    }
    const needed = count.values[0]!.i;
    const rest = args.slice(1);
    if (needed < 0n || needed > BigInt(rest.length)) throw Indet.processing("n-of's count cannot be satisfied");
    let found = 0n;
    for (const arg of rest) {
      if (found >= needed) break;
      if (evalExpr(arg).asBoolean()) found += 1n;
    }
    return Bag.boolean(found >= needed);
  }
  if (func.k === 'higherOrder') {
    const applied = functionArgument(args);
    if (args.length !== 3) throw Indet.processing('a higher-order function takes a function and two arguments');
    return Bag.boolean(quantify(func.kind, applied, evalExpr(args[1]!), evalExpr(args[2]!)));
  }
  if (func.k === 'map') {
    const applied = functionArgument(args);
    const bags = args.slice(1).map((arg) => evalExpr(arg));
    const target = bags.pop();
    if (!target) throw Indet.processing('map takes a function and a bag');
    let resultType: TypeName | undefined;
    const values: Value[] = [];
    for (const candidate of target.values) {
      bags.push(Bag.one(target.ty, candidate));
      const produced = call(applied, bags);
      bags.pop();
      values.push(produced.single());
      resultType = produced.ty;
    }
    const ty = resultType ?? returns(applied) ?? target.ty;
    return Bag.fromVec(ty, values);
  }
  throw Indet.processing('not a lazy function');
}

function functionArgument(args: Expr[]): Func {
  const first = args[0];
  if (first && first.k === 'function') return first.func;
  throw Indet.processing('a higher-order function needs a <Function> first');
}

function applyPair(func: Func, left: [TypeName, Value], right: [TypeName, Value]): boolean {
  if (isLazy(func)) throw Indet.processing('a lazy function cannot be applied to values');
  return call(func, [Bag.one(left[0], left[1]), Bag.one(right[0], right[1])]).asBoolean();
}

function quantify(kind: HigherOrder, func: Func, a: Bag, b: Bag): boolean {
  const pair = (x: Value, y: Value): boolean => applyPair(func, [a.ty, x], [b.ty, y]);
  if (kind === 'anyOf' || kind === 'allOf') {
    const valueFirst = a.length === 1 && b.length !== 1;
    const single = valueFirst ? a : b;
    const many = valueFirst ? b : a;
    const one = single.values[0];
    if (!one) throw Indet.processing('any-of and all-of need one value against a bag');
    let any = false;
    let all = true;
    for (const candidate of many.values) {
      const result = valueFirst ? applyPair(func, [single.ty, one], [many.ty, candidate]) : applyPair(func, [many.ty, candidate], [single.ty, one]);
      any = any || result;
      all = all && result;
    }
    return kind === 'anyOf' ? any : all;
  }
  if (kind === 'anyOfAny') return a.values.some((x) => b.values.some((y) => pair(x, y)));
  if (kind === 'allOfAll') return a.values.every((x) => b.values.every((y) => pair(x, y)));
  if (kind === 'allOfAny') return a.values.every((x) => b.values.some((y) => pair(x, y)));
  return b.values.every((y) => a.values.some((x) => pair(x, y)));
}

export function precompile(func: Func, first: Expr | undefined): Func {
  if (func.k === 'regexpMatch' && func.pattern.k === 'dynamic' && first?.k === 'literal') {
    const values = first.bag.values;
    if (values.length === 1 && values[0]!.k === 'string') {
      const re = compileXsd(values[0]!.s);
      return { k: 'regexpMatch', ty: func.ty, pattern: re ? { k: 'ready', re } : { k: 'invalid' } };
    }
  }
  return func;
}
