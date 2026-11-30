// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

/** Datatypes: lexical form to value, canonical form, equality and order. */

export const I128_MIN = -(1n << 127n);
export const I128_MAX = (1n << 127n) - 1n;
const I64_MIN = -9223372036854775808n;
const I64_MAX = 9223372036854775807n;
const MAX_YEAR = 999_999_999n;

export type TypeName =
  | 'string'
  | 'boolean'
  | 'integer'
  | 'double'
  | 'time'
  | 'date'
  | 'dateTime'
  | 'dayTimeDuration'
  | 'yearMonthDuration'
  | 'anyURI'
  | 'hexBinary'
  | 'base64Binary'
  | 'rfc822Name'
  | 'x500Name'
  | 'dnsName'
  | 'ipAddress'
  | 'xpathExpression'
  | 'other';

const XS = 'http://www.w3.org/2001/XMLSchema#';
const LEGACY_XQ = 'http://www.w3.org/TR/2002/WD-xquery-operators-20020816#';

export const FAMILY: TypeName[] = [
  'string',
  'boolean',
  'integer',
  'double',
  'time',
  'date',
  'dateTime',
  'dayTimeDuration',
  'yearMonthDuration',
  'anyURI',
  'hexBinary',
  'base64Binary',
  'rfc822Name',
  'x500Name',
  'dnsName',
  'ipAddress',
];

export function typeFromUri(uri: string): TypeName {
  if (uri.startsWith(XS)) {
    switch (uri.slice(XS.length)) {
      case 'string':
        return 'string';
      case 'boolean':
        return 'boolean';
      case 'integer':
        return 'integer';
      case 'double':
        return 'double';
      case 'time':
        return 'time';
      case 'date':
        return 'date';
      case 'dateTime':
        return 'dateTime';
      case 'dayTimeDuration':
        return 'dayTimeDuration';
      case 'yearMonthDuration':
        return 'yearMonthDuration';
      case 'anyURI':
        return 'anyURI';
      case 'hexBinary':
        return 'hexBinary';
      case 'base64Binary':
        return 'base64Binary';
      default:
        return 'other';
    }
  }
  switch (uri) {
    case 'urn:oasis:names:tc:xacml:1.0:data-type:rfc822Name':
      return 'rfc822Name';
    case 'urn:oasis:names:tc:xacml:1.0:data-type:x500Name':
      return 'x500Name';
    case 'urn:oasis:names:tc:xacml:2.0:data-type:dnsName':
      return 'dnsName';
    case 'urn:oasis:names:tc:xacml:2.0:data-type:ipAddress':
      return 'ipAddress';
    case 'urn:oasis:names:tc:xacml:3.0:data-type:xpathExpression':
      return 'xpathExpression';
    default:
      if (uri.startsWith(LEGACY_XQ)) {
        const name = uri.slice(LEGACY_XQ.length);
        if (name === 'dayTimeDuration') return 'dayTimeDuration';
        if (name === 'yearMonthDuration') return 'yearMonthDuration';
      }
      return 'other';
  }
}

export function typeUri(ty: TypeName): string | undefined {
  switch (ty) {
    case 'string':
      return 'http://www.w3.org/2001/XMLSchema#string';
    case 'boolean':
      return 'http://www.w3.org/2001/XMLSchema#boolean';
    case 'integer':
      return 'http://www.w3.org/2001/XMLSchema#integer';
    case 'double':
      return 'http://www.w3.org/2001/XMLSchema#double';
    case 'time':
      return 'http://www.w3.org/2001/XMLSchema#time';
    case 'date':
      return 'http://www.w3.org/2001/XMLSchema#date';
    case 'dateTime':
      return 'http://www.w3.org/2001/XMLSchema#dateTime';
    case 'dayTimeDuration':
      return 'http://www.w3.org/2001/XMLSchema#dayTimeDuration';
    case 'yearMonthDuration':
      return 'http://www.w3.org/2001/XMLSchema#yearMonthDuration';
    case 'anyURI':
      return 'http://www.w3.org/2001/XMLSchema#anyURI';
    case 'hexBinary':
      return 'http://www.w3.org/2001/XMLSchema#hexBinary';
    case 'base64Binary':
      return 'http://www.w3.org/2001/XMLSchema#base64Binary';
    case 'rfc822Name':
      return 'urn:oasis:names:tc:xacml:1.0:data-type:rfc822Name';
    case 'x500Name':
      return 'urn:oasis:names:tc:xacml:1.0:data-type:x500Name';
    case 'dnsName':
      return 'urn:oasis:names:tc:xacml:2.0:data-type:dnsName';
    case 'ipAddress':
      return 'urn:oasis:names:tc:xacml:2.0:data-type:ipAddress';
    case 'xpathExpression':
      return 'urn:oasis:names:tc:xacml:3.0:data-type:xpathExpression';
    default:
      return undefined;
  }
}

export function typeName(ty: TypeName): string {
  return ty === 'other' ? '' : ty;
}

export function isOrdered(ty: TypeName): boolean {
  return (
    ty === 'string' ||
    ty === 'integer' ||
    ty === 'double' ||
    ty === 'time' ||
    ty === 'date' ||
    ty === 'dateTime' ||
    ty === 'dayTimeDuration' ||
    ty === 'yearMonthDuration'
  );
}

export function canonicalUri(uri: string): string {
  const ty = typeFromUri(uri);
  if (ty === 'dayTimeDuration' || ty === 'yearMonthDuration') return typeUri(ty) ?? uri;
  return uri;
}

export type Shape = 'date' | 'time' | 'dateTime';

export interface Temporal {
  shape: Shape;
  year: number;
  month: number;
  day: number;
  hour: number;
  minute: number;
  second: number;
  tz: number | undefined;
}

export interface Ports {
  low: number | undefined;
  high: number | undefined;
}

export interface Rdn {
  attribute: string;
  value: string;
}

export interface IpAddress {
  address: string;
  mask: string | undefined;
  ports: Ports;
}

export type Value =
  | { k: 'string'; s: string }
  | { k: 'boolean'; b: boolean }
  | { k: 'integer'; i: bigint }
  | { k: 'double'; d: number }
  | { k: 'temporal'; t: Temporal }
  | { k: 'yearMonth'; m: bigint }
  | { k: 'dayTime'; s: number }
  | { k: 'anyUri'; s: string }
  | { k: 'hex'; bytes: Uint8Array }
  | { k: 'base64'; bytes: Uint8Array }
  | { k: 'rfc822'; local: string; domain: string }
  | { k: 'x500'; rdns: Rdn[] }
  | { k: 'dns'; host: string; ports: Ports }
  | { k: 'ip'; ip: IpAddress }
  | { k: 'xpath'; s: string };

export function valueText(v: Value): string | undefined {
  if (v.k === 'string' || v.k === 'anyUri') return v.s;
  return undefined;
}

export function parse(ty: TypeName, lexical: string): Value | undefined {
  const text = rustTrim(lexical);
  switch (ty) {
    case 'string':
      return { k: 'string', s: lexical };
    case 'boolean':
      if (text === 'true' || text === '1') return { k: 'boolean', b: true };
      if (text === 'false' || text === '0') return { k: 'boolean', b: false };
      return undefined;
    case 'integer': {
      const i = parseInteger(text);
      return i === undefined ? undefined : { k: 'integer', i };
    }
    case 'double': {
      const d = parseDouble(text);
      return d === undefined ? undefined : { k: 'double', d };
    }
    case 'date': {
      const t = parseTemporal(text, 'date');
      return t === undefined ? undefined : { k: 'temporal', t };
    }
    case 'time': {
      const t = parseTemporal(text, 'time');
      return t === undefined ? undefined : { k: 'temporal', t };
    }
    case 'dateTime': {
      const t = parseTemporal(text, 'dateTime');
      return t === undefined ? undefined : { k: 'temporal', t };
    }
    case 'yearMonthDuration': {
      const m = parseYearMonth(text);
      return m === undefined ? undefined : { k: 'yearMonth', m };
    }
    case 'dayTimeDuration': {
      const s = parseDayTime(text);
      return s === undefined ? undefined : { k: 'dayTime', s };
    }
    case 'anyURI':
      return { k: 'anyUri', s: text };
    case 'hexBinary': {
      const bytes = parseHex(text);
      return bytes === undefined ? undefined : { k: 'hex', bytes };
    }
    case 'base64Binary': {
      const bytes = parseBase64(lexical);
      return bytes === undefined ? undefined : { k: 'base64', bytes };
    }
    case 'rfc822Name':
      return parseRfc822(text);
    case 'x500Name': {
      const rdns = parseX500(text);
      return rdns === undefined ? undefined : { k: 'x500', rdns };
    }
    case 'dnsName':
      return parseDns(text);
    case 'ipAddress':
      return parseIp(text);
    case 'xpathExpression':
      return { k: 'xpath', s: text };
    default:
      return undefined;
  }
}

function allDigits(text: string): boolean {
  return text.length > 0 && /^[0-9]+$/.test(text);
}

function parseInteger(text: string): bigint | undefined {
  const digits = text.startsWith('+') || text.startsWith('-') ? text.slice(1) : text;
  if (!allDigits(digits)) return undefined;
  const body = text.startsWith('+') ? text.slice(1) : text;
  let n: bigint;
  try {
    n = BigInt(body);
  } catch {
    return undefined;
  }
  if (n < I128_MIN || n > I128_MAX) return undefined;
  return n;
}

function parseDouble(text: string): number | undefined {
  if (text === 'INF' || text === '+INF') return Infinity;
  if (text === '-INF') return -Infinity;
  if (text === 'NaN') return NaN;
  if (!/^[+-]?([0-9]+(\.[0-9]*)?|\.[0-9]+)([eE][+-]?[0-9]+)?$/.test(text)) return undefined;
  const n = Number(text);
  if (Number.isNaN(n)) return undefined;
  return n;
}

function digitsN(text: string, n: number): [number, string] | undefined {
  if (text.length < n) return undefined;
  const head = text.slice(0, n);
  if (!allDigits(head)) return undefined;
  return [Number(head), text.slice(n)];
}

function parseTimezone(text: string): number | undefined | null {
  if (text.length === 0) return undefined;
  if (text === 'Z') return 0;
  const sign = text[0] === '+' ? 1 : text[0] === '-' ? -1 : 0;
  if (sign === 0) return null;
  const hours = digitsN(text.slice(1), 2);
  if (!hours || !hours[1].startsWith(':')) return null;
  const minutes = digitsN(hours[1].slice(1), 2);
  if (!minutes || minutes[1].length !== 0) return null;
  return sign * (hours[0] * 60 + minutes[0]);
}

function parseDatePart(text: string): [number, number, number, string] | undefined {
  let negative = false;
  let rest = text;
  if (rest.startsWith('-')) {
    negative = true;
    rest = rest.slice(1);
  }
  let yearLen = 0;
  while (yearLen < rest.length && rest[yearLen]! >= '0' && rest[yearLen]! <= '9') yearLen += 1;
  if (yearLen < 4) return undefined;
  const year = Number(rest.slice(0, yearLen));
  if (!Number.isSafeInteger(year) || year > Number(MAX_YEAR)) return undefined;
  rest = rest.slice(yearLen);
  if (!rest.startsWith('-')) return undefined;
  const month = digitsN(rest.slice(1), 2);
  if (!month || !month[1].startsWith('-')) return undefined;
  const day = digitsN(month[1].slice(1), 2);
  if (!day) return undefined;
  return [negative ? -year : year, month[0], day[0], day[1]];
}

function parseTimePart(text: string): [number, number, number, string] | undefined {
  const hour = digitsN(text, 2);
  if (!hour || !hour[1].startsWith(':')) return undefined;
  const minute = digitsN(hour[1].slice(1), 2);
  if (!minute || !minute[1].startsWith(':')) return undefined;
  const rest = minute[1].slice(1);
  if (rest.length < 2 || !allDigits(rest.slice(0, 2))) return undefined;
  let end = 2;
  if (rest.startsWith('.', 2)) {
    let fraction = 0;
    while (end + 1 + fraction < rest.length && rest[end + 1 + fraction]! >= '0' && rest[end + 1 + fraction]! <= '9') {
      fraction += 1;
    }
    if (fraction === 0) return undefined;
    end = 3 + fraction;
  }
  const second = Number(rest.slice(0, end));
  if (Number.isNaN(second)) return undefined;
  return [hour[0], minute[0], second, rest.slice(end)];
}

function parseTemporal(text: string, shape: Shape): Temporal | undefined {
  let year = 1970;
  let month = 1;
  let day = 1;
  let hour = 0;
  let minute = 0;
  let second = 0;
  let rest = text;
  if (shape === 'date' || shape === 'dateTime') {
    const date = parseDatePart(text);
    if (!date) return undefined;
    year = date[0];
    month = date[1];
    day = date[2];
    rest = date[3];
  }
  if (shape === 'dateTime') {
    if (!rest.startsWith('T')) return undefined;
    const time = parseTimePart(rest.slice(1));
    if (!time) return undefined;
    hour = time[0];
    minute = time[1];
    second = time[2];
    rest = time[3];
  }
  if (shape === 'time') {
    const time = parseTimePart(text);
    if (!time) return undefined;
    hour = time[0];
    minute = time[1];
    second = time[2];
    rest = time[3];
  }
  const tz = parseTimezone(rest);
  if (tz === null) return undefined;
  if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 24 || minute > 59 || second >= 61) return undefined;
  return { shape, year, month, day, hour, minute, second, tz };
}

function fitI64(n: bigint): bigint | undefined {
  return n >= I64_MIN && n <= I64_MAX ? n : undefined;
}

function parseYearMonth(text: string): bigint | undefined {
  let negative = false;
  let rest = text;
  if (rest.startsWith('-')) {
    negative = true;
    rest = rest.slice(1);
  }
  if (!rest.startsWith('P')) return undefined;
  rest = rest.slice(1);
  let months = 0n;
  let any = false;
  for (const [unit, scale] of [
    ['Y', 12n],
    ['M', 1n],
  ] as const) {
    let n = 0;
    while (n < rest.length && rest[n]! >= '0' && rest[n]! <= '9') n += 1;
    if (n > 0 && rest[n] === unit) {
      const value = BigInt(rest.slice(0, n));
      const added = fitI64(months + value * scale);
      if (added === undefined) return undefined;
      months = added;
      rest = rest.slice(n + 1);
      any = true;
    }
  }
  if (!any || rest.length !== 0) return undefined;
  return negative ? -months : months;
}

function parseDayTime(text: string): number | undefined {
  let negative = false;
  let rest = text;
  if (rest.startsWith('-')) {
    negative = true;
    rest = rest.slice(1);
  }
  if (!rest.startsWith('P')) return undefined;
  rest = rest.slice(1);
  let seconds = 0;
  let any = false;
  const take = (unit: string, scale: number, fraction: boolean): boolean => {
    let n = 0;
    while (n < rest.length && rest[n]! >= '0' && rest[n]! <= '9') n += 1;
    if (n === 0) return true;
    let end = n;
    if (fraction && rest[n] === '.') {
      let f = 0;
      while (n + 1 + f < rest.length && rest[n + 1 + f]! >= '0' && rest[n + 1 + f]! <= '9') f += 1;
      if (f === 0) return true;
      end = n + 1 + f;
    }
    if (rest[end] !== unit) return true;
    const value = fraction ? Number(rest.slice(0, end)) : Number(rest.slice(0, end));
    if (Number.isNaN(value)) return false;
    seconds += value * scale;
    any = true;
    rest = rest.slice(end + 1);
    return true;
  };
  if (!take('D', 86400, false)) return undefined;
  if (rest.startsWith('T')) {
    if (rest.length === 1) return undefined;
    rest = rest.slice(1);
    if (!take('H', 3600, false) || !take('M', 60, false) || !take('S', 1, true)) return undefined;
  }
  if (!any || rest.length !== 0) return undefined;
  return negative ? -seconds : seconds;
}

function parseHex(text: string): Uint8Array | undefined {
  if (text.length % 2 !== 0) return undefined;
  const out = new Uint8Array(text.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    const byte = Number.parseInt(text.slice(i * 2, i * 2 + 2), 16);
    if (!Number.isFinite(byte) || text.slice(i * 2, i * 2 + 2).length !== 2) return undefined;
    if (!/^[0-9A-Fa-f]{2}$/.test(text.slice(i * 2, i * 2 + 2))) return undefined;
    out[i] = byte;
  }
  return out;
}

function sextet(b: number): number | undefined {
  if (b >= 65 && b <= 90) return b - 65;
  if (b >= 97 && b <= 122) return b - 97 + 26;
  if (b >= 48 && b <= 57) return b - 48 + 52;
  if (b === 43) return 62;
  if (b === 47) return 63;
  return undefined;
}

function parseBase64(lexical: string): Uint8Array | undefined {
  const text: number[] = [];
  for (const c of lexical) {
    if (!isRustWsChar(c)) text.push(c.charCodeAt(0));
  }
  if (text.length % 4 !== 0) return undefined;
  let bodyLen = 0;
  for (let i = text.length - 1; i >= 0; i -= 1) {
    if (text[i] !== 61) {
      bodyLen = i + 1;
      break;
    }
  }
  if (text.length - bodyLen > 2) return undefined;
  const out: number[] = [];
  let buffer = 0;
  let bits = 0;
  for (let i = 0; i < bodyLen; i += 1) {
    const s = sextet(text[i]!);
    if (s === undefined) return undefined;
    buffer = (buffer << 6) | s;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push((buffer >> bits) & 0xff);
      buffer &= (1 << bits) - 1;
    }
  }
  return Uint8Array.from(out);
}

function hasSpaceOrAt(text: string): boolean {
  for (const c of text) {
    if (c === '@' || isRustWsChar(c)) return true;
  }
  return false;
}

function parseRfc822(text: string): Value | undefined {
  const at = text.lastIndexOf('@');
  if (at <= 0 || at === text.length - 1) return undefined;
  const local = text.slice(0, at);
  const domain = text.slice(at + 1);
  if (hasSpaceOrAt(local) || hasSpaceOrAt(domain)) return undefined;
  return { k: 'rfc822', local, domain: domain.toLowerCase() };
}

function parseX500(text: string): Rdn[] | undefined {
  if (text.length === 0) return undefined;
  const parts: string[] = [];
  let current = '';
  let escaped = false;
  let quoted = false;
  for (const c of text) {
    if (escaped) escaped = false;
    else if (c === '\\') escaped = true;
    else if (c === '"') quoted = !quoted;
    else if (c === ',' && !quoted) {
      parts.push(current);
      current = '';
      continue;
    }
    current += c;
  }
  parts.push(current);
  const rdns: Rdn[] = [];
  for (const part of parts) {
    const piece = rustTrim(part);
    const equals = piece.indexOf('=');
    if (equals <= 0) return undefined;
    rdns.push({ attribute: rustTrim(piece.slice(0, equals)).toLowerCase(), value: rustTrim(piece.slice(equals + 1)) });
  }
  return rdns;
}

function jsParseInt(text: string): number | undefined {
  let rest = text.trimStart();
  let sign = 1;
  if (rest.startsWith('-')) {
    sign = -1;
    rest = rest.slice(1);
  } else if (rest.startsWith('+')) rest = rest.slice(1);
  let n = 0;
  while (n < rest.length && rest[n]! >= '0' && rest[n]! <= '9') n += 1;
  if (n === 0) return undefined;
  const v = Number(rest.slice(0, n));
  if (!Number.isSafeInteger(v)) return undefined;
  return sign * v;
}

function parsePorts(text: string): Ports | undefined {
  if (text.length === 0) return { low: undefined, high: undefined };
  const dash = text.indexOf('-');
  if (dash < 0) {
    const single = jsParseInt(text);
    if (single === undefined) return undefined;
    return { low: single, high: single };
  }
  const end = (part: string): number | undefined | null => {
    if (part.length === 0) return undefined;
    const n = jsParseInt(part);
    return n === undefined ? null : n;
  };
  const low = end(text.slice(0, dash));
  const high = end(text.slice(dash + 1));
  if (low === null || high === null) return undefined;
  return { low, high };
}

function parseDns(text: string): Value | undefined {
  const colon = text.indexOf(':');
  const host = colon < 0 ? text : text.slice(0, colon);
  const ports = colon < 0 ? '' : text.slice(colon + 1);
  if (host.length === 0) return undefined;
  for (const c of host) if (isRustWsChar(c)) return undefined;
  const parsed = parsePorts(ports);
  if (!parsed) return undefined;
  return { k: 'dns', host: host.toLowerCase(), ports: parsed };
}

function parseIp(text: string): Value | undefined {
  if (text.length === 0) return undefined;
  let address: string;
  let rest: string;
  if (text.startsWith('[')) {
    const close = text.indexOf(']');
    if (close < 0) return undefined;
    address = text.slice(1, close);
    rest = text.slice(close + 1);
  } else {
    const colon = text.indexOf(':');
    if (colon < 0) {
      address = text;
      rest = '';
    } else {
      address = text.slice(0, colon);
      rest = text.slice(colon);
    }
  }
  let mask: string | undefined;
  const slash = address.indexOf('/');
  if (slash >= 0) {
    mask = address.slice(slash + 1);
    address = address.slice(0, slash);
  }
  const ports = parsePorts(rest.startsWith(':') ? rest.slice(1) : '');
  if (!ports) return undefined;
  return { k: 'ip', ip: { address: address.toLowerCase(), mask, ports } };
}

export function write(ty: TypeName, value: Value): string | undefined {
  if ((ty === 'string' || ty === 'anyURI') && (value.k === 'string' || value.k === 'anyUri')) return value.s;
  if (ty === 'boolean' && value.k === 'boolean') return value.b ? 'true' : 'false';
  if (ty === 'integer' && value.k === 'integer') return value.i.toString();
  if (ty === 'double' && value.k === 'double') return writeDouble(value.d);
  if ((ty === 'date' || ty === 'time' || ty === 'dateTime') && value.k === 'temporal') return writeTemporal(value.t);
  if (ty === 'yearMonthDuration' && value.k === 'yearMonth') {
    const sign = value.m < 0n ? '-' : '';
    const m = value.m < 0n ? -value.m : value.m;
    return `${sign}P${m / 12n}Y${m % 12n}M`;
  }
  if (ty === 'dayTimeDuration' && value.k === 'dayTime') return writeDayTime(value.s);
  if (ty === 'hexBinary' && value.k === 'hex') {
    let out = '';
    for (const b of value.bytes) out += b.toString(16).toUpperCase().padStart(2, '0');
    return out;
  }
  if (ty === 'base64Binary' && value.k === 'base64') return encodeBase64(value.bytes);
  if (ty === 'rfc822Name' && value.k === 'rfc822') return `${value.local}@${value.domain}`;
  if (ty === 'x500Name' && value.k === 'x500') {
    return value.rdns.map((r) => `${r.attribute.toUpperCase()}=${r.value}`).join(',');
  }
  if (ty === 'dnsName' && value.k === 'dns') return writeHostPorts(value.host, value.ports);
  if (ty === 'ipAddress' && value.k === 'ip') {
    if (value.ip.mask && value.ip.mask.length > 0) return `${value.ip.address}/${value.ip.mask}`;
    return value.ip.address;
  }
  if (ty === 'xpathExpression' && value.k === 'xpath') return value.s;
  return undefined;
}

function writeHostPorts(host: string, ports: Ports): string {
  if (ports.low === undefined && ports.high === undefined) return host;
  const show = (p: number | undefined): string => (p === undefined ? '' : String(p));
  if (ports.low === ports.high) return `${host}:${show(ports.low)}`;
  return `${host}:${show(ports.low)}-${show(ports.high)}`;
}

export function writeDouble(v: number): string {
  if (v === Infinity) return 'INF';
  if (v === -Infinity) return '-INF';
  if (Number.isNaN(v)) return 'NaN';
  if (v === 0) return '0.0';
  if (Number.isFinite(v) && Math.abs(v) < 1e21 && v === Math.trunc(v)) return v.toFixed(1);
  return jsNumber(v);
}

function writeDayTime(total: number): string {
  const sign = total < 0 ? '-' : '';
  let rest = Math.abs(total);
  const days = Math.floor(rest / 86400);
  rest -= days * 86400;
  const hours = Math.floor(rest / 3600);
  rest -= hours * 3600;
  const minutes = Math.floor(rest / 60);
  rest -= minutes * 60;
  return `${sign}P${jsNumber(days)}DT${jsNumber(hours)}H${jsNumber(minutes)}M${jsNumber(rest)}S`;
}

function writeTemporal(t: Temporal): string {
  let year: string;
  if (Math.abs(t.year) < 1000 && t.year >= 0) year = String(t.year).padStart(4, '0');
  else if (t.year < 0 && t.year > -100) year = String(t.year).padStart(4, '0');
  else year = String(t.year);
  const seconds = `${t.second < 10 ? '0' : ''}${jsNumber(t.second)}`;
  const date = `${year}-${pad2(t.month)}-${pad2(t.day)}`;
  const time = `${pad2(t.hour)}:${pad2(t.minute)}:${seconds}`;
  let body = date;
  if (t.shape === 'time') body = time;
  else if (t.shape === 'dateTime') body = `${date}T${time}`;
  let zone = '';
  if (t.tz === 0) zone = 'Z';
  else if (t.tz !== undefined) {
    const m = t.tz;
    const sign = m < 0 ? '-' : '+';
    const abs = Math.abs(m);
    zone = `${sign}${pad2(Math.trunc(abs / 60))}:${pad2(abs % 60)}`;
  }
  return body + zone;
}

function pad2(n: number): string {
  return String(n).padStart(2, '0');
}

/** JavaScript's `Number.prototype.toString()`. */
export function jsNumber(v: number): string {
  if (Number.isNaN(v)) return 'NaN';
  if (v === Infinity) return 'Infinity';
  if (v === -Infinity) return '-Infinity';
  if (v === 0) return '0';
  const sign = v < 0 ? '-' : '';
  const sci = Math.abs(v).toExponential();
  const eAt = sci.indexOf('e');
  const mantissa = sci.slice(0, eAt);
  const digits = mantissa.replace('.', '');
  const k = digits.length;
  const n = Number(sci.slice(eAt + 1)) + 1;
  let body: string;
  if (k <= n && n <= 21) body = digits + '0'.repeat(n - k);
  else if (n > 0 && n <= 21) body = `${digits.slice(0, n)}.${digits.slice(n)}`;
  else if (n > -6 && n <= 0) body = `0.${'0'.repeat(-n)}${digits}`;
  else {
    const e = n - 1;
    const signE = e >= 0 ? '+' : '-';
    body = k === 1 ? `${digits}e${signE}${Math.abs(e)}` : `${digits[0]}.${digits.slice(1)}e${signE}${Math.abs(e)}`;
  }
  return sign + body;
}

function encodeBase64(bytes: Uint8Array): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const chunk = bytes.subarray(i, Math.min(i + 3, bytes.length));
    let n = 0;
    for (let j = 0; j < chunk.length; j += 1) n |= chunk[j]! << (16 - 8 * j);
    for (let j = 0; j < 4; j += 1) {
      if (j <= chunk.length) out += alphabet[(n >> (18 - 6 * j)) & 63]!;
      else out += '=';
    }
  }
  return out;
}

export function equal(a: Value, b: Value): boolean {
  if (a.k === 'double' && b.k === 'double') return (Number.isNaN(a.d) && Number.isNaN(b.d)) || a.d === b.d;
  if (a.k === 'temporal' && b.k === 'temporal') return compareTemporal(a.t, b.t) === 0;
  if (a.k === 'x500' && b.k === 'x500') return x500Equal(a.rdns, b.rdns);
  return structural(a, b);
}

function structural(a: Value, b: Value): boolean {
  if (a.k !== b.k) return false;
  switch (a.k) {
    case 'string':
    case 'anyUri':
    case 'xpath':
      return b.k === a.k && a.s === b.s;
    case 'boolean':
      return b.k === 'boolean' && a.b === b.b;
    case 'integer':
      return b.k === 'integer' && a.i === b.i;
    case 'yearMonth':
      return b.k === 'yearMonth' && a.m === b.m;
    case 'dayTime':
      return b.k === 'dayTime' && a.s === b.s;
    case 'hex':
      return b.k === 'hex' && bytesEq(a.bytes, b.bytes);
    case 'base64':
      return b.k === 'base64' && bytesEq(a.bytes, b.bytes);
    case 'rfc822':
      return b.k === 'rfc822' && a.local === b.local && a.domain === b.domain;
    case 'dns':
      return b.k === 'dns' && a.host === b.host && portsEq(a.ports, b.ports);
    case 'ip':
      return b.k === 'ip' && a.ip.address === b.ip.address && a.ip.mask === b.ip.mask && portsEq(a.ip.ports, b.ip.ports);
    default:
      return false;
  }
}

function bytesEq(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) if (a[i] !== b[i]) return false;
  return true;
}

function portsEq(a: Ports, b: Ports): boolean {
  return a.low === b.low && a.high === b.high;
}

/** `-1`, `0`, `1`, or `null` when the two are incomparable. */
export function compare(a: Value, b: Value): -1 | 0 | 1 | null {
  if (a.k === 'string' && b.k === 'string') return a.s < b.s ? -1 : a.s > b.s ? 1 : 0;
  if (a.k === 'integer' && b.k === 'integer') return a.i < b.i ? -1 : a.i > b.i ? 1 : 0;
  if (a.k === 'double' && b.k === 'double') return cmpNum(a.d, b.d);
  if (a.k === 'temporal' && b.k === 'temporal') return compareTemporal(a.t, b.t);
  if (a.k === 'yearMonth' && b.k === 'yearMonth') return a.m < b.m ? -1 : a.m > b.m ? 1 : 0;
  if (a.k === 'dayTime' && b.k === 'dayTime') return cmpNum(a.s, b.s);
  return null;
}

function cmpNum(x: number, y: number): -1 | 0 | 1 | null {
  if (Number.isNaN(x) || Number.isNaN(y)) return null;
  return x < y ? -1 : x > y ? 1 : 0;
}

export function x500Equal(a: Rdn[], b: Rdn[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    const x = a[i]!;
    const y = b[i]!;
    if (x.attribute !== y.attribute || x.value.toLowerCase() !== y.value.toLowerCase()) return false;
  }
  return true;
}

export function daysFromCivil(year: number, month: number, day: number): number {
  const y = month <= 2 ? year - 1 : year;
  const era = Math.floor(y / 400);
  const yoe = y - era * 400;
  const mp = (month + 9) % 12;
  const doy = Math.trunc((153 * mp + 2) / 5) + day - 1;
  const doe = yoe * 365 + Math.trunc(yoe / 4) - Math.trunc(yoe / 100) + doy;
  return era * 146097 + doe - 719468;
}

export function civilFromDays(days: number): [number, number, number] {
  const z = days + 719468;
  const era = Math.floor(z / 146097);
  const doe = z - era * 146097;
  const yoe = Math.trunc((doe - Math.trunc(doe / 1460) + Math.trunc(doe / 36524) - Math.trunc(doe / 146096)) / 365);
  const doy = doe - (365 * yoe + Math.trunc(yoe / 4) - Math.trunc(yoe / 100));
  const mp = Math.trunc((5 * doy + 2) / 153);
  const day = doy - Math.trunc((153 * mp + 2) / 5) + 1;
  const month = mp < 10 ? mp + 3 : mp - 9;
  const year = yoe + era * 400 + (month <= 2 ? 1 : 0);
  return [year, month, day];
}

function instant(t: Temporal, assumed: number): number {
  let seconds = 0;
  if (t.shape !== 'time') seconds += daysFromCivil(t.year, t.month, t.day) * 86400;
  seconds += t.hour * 3600 + t.minute * 60 + t.second;
  seconds -= (t.tz ?? assumed) * 60;
  return seconds;
}

function compareTemporal(a: Temporal, b: Temporal): -1 | 0 | 1 | null {
  if ((a.tz !== undefined) === (b.tz !== undefined)) return cmpNum(instant(a, 0), instant(b, 0));
  const east = cmpNum(instant(a, 14 * 60), instant(b, 14 * 60));
  const west = cmpNum(instant(a, -14 * 60), instant(b, -14 * 60));
  if (east === null || west === null || east !== west) return null;
  return east;
}

function daysInMonth(year: number, month: number): number {
  const lengths = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  const leap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
  if (month === 2 && leap) return 29;
  const index = Math.min(11, Math.max(0, month - 1));
  return lengths[index]!;
}

export function addMonths(t: Temporal, months: bigint): Temporal | undefined {
  const total = fitI64(BigInt(t.year) * 12n + BigInt(t.month) - 1n + months);
  if (total === undefined) return undefined;
  const year = total / 12n;
  // div toward -inf for a negative total.
  const yearEuclid = total < 0n && total % 12n !== 0n ? year - 1n : year;
  if (yearEuclid > MAX_YEAR || yearEuclid < -MAX_YEAR) return undefined;
  const month = Number(((total % 12n) + 12n) % 12n) + 1;
  const y = Number(yearEuclid);
  const day = Math.min(t.day, daysInMonth(y, month));
  return { ...t, year: y, month, day };
}

export function addSeconds(t: Temporal, seconds: number): Temporal | undefined {
  const date = t.shape === 'time' ? 0 : daysFromCivil(t.year, t.month, t.day) * 86400;
  const total = date + t.hour * 3600 + t.minute * 60 + t.second + seconds;
  if (!Number.isFinite(total) || Math.abs(total) > Number(MAX_YEAR) * 366 * 86400) return undefined;
  const days = Math.floor(total / 86400);
  let rest = total - days * 86400;
  const hour = Math.floor(rest / 3600);
  rest -= hour * 3600;
  const minute = Math.floor(rest / 60);
  const second = rest - minute * 60;
  const civil = civilFromDays(days);
  return {
    shape: t.shape,
    year: civil[0],
    month: civil[1],
    day: civil[2],
    hour,
    minute,
    second,
    tz: t.tz,
  };
}

export function nowTemporal(seconds: number, shape: Shape): Temporal {
  const days = Math.floor(seconds / 86400);
  const ofDay = seconds - days * 86400;
  const civil = civilFromDays(days);
  const t: Temporal = {
    shape,
    year: civil[0],
    month: civil[1],
    day: civil[2],
    hour: Math.trunc(ofDay / 3600),
    minute: Math.trunc((ofDay % 3600) / 60),
    second: ofDay % 60,
    tz: 0,
  };
  if (shape === 'date') {
    t.hour = 0;
    t.minute = 0;
    t.second = 0;
  } else if (shape === 'time') {
    t.year = 1970;
    t.month = 1;
    t.day = 1;
  }
  return t;
}

function isRustWsChar(c: string): boolean {
  const cp = c.codePointAt(0) ?? 0;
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
}

export function rustTrim(s: string): string {
  let a = 0;
  let b = s.length;
  while (a < b && isRustWsChar(s[a]!)) a += 1;
  while (b > a && isRustWsChar(s[b - 1]!)) b -= 1;
  return s.slice(a, b);
}

export function fitI128(n: bigint): bigint | undefined {
  return n >= I128_MIN && n <= I128_MAX ? n : undefined;
}
