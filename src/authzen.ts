// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

import {
  ACCESS_SUBJECT,
  ACTION,
  ENVIRONMENT,
  RESOURCE,
  STRING,
  type Assignment,
  type Attribute,
  type AttributeValue,
  type Category,
  type Decision as XacmlDecision,
  type Obligation as XacmlObligation,
  type Request,
  type Response,
} from './engine/engine.ts';
import { jsNumber } from './engine/value.ts';
import { asBool, asObject, asString, isObject, type Json } from './json.ts';

/** A refusal of a catalogue row or of an evaluation. */
export interface Refusal {
  status: number;
  code: string;
  message: string;
}

/** One row of the attribute catalogue, read and checked. */
export interface Row {
  object: string;
  property: string;
  attributeId: string;
  category: string;
  dataType: string;
  bag: boolean;
}

const RECIPIENT_SUBJECT = 'urn:oasis:names:tc:xacml:1.0:subject-category:recipient-subject';
const INTERMEDIARY_SUBJECT = 'urn:oasis:names:tc:xacml:1.0:subject-category:intermediary-subject';
const CODEBASE = 'urn:oasis:names:tc:xacml:1.0:subject-category:codebase';
const REQUESTING_MACHINE = 'urn:oasis:names:tc:xacml:1.0:subject-category:requesting-machine';

const SUBJECT_ID = 'urn:oasis:names:tc:xacml:1.0:subject:subject-id';
const RESOURCE_ID = 'urn:oasis:names:tc:xacml:1.0:resource:resource-id';
const ACTION_ID = 'urn:oasis:names:tc:xacml:1.0:action:action-id';
const CURRENT_TIME = 'urn:oasis:names:tc:xacml:1.0:environment:current-time';
const CURRENT_DATE = 'urn:oasis:names:tc:xacml:1.0:environment:current-date';
const CURRENT_DATETIME = 'urn:oasis:names:tc:xacml:1.0:environment:current-dateTime';

const BOOLEAN = 'http://www.w3.org/2001/XMLSchema#boolean';
const INTEGER = 'http://www.w3.org/2001/XMLSchema#integer';
const DOUBLE = 'http://www.w3.org/2001/XMLSchema#double';
const TIME = 'http://www.w3.org/2001/XMLSchema#time';
const DATE = 'http://www.w3.org/2001/XMLSchema#date';
const DATETIME = 'http://www.w3.org/2001/XMLSchema#dateTime';
const DAYTIME_DURATION = 'http://www.w3.org/2001/XMLSchema#dayTimeDuration';
const YEARMONTH_DURATION = 'http://www.w3.org/2001/XMLSchema#yearMonthDuration';
const ANYURI = 'http://www.w3.org/2001/XMLSchema#anyURI';
const HEXBINARY = 'http://www.w3.org/2001/XMLSchema#hexBinary';
const BASE64BINARY = 'http://www.w3.org/2001/XMLSchema#base64Binary';
const RFC822NAME = 'urn:oasis:names:tc:xacml:1.0:data-type:rfc822Name';
const X500NAME = 'urn:oasis:names:tc:xacml:1.0:data-type:x500Name';
const DNSNAME = 'urn:oasis:names:tc:xacml:2.0:data-type:dnsName';
const IPADDRESS = 'urn:oasis:names:tc:xacml:2.0:data-type:ipAddress';

const PROTOCOL = 'urn:sts:xacml:protocol';
const REALM = 'urn:sts:xacml:realm';
const AUTHZEN_SUBJECT_TYPE = 'urn:sts:xacml:authzen:subject-type';
const AUTHZEN_RESOURCE_TYPE = 'urn:sts:xacml:authzen:resource-type';
const AUTHZEN_CALLER = 'urn:sts:xacml:authzen:caller';
const AUTHZEN_APPLICATION = 'urn:sts:xacml:authzen:application';
const AUTHZEN_SUPPLIED = 'urn:sts:xacml:authzen:supplied';

const OBJECTS: [string, string][] = [
  ['subject', ACCESS_SUBJECT],
  ['resource', RESOURCE],
  ['action', ACTION],
  ['context', ENVIRONMENT],
];

const ROW_MEMBERS = ['object', 'property', 'attributeId', 'category', 'dataType', 'multiplicity', 'description'];

const CATEGORIES: [string, string][] = [
  ['access-subject', ACCESS_SUBJECT],
  ['recipient-subject', RECIPIENT_SUBJECT],
  ['intermediary-subject', INTERMEDIARY_SUBJECT],
  ['codebase', CODEBASE],
  ['requesting-machine', REQUESTING_MACHINE],
  ['resource', RESOURCE],
  ['action', ACTION],
  ['environment', ENVIRONMENT],
];

const DATATYPES: [string, string][] = [
  ['string', STRING],
  ['boolean', BOOLEAN],
  ['integer', INTEGER],
  ['double', DOUBLE],
  ['time', TIME],
  ['date', DATE],
  ['dateTime', DATETIME],
  ['dayTimeDuration', DAYTIME_DURATION],
  ['yearMonthDuration', YEARMONTH_DURATION],
  ['anyURI', ANYURI],
  ['hexBinary', HEXBINARY],
  ['base64Binary', BASE64BINARY],
  ['rfc822Name', RFC822NAME],
  ['x500Name', X500NAME],
  ['dnsName', DNSNAME],
  ['ipAddress', IPADDRESS],
];

const SUBJECT_CATEGORIES = [ACCESS_SUBJECT, RECIPIENT_SUBJECT, INTERMEDIARY_SUBJECT, CODEBASE, REQUESTING_MACHINE];
const ADAPTER_IDS = [SUBJECT_ID, RESOURCE_ID, ACTION_ID, CURRENT_TIME, CURRENT_DATE, CURRENT_DATETIME];
const ADAPTER_CONTEXT = ['supported_obligations', 'approval', 'application'];
const BINDING_CONTEXT = [
  'client_id',
  'acr',
  'amr',
  'auth_time',
  'cnf',
  'jti',
  'subject_token_type',
  'actor_token_type',
  'subject_token',
  'act',
  'may_act',
];

const RESERVED_NAMESPACE = 'urn:sts:xacml:';
const MAX_PATH_DEPTH = 6;
const MAX_ATTRIBUTE_ID = 512;
const MAX_TEXT = 1024;
const MAX_VALUE = 8192;
const MAX_BAG = 256;
const MAX_NESTING = 8;
const MAX_SAFE_INTEGER = 9_007_199_254_740_991;
const LOG_OBLIGATION = 'urn:sts:xacml:obligation:log';
const MISSING_ATTRIBUTE = 'urn:oasis:names:tc:xacml:1.0:status:missing-attribute';
const OBLIGATION_PREFIX = 'urn:sts:xacml:authzen:obligation:';
const I64_MIN = -(1n << 63n);
const I64_MAX = (1n << 63n) - 1n;

const OBLIGATION_TYPES: [string, string[], string[]][] = [
  ['step-up', ['acr_value'], ['amr_values']],
  ['notification', ['to', 'body'], ['to']],
  ['session_termination', ['subject'], []],
];

const BARE_NAME = /^[A-Za-z][A-Za-z0-9;-]*$/;
const PATH_SEGMENT = /^[A-Za-z0-9_$@:-]{1,64}$/;
const INTEGER_LEX = /^[+-]?[0-9]+$/;
const DOUBLE_LEX = /^[+-]?([0-9]+(\.[0-9]*)?|\.[0-9]+)([eE][+-]?[0-9]+)?$/;
const DATE_LEX = /^(-?[0-9]{4,})-([0-9]{2})-([0-9]{2})(?:Z|[+-][0-9]{2}:[0-9]{2})?$/;
const TIME_LEX = /^([0-9]{2}):([0-9]{2}):([0-9]{2}(?:\.[0-9]+)?)(?:Z|[+-][0-9]{2}:[0-9]{2})?$/;
const DATETIME_LEX =
  /^(-?[0-9]{4,})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2}(?:\.[0-9]+)?)(?:Z|[+-][0-9]{2}:[0-9]{2})?$/;
const YEAR_MONTH_LEX = /^-?P(?:([0-9]+)Y)?(?:([0-9]+)M)?$/;
const DAY_TIME_LEX = /^-?P(?:([0-9]+)D)?(?:T(?:([0-9]+)H)?(?:([0-9]+)M)?(?:([0-9]+(?:\.[0-9]+)?)S)?)?$/;

function clip(text: string, limit: number): string {
  let used = 0;
  let out = '';
  for (const c of text) {
    used += c.length;
    if (used > limit) break;
    out += c;
  }
  return out;
}

function rowRefused(code: string, message: string): Refusal {
  return { status: 400, code, message };
}

function reserved(attributeId: string, category: string): Refusal | undefined {
  if (attributeId.toLowerCase().startsWith(RESERVED_NAMESPACE)) {
    return rowRefused(
      'STS-AUTHZEN-0011',
      `"${attributeId}" is in ${RESERVED_NAMESPACE}, where the trusted facts live; a request-supplied value suppresses the PIP, so a row onto it would let a caller forge one`,
    );
  }
  if (ADAPTER_IDS.includes(attributeId)) {
    return rowRefused(
      'STS-AUTHZEN-0011',
      `"${attributeId}" is written from subject.id, action.name or resource.id, or supplied by the PDP, and from nothing else`,
    );
  }
  if (SUBJECT_CATEGORIES.includes(category) && BARE_NAME.test(attributeId)) {
    return rowRefused(
      'STS-AUTHZEN-0012',
      `"${attributeId}" in a subject category names a directory attribute, which the directory answers; map the property onto an identifier of your own, such as urn:example:${attributeId}`,
    );
  }
  return undefined;
}

function memberOf(given: { [key: string]: Json }, name: string): string {
  const value = given[name];
  return typeof value === 'string' ? value.trim() : '';
}

function failRow(message: string): never {
  throw refusalError(rowRefused('STS-AUTHZEN-0010', message));
}

/** Reads one catalogue row. A string holding a JSON object is read too. */
export function readRow(value: Json): Row {
  let decoded = value;
  if (typeof value === 'string') {
    try {
      decoded = JSON.parse(value) as Json;
    } catch (error) {
      failRow(`a catalogue row given as text must be JSON: ${error instanceof Error ? error.message : error}`);
    }
  }
  if (!isObject(decoded)) {
    failRow(
      'a catalogue row is a JSON object: object, property, attributeId, and optionally category, dataType, multiplicity and description',
    );
  }
  const unknown = Object.keys(decoded)
    .filter((key) => !ROW_MEMBERS.includes(key))
    .map((key) => `"${clip(key, 40)}"`);
  if (unknown.length > 0) {
    failRow(`a catalogue row has no member ${unknown.join(', ')}; its members are ${ROW_MEMBERS.join(', ')}`);
  }
  const object = memberOf(decoded, 'object');
  const found = OBJECTS.find(([name]) => name === object);
  if (!found) failRow(`object is one of ${OBJECTS.map(([name]) => name).join(', ')}`);
  const defaultCategory = found[1];
  const property = memberOf(decoded, 'property');
  const segments = property.length === 0 ? [] : property.split('.');
  if (segments.length === 0 || segments.length > MAX_PATH_DEPTH || !segments.every((segment) => PATH_SEGMENT.test(segment))) {
    failRow(
      `property is a member name or a dotted path of at most ${MAX_PATH_DEPTH} names, each of letters, digits, _ $ @ : or -`,
    );
  }
  if (object === 'context' && ADAPTER_CONTEXT.includes(segments[0]!)) {
    throw refusalError(
      rowRefused('STS-AUTHZEN-0011', `context.${segments[0]} is read by the adapter itself and is never a policy property`),
    );
  }
  if (object === 'context' && BINDING_CONTEXT.includes(segments[0]!)) {
    throw refusalError(
      rowRefused(
        'STS-AUTHZEN-0011',
        `context.${segments[0]} is read by the token-exchange binding's fixed rules, which a row may add to but never override`,
      ),
    );
  }
  const attributeId = memberOf(decoded, 'attributeId');
  if (attributeId.length === 0 || attributeId.length > MAX_ATTRIBUTE_ID || [...attributeId].some((c) => isJsSpace(c))) {
    failRow(`attributeId is a non-empty identifier without white space, of at most ${MAX_ATTRIBUTE_ID} characters`);
  }
  const categoryGiven = memberOf(decoded, 'category');
  let category = defaultCategory;
  if (categoryGiven.length > 0) {
    const match = CATEGORIES.find(([name, uri]) => name === categoryGiven || uri === categoryGiven);
    if (!match) failRow(`category is one of ${CATEGORIES.map(([name]) => name).join(', ')}, or its XACML URI`);
    category = match[1];
  }
  let typeGiven = memberOf(decoded, 'dataType');
  if (typeGiven.length === 0) typeGiven = 'string';
  const typeMatch = DATATYPES.find(([name, uri]) => name === typeGiven || uri === typeGiven);
  if (!typeMatch) failRow(`dataType is one of ${DATATYPES.map(([name]) => name).join(', ')}, or its URI`);
  const dataType = typeMatch[1];
  const multiplicity = memberOf(decoded, 'multiplicity');
  let bag = false;
  if (multiplicity === '' || multiplicity === 'single') bag = false;
  else if (multiplicity === 'bag') bag = true;
  else failRow('multiplicity is single or bag');
  const why = reserved(attributeId, category);
  if (why) throw refusalError(why);
  return { object, property: segments.join('.'), attributeId, category, dataType, bag };
}

function isJsSpace(c: string): boolean {
  return /\s/u.test(c) || c === '\uFEFF';
}

/** The realm's catalogue as the PEP holds it. */
export interface Catalogue {
  rows: Row[];
  obligationsProfile: boolean;
  fgaApplications: string[];
}

export function emptyCatalogue(): Catalogue {
  return { rows: [], obligationsProfile: false, fgaApplications: [] };
}

/** Reads the catalogue pull's body. A row the grammar refuses is left out. */
export function catalogueFromPull(body: Json): Catalogue {
  if (!isObject(body) || !Array.isArray(body['rows'])) {
    throw refusalError({
      status: 500,
      code: 'STS-AUTHZEN-0010',
      message: "The catalogue pull's answer is not an AuthZEN catalogue: it has no rows array.",
    });
  }
  const rows: Row[] = [];
  for (const value of body['rows']) {
    try {
      const row = readRow(value);
      if (!rows.some((held) => held.object === row.object && held.property === row.property)) rows.push(row);
    } catch {
      // Left out: that property stays undeclared.
    }
  }
  const settings = asObject(body['settings']);
  const obligationsProfile = settings ? asBool(settings['obligationsProfile']) === true : false;
  const fga = body['fgaApplications'];
  const fgaApplications = Array.isArray(fga) ? fga.filter((item): item is string => typeof item === 'string') : [];
  return { rows, obligationsProfile, fgaApplications };
}

/** What the PEP knows about the call, written as trusted facts. */
export interface Trusted {
  realm: string;
  caller: string;
  application: string;
  fga: boolean;
}

export interface Mapped {
  request: Request;
  supportedObligations: string[] | undefined;
}

/** An obligation handed under the Obligations Profile. */
export interface Handed {
  kind: string;
  obligation: Json;
}

/** A decision mapped back, fail-closed. */
export interface Outcome {
  decision: boolean;
  fault: boolean;
  xacmlDecision: XacmlDecision;
  why: string;
  discharged: string[];
  undischargeable: string[];
  handed: Handed[];
  obligationProblems: string[];
}

class RefusalError extends Error {
  readonly refusal: Refusal;
  constructor(refusal: Refusal) {
    super(refusal.message);
    this.name = 'RefusalError';
    this.refusal = refusal;
  }
}

function refusalError(refusal: Refusal): RefusalError {
  return new RefusalError(refusal);
}

export function asRefusal(error: unknown): Refusal | undefined {
  return error instanceof RefusalError ? error.refusal : undefined;
}

interface MappedAttribute {
  row: Row;
  values: string[];
}

interface Reading {
  required: [string, string, string, string, string];
  application: string;
  supportedObligations: string[] | undefined;
  supplied: string[];
  attributes: MappedAttribute[];
}

const ENTITIES: [string, string[]][] = [
  ['subject', ['type', 'id']],
  ['action', ['name']],
  ['resource', ['type', 'id']],
];

function refused(code: string, message: string): RefusalError {
  return refusalError({ status: 400, code, message });
}

function readEvaluation(body: Json, rows: Row[]): Reading {
  if (!isObject(body)) {
    throw refused(
      'STS-AUTHZEN-0001',
      'An access evaluation is a JSON object with subject, action, resource and, optionally, context.',
    );
  }
  const required: string[] = [];
  for (const [entity, members] of ENTITIES) {
    const raw = body[entity];
    if (raw === undefined) {
      const wanted = members.map((member) => `${entity}.${member}`);
      throw refused('STS-AUTHZEN-0002', `The request has no ${entity}; AuthZEN requires ${wanted.join(' and ')}.`);
    }
    if (!isObject(raw)) throw refused('STS-AUTHZEN-0003', `${entity} is a JSON object.`);
    for (const member of members) {
      const value = raw[member];
      if (value === undefined || value === null || (typeof value === 'string' && value.length === 0)) {
        throw refused('STS-AUTHZEN-0002', `${entity}.${member} is required, as a non-empty string.`);
      }
      if (typeof value === 'string' && value.length <= MAX_TEXT) required.push(value);
      else throw refused('STS-AUTHZEN-0003', `${entity}.${member} is a string of at most ${MAX_TEXT} characters.`);
    }
    if (raw['properties'] !== undefined && !isObject(raw['properties'])) {
      throw refused('STS-AUTHZEN-0003', `${entity}.properties is a JSON object.`);
    }
  }
  const contextRaw = body['context'];
  let context: { [key: string]: Json } = {};
  if (contextRaw !== undefined) {
    if (!isObject(contextRaw)) throw refused('STS-AUTHZEN-0003', 'context is a JSON object.');
    context = contextRaw;
  }
  let application = '';
  if (context['application'] !== undefined) {
    const value = context['application'];
    if (typeof value === 'string' && value.length > 0 && value.length <= MAX_TEXT) application = value;
    else {
      throw refused(
        'STS-AUTHZEN-0003',
        'context.application is a non-empty string naming an application this caller may ask about.',
      );
    }
  }
  let supportedObligations: string[] | undefined;
  if (context['supported_obligations'] !== undefined) supportedObligations = declaredObligations(context['supported_obligations']!);
  let approval = false;
  if (context['approval'] !== undefined) {
    const value = context['approval'];
    const id = isObject(value) ? asString(value['id']) : undefined;
    if (!id || id.length === 0 || id.length > MAX_TEXT) {
      throw refused(
        'STS-AUTHZEN-0003',
        'context.approval is the approval object a completed access request returned, with its id.',
      );
    }
    approval = true;
  }
  const supplied = ['subject.type', 'subject.id', 'action.name', 'resource.type', 'resource.id'];
  if (application.length > 0) supplied.push('context.application');
  if (supportedObligations) supplied.push('context.supported_obligations');
  if (approval) supplied.push('context.approval');
  const attributes: MappedAttribute[] = [];
  const walker = { rows, supplied, attributes };
  for (const entity of ['subject', 'action', 'resource']) {
    const entityObject = asObject(body[entity]);
    const properties = entityObject ? asObject(entityObject['properties']) : undefined;
    if (properties) walk(walker, entity, `${entity}.properties.`, properties, '', 0);
  }
  const rest: { [key: string]: Json } = {};
  for (const key of Object.keys(context)) {
    if (!ADAPTER_CONTEXT.includes(key)) rest[key] = context[key]!;
  }
  walk(walker, 'context', 'context.', rest, '', 0);
  return {
    required: [required[0] ?? '', required[1] ?? '', required[2] ?? '', required[3] ?? '', required[4] ?? ''],
    application,
    supportedObligations,
    supplied: walker.supplied,
    attributes: walker.attributes,
  };
}

function obligationsRefused(): never {
  throw refused('STS-AUTHZEN-0003', 'context.supported_obligations is an array of at most 32 obligation type names.');
}

function declaredObligations(value: Json): string[] {
  if (!Array.isArray(value) || value.length > 32) obligationsRefused();
  return value.map((item) => {
    if (typeof item !== 'string' || item.length > 64) obligationsRefused();
    return item;
  });
}

interface Walker {
  rows: Row[];
  supplied: string[];
  attributes: MappedAttribute[];
}

function walk(walker: Walker, object: string, shown: string, members: { [key: string]: Json }, prefix: string, depth: number): void {
  for (const key of Object.keys(members)) {
    const path = prefix.length === 0 ? key : `${prefix}.${key}`;
    const named = `${shown}${path}`;
    const value = members[key]!;
    const row = walker.rows.find((candidate) => candidate.object === object && candidate.property === path);
    const branchPrefix = `${path}.`;
    const isBranch = !row && walker.rows.some((candidate) => candidate.object === object && candidate.property.startsWith(branchPrefix));
    if (!row && !(isBranch && isObject(value))) {
      throw refused(
        'STS-AUTHZEN-0004',
        `${clip(named, 200)} is not in this realm's AuthZEN attribute catalogue, and an undeclared property is refused in every mode.`,
      );
    }
    if (value === null) {
      throw refused(
        'STS-AUTHZEN-0005',
        `${clip(named, 200)} is null, which is neither absent nor empty: leave it out, or send a value.`,
      );
    }
    walker.supplied.push(named);
    if (row) walker.attributes.push({ row, values: rowValues(row, value, named) });
    else {
      if (depth + 1 > MAX_NESTING) throw refused('STS-AUTHZEN-0008', `${clip(named, 200)} is nested too deeply.`);
      if (isObject(value)) walk(walker, object, shown, value, path, depth + 1);
    }
  }
}

function typeLabel(uri: string): string {
  return DATATYPES.find(([, candidate]) => candidate === uri)?.[0] ?? uri;
}

function jsonKind(value: Json): string {
  if (typeof value === 'string') return 'string';
  if (typeof value === 'number') return 'number';
  if (typeof value === 'boolean') return 'boolean';
  return 'object';
}

function rowValues(row: Row, value: Json, named: string): string[] {
  const shown = clip(named, 200);
  if (isObject(value)) {
    throw refused(
      'STS-AUTHZEN-0008',
      `${shown} is an object, which reaches a request only through rows for its own members (${shown}.<member>).`,
    );
  }
  if (Array.isArray(value) && !row.bag) throw refused('STS-AUTHZEN-0007', `${shown} is an array, and its row sends a single value.`);
  const items: Json[] = Array.isArray(value) ? value : [value];
  if (items.length > MAX_BAG) throw refused('STS-AUTHZEN-0007', `${shown} carries more than ${MAX_BAG} values.`);
  const out: string[] = [];
  for (const item of items) {
    if (item === null) throw refused('STS-AUTHZEN-0005', `${shown} holds a null, which is not a value.`);
    if (isObject(item) || Array.isArray(item)) {
      throw refused('STS-AUTHZEN-0008', `${shown} holds an object or an array; a bag holds scalars.`);
    }
    const text = lexical(row.dataType, item);
    if (text === undefined) {
      throw refused('STS-AUTHZEN-0006', `${shown} is a JSON ${jsonKind(item)}, which does not reach its row's ${typeLabel(row.dataType)}.`);
    }
    if (!lexicallyValid(row.dataType, text)) {
      throw refused('STS-AUTHZEN-0006', `${shown} is not a valid ${typeLabel(row.dataType)}.`);
    }
    out.push(text);
  }
  return out;
}

function lexical(dataType: string, value: Json): string | undefined {
  if (typeof value === 'string') return value.length <= MAX_VALUE ? value : undefined;
  if (typeof value === 'boolean') return dataType === BOOLEAN ? String(value) : undefined;
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) return undefined;
    if (dataType === INTEGER) {
      if (value !== Math.trunc(value) || Math.abs(value) > MAX_SAFE_INTEGER) return undefined;
      return jsNumber(value);
    }
    if (dataType === DOUBLE) return jsNumber(value);
    return undefined;
  }
  return undefined;
}

function fitsI64(text: string): boolean {
  if (!/^[+-]?[0-9]+$/.test(text)) return false;
  const n = BigInt(text);
  return n >= I64_MIN && n <= I64_MAX;
}

export function lexicallyValid(dataType: string, text: string): boolean {
  if (dataType === BOOLEAN) {
    const trimmed = text.trim();
    return trimmed === 'true' || trimmed === 'false' || trimmed === '1' || trimmed === '0';
  }
  if (dataType === INTEGER) return INTEGER_LEX.test(text.trim());
  if (dataType === DOUBLE) return validDouble(text.trim());
  if (dataType === DATE) return temporal(DATE_LEX, text, true, false);
  if (dataType === TIME) return temporal(TIME_LEX, text, false, true);
  if (dataType === DATETIME) return temporal(DATETIME_LEX, text, true, true);
  if (dataType === YEARMONTH_DURATION) return validYearMonth(text.trim());
  if (dataType === DAYTIME_DURATION) return validDayTime(text.trim());
  if (dataType === HEXBINARY) {
    const trimmed = text.trim();
    return trimmed.length % 2 === 0 && /^[0-9A-Fa-f]*$/.test(trimmed);
  }
  if (dataType === BASE64BINARY) return validBase64(text);
  if (dataType === RFC822NAME) return validRfc822(text.trim());
  if (dataType === X500NAME) return validX500(text.trim());
  if (dataType === DNSNAME) return validDns(text.trim());
  if (dataType === IPADDRESS) return validIp(text.trim());
  return true;
}

function validDouble(text: string): boolean {
  if (text === 'INF' || text === '+INF' || text === '-INF' || text === 'NaN') return true;
  if (!DOUBLE_LEX.test(text)) return false;
  const n = Number(text);
  return Number.isFinite(n) || n === Infinity || n === -Infinity;
}

function temporal(re: RegExp, text: string, dated: boolean, timed: boolean): boolean {
  const caps = re.exec(text.trim());
  if (!caps) return false;
  let next = 1;
  if (dated) {
    const year = caps[1] ?? '';
    const month = Number(caps[2]);
    const day = Number(caps[3]);
    if (!fitsI64(year) || !Number.isInteger(month) || !Number.isInteger(day)) return false;
    if (month < 1 || month > 12 || day < 1 || day > 31) return false;
    next = 4;
  }
  if (timed) {
    const hour = Number(caps[next]);
    const minute = Number(caps[next + 1]);
    const second = Number(caps[next + 2]);
    if (!Number.isInteger(hour) || !Number.isInteger(minute) || !Number.isFinite(second)) return false;
    if (hour > 24 || minute > 59 || second >= 61) return false;
  }
  return true;
}

function validYearMonth(text: string): boolean {
  const caps = YEAR_MONTH_LEX.exec(text);
  if (!caps) return false;
  const parts = [caps[1], caps[2]].filter((part): part is string => part !== undefined);
  return parts.length > 0 && parts.every((part) => fitsI64(part));
}

function validDayTime(text: string): boolean {
  const caps = DAY_TIME_LEX.exec(text);
  if (!caps) return false;
  if (text.endsWith('T') || [1, 2, 3, 4].every((i) => caps[i] === undefined)) return false;
  return [caps[1], caps[2], caps[3]].filter((part): part is string => part !== undefined).every((part) => fitsI64(part));
}

function validBase64(text: string): boolean {
  const compact = [...text].filter((c) => !isUnicodeSpace(c)).join('');
  const body = compact.replace(/=+$/, '');
  return compact.length % 4 === 0 && compact.length - body.length <= 2 && /^[A-Za-z0-9+/]*$/.test(body);
}

function isUnicodeSpace(c: string): boolean {
  return /\s/u.test(c);
}

function validRfc822(text: string): boolean {
  const at = text.lastIndexOf('@');
  if (at < 0) return false;
  const local = text.slice(0, at);
  const domain = text.slice(at + 1);
  const clean = (s: string): boolean => ![...s].some((c) => isUnicodeSpace(c) || c === '@');
  return local.length > 0 && domain.length > 0 && clean(local) && clean(domain);
}

function validX500(text: string): boolean {
  if (text.length === 0) return false;
  const pieces = [''];
  let escaped = false;
  let quoted = false;
  for (const c of text) {
    const current = pieces.length - 1;
    if (escaped) {
      escaped = false;
      pieces[current] += c;
    } else if (c === '\\') {
      escaped = true;
      pieces[current] += c;
    } else if (c === '"') {
      quoted = !quoted;
      pieces[current] += c;
    } else if (c === ',' && !quoted) pieces.push('');
    else pieces[current] += c;
  }
  return pieces.every((piece) => {
    const at = piece.trim().indexOf('=');
    return at > 0;
  });
}

function validPorts(ports: string): boolean {
  if (ports.length === 0 || ports.includes('-')) return true;
  let t = ports.trimStart();
  if (t.startsWith('-') || t.startsWith('+')) t = t.slice(1);
  let digits = '';
  for (const c of t) {
    if (c < '0' || c > '9') break;
    digits += c;
  }
  return digits.length > 0 && fitsI64(digits);
}

function validDns(text: string): boolean {
  const at = text.indexOf(':');
  const host = at < 0 ? text : text.slice(0, at);
  const ports = at < 0 ? '' : text.slice(at + 1);
  return host.length > 0 && ![...host].some((c) => isUnicodeSpace(c)) && validPorts(ports);
}

function validIp(text: string): boolean {
  if (text.length === 0) return false;
  let rest: string;
  if (text.startsWith('[')) {
    const close = text.indexOf(']');
    if (close < 0) return false;
    rest = text.slice(close + 1);
  } else {
    const at = text.indexOf(':');
    rest = at < 0 ? '' : text.slice(at);
  }
  return validPorts(rest.startsWith(':') ? rest.slice(1) : '');
}

function one(value: string): string[] {
  return value.length === 0 ? [] : [value];
}

function buildRequest(reading: Reading, trusted: Trusted): Request {
  const [subjectType, subjectId, actionName, resourceType, resourceId] = reading.required;
  const categories: Category[] = [];
  const add = (category: string, attributeId: string, values: string[], dataType: string): void => {
    let found = categories.find((candidate) => candidate.category === category);
    if (!found) {
      found = { category, hasContent: false, attributes: [] };
      categories.push(found);
    }
    const attribute: Attribute = {
      attributeId,
      issuer: undefined,
      includeInResult: true,
      values: values.map((value): AttributeValue => ({ dataType, value })),
    };
    found.attributes.push(attribute);
  };
  const text = (category: string, attributeId: string, values: string[]): void => add(category, attributeId, values, STRING);
  text(ACCESS_SUBJECT, SUBJECT_ID, [subjectId]);
  text(ACCESS_SUBJECT, AUTHZEN_SUBJECT_TYPE, one(subjectType));
  text(ACTION, ACTION_ID, [actionName]);
  text(RESOURCE, RESOURCE_ID, [resourceId]);
  text(RESOURCE, AUTHZEN_RESOURCE_TYPE, one(resourceType));
  text(ENVIRONMENT, PROTOCOL, ['authzen']);
  text(ENVIRONMENT, REALM, one(trusted.realm));
  text(ENVIRONMENT, AUTHZEN_CALLER, one(trusted.caller));
  text(ENVIRONMENT, AUTHZEN_APPLICATION, one(trusted.application));
  text(ENVIRONMENT, AUTHZEN_SUPPLIED, reading.supplied.slice());
  for (const mapped of reading.attributes) add(mapped.row.category, mapped.row.attributeId, mapped.values, mapped.row.dataType);
  return { returnPolicyIdList: true, combinedDecision: false, categories };
}

function addFgaAccess(request: Request, application: string): void {
  const include = request.categories.flatMap((category) => category.attributes).map((attribute) => attribute.includeInResult)[0] ?? true;
  const put = (category: string, attributeId: string, value: string): void => {
    const attribute: Attribute = {
      attributeId,
      issuer: undefined,
      includeInResult: include,
      values: value.length === 0 ? [] : [{ dataType: STRING, value }],
    };
    const found = request.categories.find((candidate) => candidate.category === category);
    if (found) found.attributes.push(attribute);
    else request.categories.push({ category, hasContent: false, attributes: [attribute] });
  };
  put(RESOURCE, 'urn:sts:xacml:fga:application', application);
  put(ENVIRONMENT, 'urn:sts:xacml:fga:stage', 'access');
}

/** Maps one evaluation body through the catalogue into the request the engine evaluates. */
export function mapEvaluation(body: Json, catalogue: Catalogue, trusted: Trusted): Mapped {
  const reading = readEvaluation(body, catalogue.rows);
  if (reading.application.length > 0 && reading.application !== trusted.application) {
    throw refusalError({
      status: 403,
      code: 'STS-AUTHZEN-0025',
      message: `context.application "${clip(reading.application, 120)}" is not an application this PEP may ask about.`,
    });
  }
  const request = buildRequest(reading, trusted);
  if (trusted.fga) addFgaAccess(request, trusted.application);
  return { request, supportedObligations: reading.supportedObligations };
}

/** The engine's answer mapped back. A missing-attribute Indeterminate is not a fault. */
export function outcome(response: Response, supported: string[] | undefined, profile: boolean): Outcome {
  const fault = response.decision === 'Indeterminate' && response.statusCode !== MISSING_ATTRIBUTE;
  return outcomeWithFault(response, fault, supported, profile);
}

/** `outcome`, with the caller saying whether the answer is a fault. */
export function outcomeWithFault(response: Response, fault: boolean, supported: string[] | undefined, profile: boolean): Outcome {
  const discharged: string[] = [];
  const undischargeable: string[] = [];
  for (const obligation of response.obligations) {
    if (obligation.id === LOG_OBLIGATION) discharged.push(obligation.id);
    else undischargeable.push(obligation.id);
  }
  const permit = response.decision === 'Permit';
  let decision = !fault && permit && undischargeable.length === 0;
  let why: string;
  if (fault) why = `The PDP could not evaluate the request (it said ${response.decision}).`;
  else if (!permit) why = `The policy said ${response.decision}, and anything that is not Permit is a refusal.`;
  else if (undischargeable.length === 0) why = 'The policy said Permit.';
  else {
    why = `The policy said Permit, but the decision carries obligation(s) this PEP cannot discharge (${undischargeable.join(', ')}); a PEP that cannot fulfil an obligation must not grant the access.`;
  }
  let handed: Handed[] = [];
  let obligationProblems: string[] = [];
  if (!fault && profile && supported) {
    const converted = profileObligations(response);
    obligationProblems = converted.problems;
    const allDeclared =
      converted.handed.length > 0 &&
      obligationProblems.length === 0 &&
      converted.handed.every((item) => supported.includes(item.kind));
    if (allDeclared) {
      handed = converted.handed;
      undischargeable.length = 0;
      if (permit) {
        decision = true;
        why = 'The policy said Permit, with obligations the caller declared it carries out.';
      }
    }
  }
  return {
    decision,
    fault,
    xacmlDecision: response.decision,
    why,
    discharged,
    undischargeable,
    handed,
    obligationProblems,
  };
}

function profileObligations(response: Response): { handed: Handed[]; problems: string[] } {
  const handed: Handed[] = [];
  const problems: string[] = [];
  for (const obligation of response.obligations) {
    if (obligation.id === LOG_OBLIGATION) continue;
    const named = obligation.id.startsWith(OBLIGATION_PREFIX) ? obligation.id.slice(OBLIGATION_PREFIX.length) : '';
    const registered = OBLIGATION_TYPES.find(([name]) => name === named);
    const kind = registered ? registered[0] : 'custom';
    const required = registered ? registered[1] : [];
    const arrays = registered ? registered[2] : [];
    const properties: { [key: string]: Json } = {};
    if (kind === 'custom') properties['xacml_obligation'] = obligation.id;
    for (const assignment of obligation.assignments) {
      const colon = assignment.attributeId.lastIndexOf(':');
      const name = colon < 0 ? assignment.attributeId : assignment.attributeId.slice(colon + 1);
      if (name.length === 0) continue;
      const value: Json = assignment.value;
      const held = properties[name];
      if (held === undefined && arrays.includes(name)) properties[name] = [value];
      else if (held === undefined) properties[name] = value;
      else if (Array.isArray(held)) held.push(value);
      else properties[name] = [held, value];
    }
    const missing = required.filter((name) => {
      const value = properties[name];
      return value === undefined || value === '';
    });
    if (missing.length > 0) {
      problems.push(`${obligation.id} is a ${kind} obligation without ${missing.join(', ')}`);
      continue;
    }
    handed.push({
      kind,
      obligation: { id: `obligation-${handed.length + 1}`, type: kind, properties },
    });
  }
  return { handed, problems };
}

export type { XacmlObligation, Assignment };
