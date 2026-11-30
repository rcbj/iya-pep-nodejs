// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

import type { Credential } from './credential.ts';
import { PepError } from './error.ts';
import { asObject, asString, isObject, type Json } from './json.ts';
import { rootOf } from './pep-util.ts';

/** Who is asking. The package reads no HTTP header. */
export interface Subject {
  /** The AuthZEN subject type: `user` for a person. */
  kind: string;
  /** The subject's id. */
  id: string;
  /** The claims. They reach the policy only through the catalogue. */
  properties: { [key: string]: Json };
}

/** A person, with their claims. */
export function user(id: string, properties: { [key: string]: Json } = {}): Subject {
  return { kind: 'user', id, properties };
}

/** What the subject wants to do, to what. */
export interface Access {
  action: string;
  resourceType: string;
  resourceId: string;
  actionProperties: { [key: string]: Json };
  resourceProperties: { [key: string]: Json };
  /** Further AuthZEN context. `application` and `supported_obligations` are overwritten. */
  context: { [key: string]: Json };
}

export function access(actionName: string, resourceType: string, resourceId: string): Access {
  return {
    action: actionName,
    resourceType,
    resourceId,
    actionProperties: {},
    resourceProperties: {},
    context: {},
  };
}

/** An obligation or advice the host application must act on. */
export interface Obligation {
  id: string;
  /** The Obligations Profile type, or `custom`; for an XACML advice, its id. */
  kind: string;
  properties: { [key: string]: Json };
}

/**
 * The decision. `httpStatus()` is 200 only for a Permit and 403 for a Deny
 * and for Unavailable.
 */
export class Decision {
  readonly kind: 'Permit' | 'Deny' | 'Unavailable';
  readonly obligations: Obligation[];
  readonly advice: Obligation[];
  readonly why: string;

  private constructor(kind: 'Permit' | 'Deny' | 'Unavailable', obligations: Obligation[], advice: Obligation[], why: string) {
    this.kind = kind;
    this.obligations = obligations;
    this.advice = advice;
    this.why = why;
  }

  static permit(obligations: Obligation[], advice: Obligation[]): Decision {
    return new Decision('Permit', obligations, advice, '');
  }

  static deny(why: string): Decision {
    return new Decision('Deny', [], [], why);
  }

  static unavailable(why: string): Decision {
    return new Decision('Unavailable', [], [], why);
  }

  isPermit(): boolean {
    return this.kind === 'Permit';
  }

  httpStatus(): number {
    return this.isPermit() ? 200 : 403;
  }
}

function copyMap(map: { [key: string]: Json }): { [key: string]: Json } {
  const out: { [key: string]: Json } = {};
  for (const key of Object.keys(map)) out[key] = map[key]!;
  return out;
}

/** The AuthZEN evaluation body both modes decide. */
export function evaluationBody(subject: Subject, item: Access, application: string, supported: string[]): Json {
  const subjectJson: { [key: string]: Json } = { type: subject.kind, id: subject.id };
  if (Object.keys(subject.properties).length > 0) subjectJson['properties'] = copyMap(subject.properties);
  const actionJson: { [key: string]: Json } = { name: item.action };
  if (Object.keys(item.actionProperties).length > 0) actionJson['properties'] = copyMap(item.actionProperties);
  const resource: { [key: string]: Json } = { type: item.resourceType, id: item.resourceId };
  if (Object.keys(item.resourceProperties).length > 0) resource['properties'] = copyMap(item.resourceProperties);
  const context = copyMap(item.context);
  context['application'] = application;
  delete context['supported_obligations'];
  if (supported.length > 0) context['supported_obligations'] = supported.slice();
  return { subject: subjectJson, action: actionJson, resource, context };
}

/** An AuthZEN obligation object (`id`, `type`, `properties`). */
export function obligationFrom(value: Json): Obligation | undefined {
  const id = asString(isObject(value) ? value['id'] : undefined);
  if (!id || !isObject(value)) return undefined;
  const kind = asString(value['type']) ?? 'custom';
  const properties = asObject(value['properties']) ?? {};
  return { id, kind, properties: copyMap(properties) };
}

/** Advice as `context.advice` carries it, in the shape `local` hands. */
export function adviceFrom(value: Json): Obligation | undefined {
  if (!isObject(value)) return undefined;
  const id = asString(value['id']);
  if (!id) return undefined;
  const properties: { [key: string]: Json } = {};
  const attributes = value['attributes'];
  if (Array.isArray(attributes)) {
    for (const attribute of attributes) {
      if (!isObject(attribute)) continue;
      const name = asString(attribute['id']);
      if (!name) continue;
      const raw = attribute['value'];
      if (raw === undefined || raw === null) continue;
      const text = typeof raw === 'string' ? raw : JSON.stringify(raw);
      const existing = properties[name];
      if (Array.isArray(existing)) existing.push(text);
      else if (existing !== undefined) properties[name] = [existing, text];
      else properties[name] = text;
    }
  }
  return { id, kind: id, properties };
}

/**
 * `central`: the catalogue's token and the subject properties it declares,
 * or `undefined` on `304`.
 */
export async function pullSubjectRoots(
  credential: Credential,
  serviceBase: string,
  token: string,
): Promise<{ token: string; roots: Set<string> } | undefined> {
  const url = `${serviceBase}/xacml/pep/authzen-catalogue`;
  const extra: [string, string][] = token.length === 0 ? [] : [['If-None-Match', `"${token}"`]];
  const answer = await credential.call('pep', 'GET', url, 'application/json', extra);
  if (answer.status === 304 && token.length > 0) return undefined;
  if (answer.status !== 200) throw new PepError('refused', `the catalogue pull answered ${answer.status}`);
  const json = answer.json();
  const rows = isObject(json) && Array.isArray(json['rows']) ? json['rows'] : undefined;
  if (!rows) throw new PepError('policy', 'the catalogue pull has no rows array');
  const roots = new Set<string>();
  for (const row of rows) {
    if (!isObject(row) || row['object'] !== 'subject') continue;
    const property = asString(row['property']);
    if (property !== undefined) roots.add(rootOf(property));
  }
  const sync = isObject(json) ? (asString(json['syncToken']) ?? '') : '';
  return { token: sync, roots };
}

