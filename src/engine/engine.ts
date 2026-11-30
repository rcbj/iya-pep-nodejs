// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

import { compile, CompileError, type PolicyDocument } from './compile.ts';
import { evaluate } from './eval.ts';
import type { Designator, Tree } from './expr.ts';

/** The canonical XACML 3.0 category of the access subject. */
export const ACCESS_SUBJECT = 'urn:oasis:names:tc:xacml:1.0:subject-category:access-subject';
/** The resource category. */
export const RESOURCE = 'urn:oasis:names:tc:xacml:3.0:attribute-category:resource';
/** The action category. */
export const ACTION = 'urn:oasis:names:tc:xacml:3.0:attribute-category:action';
/** The environment category. */
export const ENVIRONMENT = 'urn:oasis:names:tc:xacml:3.0:attribute-category:environment';
/** The status code of every decision that is not Indeterminate. */
export const STATUS_OK = 'urn:oasis:names:tc:xacml:1.0:status:ok';
/** `http://www.w3.org/2001/XMLSchema#string`. */
export const STRING = 'http://www.w3.org/2001/XMLSchema#string';

export type { PolicyDocument, Designator };
export { CompileError };

/** A typed value as a request carries it: the datatype URI and its lexical form. */
export interface AttributeValue {
  dataType: string;
  value: string;
}

/** An `xs:string` value. */
export function stringValue(value: string): AttributeValue {
  return { dataType: STRING, value };
}

/** One attribute of a request category. */
export interface Attribute {
  attributeId: string;
  issuer: string | undefined;
  includeInResult: boolean;
  values: AttributeValue[];
}

/** One category of a request. A category may appear more than once. */
export interface Category {
  category: string;
  /** The category carried a `<Content>` element. No XPath is evaluated over it. */
  hasContent: boolean;
  attributes: Attribute[];
}

/** A request, built in code. */
export interface Request {
  returnPolicyIdList: boolean;
  combinedDecision: boolean;
  categories: Category[];
}

export function emptyRequest(): Request {
  return { returnPolicyIdList: false, combinedDecision: false, categories: [] };
}

/** The decision. Extended Indeterminates are folded into `Indeterminate`. */
export type Decision = 'Permit' | 'Deny' | 'NotApplicable' | 'Indeterminate';

/** One attribute assignment. `value` is the datatype's canonical lexical form. */
export interface Assignment {
  attributeId: string;
  category: string | undefined;
  issuer: string | undefined;
  dataType: string;
  value: string;
}

/** An obligation or an advice. */
export interface Obligation {
  id: string;
  assignments: Assignment[];
}

/** The answer to one request. */
export interface Response {
  decision: Decision;
  obligations: Obligation[];
  advice: Obligation[];
  /** `...:status:ok`, or the Indeterminate cause. */
  statusCode: string;
}

/**
 * Answers a designator the request does not satisfy. `undefined` is an empty
 * bag. The PEP fetches every access-subject designator before evaluation, so
 * this is synchronous.
 */
export interface Resolver {
  resolve(designator: Designator): AttributeValue[] | undefined;
}

/** No resolver: every designator the request does not satisfy is an empty bag. */
export const NoResolver: Resolver = {
  resolve(): undefined {
    return undefined;
  },
};

/** A compiled set of policies: the root and everything it references. */
export class Policies {
  private readonly tree: Tree;
  private readonly documents: number;

  private constructor(tree: Tree, documents: number) {
    this.tree = tree;
    this.documents = documents;
  }

  /** Parses and compiles a pulled set. Exactly one row is the root. */
  static compile(rows: PolicyDocument[]): Policies {
    return new Policies(compile(rows), rows.length);
  }

  /**
   * Evaluates the root against `request`. `now` is seconds since the Unix
   * epoch (negative before 1970), the instant `current-time`, `current-date`
   * and `current-dateTime` come from.
   */
  evaluate(request: Request, now: number, resolver: Resolver = NoResolver): Response {
    return evaluate(this.tree, request, now, resolver);
  }

  /**
   * Every designator in `category` the compiled set could ask for, found
   * statically. Over-fetches; never misses one.
   */
  designators(category: string): Designator[] {
    const found = this.tree.designators.filter((d) => d.category === category);
    found.sort(compareDesignator);
    return found;
  }

  /** How many Policy and PolicySet documents were compiled. */
  len(): number {
    return this.documents;
  }
}

function compareDesignator(a: Designator, b: Designator): number {
  if (a.category < b.category) return -1;
  if (a.category > b.category) return 1;
  if (a.attributeId < b.attributeId) return -1;
  if (a.attributeId > b.attributeId) return 1;
  if (a.dataType < b.dataType) return -1;
  if (a.dataType > b.dataType) return 1;
  if (a.issuer === b.issuer) return 0;
  if (a.issuer === undefined) return -1;
  if (b.issuer === undefined) return 1;
  if (a.issuer < b.issuer) return -1;
  if (a.issuer > b.issuer) return 1;
  return 0;
}
