// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

import type { Bag, Func } from './function.ts';
import type { TargetIndex } from './target-index.ts';
import type { TypeName } from './value.ts';

export interface Designator {
  category: string;
  attributeId: string;
  dataType: string;
  issuer: string | undefined;
}

export type Expr =
  | { k: 'literal'; bag: Bag }
  | { k: 'badLiteral' }
  | { k: 'designator'; id: number; mustBePresent: boolean }
  | { k: 'selector' }
  | { k: 'variable'; index: number }
  | { k: 'apply'; func: Func; args: Expr[] }
  | { k: 'function'; func: Func };

export interface MatchExpr {
  func: Func;
  literal: Expr;
  attribute: Expr;
}

/** AnyOfs of AllOfs of Matches. Empty matches all. */
export type Target = MatchExpr[][][];

export type Effect = 'Permit' | 'Deny';

export function parseEffect(text: string): Effect | undefined {
  if (text === 'Permit' || text === 'Deny') return text;
  return undefined;
}

export interface AssignmentExpr {
  attributeId: string;
  category: string | undefined;
  issuer: string | undefined;
  expr: Expr;
}

export interface Holder {
  id: string;
  on: Effect | undefined;
  assignments: AssignmentExpr[];
}

export interface Rule {
  effect: Effect;
  target: Target;
  condition: Expr | undefined;
  obligations: Holder[];
  advice: Holder[];
}

export type Alg =
  | { k: 'denyOverrides' }
  | { k: 'permitOverrides' }
  | { k: 'denyUnlessPermit' }
  | { k: 'permitUnlessDeny' }
  | { k: 'firstApplicable' }
  | { k: 'onlyOneApplicable' }
  | { k: 'legacyRule'; effect: Effect }
  | { k: 'legacyPolicy'; effect: Effect };

export type Body = { k: 'rules'; rules: Rule[] } | { k: 'children'; children: number[] };

export interface Node {
  id: string;
  target: Target;
  alg: Alg;
  body: Body;
  index: TargetIndex | undefined;
  obligations: Holder[];
  advice: Holder[];
}

export interface Tree {
  nodes: Node[];
  root: number;
  variables: Expr[];
  designators: Designator[];
  designatorTypes: TypeName[];
}
