// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

export {
  catalogueFromPull,
  mapEvaluation,
  outcome,
  readRow,
  type Catalogue,
  type Outcome,
  type Refusal,
  type Row,
  type Trusted,
} from './authzen.ts';
export {
  DEFAULT_CLIENT_ID,
  fromJson,
  pepConfig,
  validate,
  type Mode,
  type PepConfig,
} from './config.ts';
export { access, Decision, user, type Access, type Obligation, type Subject } from './decision.ts';
export { PepError, type PepErrorCode } from './error.ts';
export { jwkThumbprint, pemThumbprint } from './key.ts';
export { Pep, POLICIES_CHANGED_EVENT, PROTOCOL_VERSION, type EventStream, type Status } from './pep.ts';

import type { PepConfig } from './config.ts';
import { Pep } from './pep.ts';

/** Checks the configuration and reads the key. Sends nothing. */
export function create(config: PepConfig): Pep {
  return Pep.create(config);
}
