// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

/** `config`, `transport`, `refused`, or `policy`. */
export type PepErrorCode = 'config' | 'transport' | 'refused' | 'policy';

/** An error the package reports. `code` is a short, stable category. */
export class PepError extends Error {
  readonly code: PepErrorCode;
  constructor(code: PepErrorCode, message: string) {
    super(message);
    this.name = 'PepError';
    this.code = code;
  }
  override toString(): string {
    return `${this.code}: ${this.message}`;
  }
}
