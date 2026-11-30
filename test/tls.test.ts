// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { pepConfig } from '../src/config.ts';
import { Pep } from '../src/pep.ts';
import { keyFile } from './support.ts';

const HERE = dirname(fileURLToPath(import.meta.url));

function config(ca: string) {
  const c = pepConfig('pep-tls', 'central', keyFile('tls'), 'https://pdp.invalid', 'app');
  c.tlsCa = ca;
  return c;
}

describe('tls', () => {
  it('a real trust anchor is taken and two are too', () => {
    const root = readFileSync(join(HERE, 'data/isrg-root-x1.pem'), 'utf8');
    assert.doesNotThrow(() => Pep.create(config(root)));
    const other = readFileSync(join(HERE, 'data/isrg-root-x2.pem'), 'utf8');
    assert.doesNotThrow(() => Pep.create(config(`${root}\n${other}`)));
    assert.doesNotThrow(() => Pep.create(config(`${root}\n${root}`)));
    assert.doesNotThrow(() => Pep.create(config('')));
  });

  it('what is not a certificate is refused before anything is dialled', () => {
    assert.throws(() => Pep.create(config('not a certificate')), (error: Error) => {
      assert.match(error.message, /tlsCa/);
      return true;
    });
    const broken = '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n';
    assert.throws(() => Pep.create(config(broken)), (error: Error) => {
      assert.match(error.message, /tlsCa/);
      return true;
    });
  });
});
