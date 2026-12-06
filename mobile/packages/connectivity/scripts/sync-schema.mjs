// Copies the canonical inner-message schema from the .NET project into this package.
// The .NET file is the source of truth; test/schema.test.ts fails if the two copies differ.
import {copyFileSync} from 'node:fs';
import {dirname, join} from 'node:path';
import {fileURLToPath} from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const from = join(here, '..', '..', '..', '..', 'src', 'FreeRein.Connectivity.Protocol', 'schema', 'inner-message-v1.json');
const to = join(here, '..', 'src', 'schema', 'inner-message-v1.json');
copyFileSync(from, to);
console.log(`copied ${from} -> ${to}`);
