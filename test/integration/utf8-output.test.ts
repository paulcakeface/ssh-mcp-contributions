import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { checkAllServers, allServersUp, setupEnv, createConnection } from './fixtures.js';
import type { SSHConnection } from '../../src/ssh/connection.js';
import type { BackgroundSession } from '../../src/ssh/session.js';

const available = allServersUp(await checkAllServers());
let env: ReturnType<typeof setupEnv>;
let conn: SSHConnection;

// Separate writes with a short pause exercise the real SSH path, while the
// unit tests deterministically split every byte even if a network coalesces
// the writes in this integration test. Octal escapes avoid locale-dependent
// shell encoding and put exactly these bytes on the channel.
const splitText = "printf 'caf\\303'; sleep 0.2; printf '\\251\\n'";

beforeAll(async () => {
  if (!available) return;
  env = setupEnv();
  conn = await createConnection('admin');
});

afterAll(async () => {
  await conn?.close();
  env?.restore();
});

describe.skipIf(!available)('UTF-8 output across real SSH writes', () => {
  it('preserves independently split stdout and stderr', async () => {
    const result = await conn.exec(
      splitText + "; printf '\\342' >&2; sleep 0.2; printf '\\202\\254\\n' >&2",
    );
    expect(result.exitCode).toBe(0);
    expect(result.stdout).toBe('café\n');
    expect(result.stderr).toBe('€\n');
    expect(result.truncation).toBeUndefined();
  });

  it('preserves split output in an interactive shell', async () => {
    const session = await conn.openSession({ name: 'utf8-interactive', type: 'interactive' });
    try {
      const result = await session.run(splitText);
      expect(result.exitCode).toBe(0);
      expect(result.stdout).toBe('café');
    } finally {
      await conn.closeSession('utf8-interactive');
    }
  }, 15000);

  it('preserves split output while polling a background job', async () => {
    const session = await conn.openSession({
      name: 'utf8-background', type: 'background', command: splitText + '; sleep 2',
    }) as BackgroundSession;
    try {
      await expect.poll(() => session.readOutput(), { timeout: 5000, interval: 100 }).toBe('café');
    } finally {
      await conn.closeSession('utf8-background');
    }
  }, 15000);
});
