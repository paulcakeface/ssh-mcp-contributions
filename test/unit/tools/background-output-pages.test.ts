import { afterEach, describe, expect, it } from 'vitest';
import { EventEmitter } from 'node:events';
import type { ClientChannel } from 'ssh2';
import { BackgroundSession } from '../../../src/ssh/session.js';
import { createHarness, textOf, type Harness } from './harness.js';

let h: Harness | undefined;
afterEach(async () => { await h?.close(); h = undefined; });

async function fixture() {
  h = await createHarness();
  const channel = Object.assign(new EventEmitter(), { stderr: new EventEmitter() });
  const session = new BackgroundSession('job-id', 'job', 'dev', channel as unknown as ClientChannel, 0);
  h.setSession(session);
  const emit = (text: string, target: EventEmitter = channel) => target.emit('data', Buffer.from(text));
  const call = (args: Record<string, unknown>) => h!.client.callTool({
    name: 'read-session-output', arguments: { name: 'job', ...args },
  });
  return { channel, session, emit, call };
}

describe('background output pages', () => {
  it('freezes a redacted snapshot across pages while new output arrives', async () => {
    const { emit, call } = await fixture();
    emit('abc\u{1f680}\npassword=canary-value\n-----BEGIN PRIVATE KEY-----\nsynthetic body\n-----END PRIVATE KEY-----\nend\n');
    const first = await call({ pageSize: 4 });
    expect(first.isError).toBeFalsy();
    let page = JSON.parse(textOf(first));
    expect(page.output).toBe('abc');
    expect(page.sessionId).toBe('job-id');
    expect(page.omittedChars).toBe(0);
    const snapshotId = page.snapshotId;
    const pieces = [page.output];
    emit('later\n');
    for (let i = 0; page.nextCursor && i < 100; i++) {
      page = JSON.parse(textOf(await call({ cursor: page.nextCursor, pageSize: 8 })));
      expect(page.snapshotId).toBe(snapshotId);
      pieces.push(page.output);
    }
    expect(page.nextCursor).toBeNull();
    const output = pieces.join('');
    expect(output).toContain('abc\u{1f680}');
    expect(output).toContain('password=[REDACTED:');
    expect(output).toContain('[REDACTED:pem-private-key:');
    expect(output).not.toContain('canary-value');
    expect(output).not.toContain('synthetic body');
    expect(output).not.toContain('later');
    expect(output.endsWith('end')).toBe(true);
  });

  it('reports omitted source output and captures stderr without changing stdout', async () => {
    const { emit, channel, call } = await fixture();
    emit('a'.repeat(100001) + '\nlast\n');
    emit('warning\n', channel.stderr);
    const stdout = JSON.parse(textOf(await call({ pageSize: 100 })));
    expect(stdout).toMatchObject({ output: 'last', omittedChars: 100002, omittedLines: 1, stream: 'stdout' });
    const stderr = JSON.parse(textOf(await call({ stream: 'stderr', pageSize: 100 })));
    expect(stderr).toMatchObject({ output: 'warning', omittedChars: 0, stream: 'stderr' });
    expect(textOf(await call({ lines: 5 }))).toContain('[output truncated:');
    expect(textOf(await call({ stream: 'stderr' }))).toBe('warning');
  });

  it('refuses a stale cursor rather than returning the wrong snapshot', async () => {
    const { emit, call } = await fixture();
    emit('first line\nsecond line\n');
    const first = JSON.parse(textOf(await call({ pageSize: 4 })));
    expect(first.nextCursor).toBeTruthy();
    emit('new line\n');
    await call({ pageSize: 4 });
    const stale = await call({ cursor: first.nextCursor, pageSize: 4 });
    expect(stale.isError).toBe(true);
    expect(textOf(stale)).toMatch(/cursor|snapshot/i);
  });

  it('rejects excessively large pages and invalid line counts', async () => {
    const { call } = await fixture();
    expect((await call({ pageSize: 1000000 })).isError).toBe(true);
    expect((await call({ lines: -1 })).isError).toBe(true);
  });
});
