import { describe, it, expect, vi } from 'vitest';
import { EventEmitter } from 'node:events';
import type { ClientChannel } from 'ssh2';
import { InteractiveSession } from '../../../src/ssh/session.js';

function fixture() {
  const channel = Object.assign(new EventEmitter(), {
    write: vi.fn((_chunk: string) => true),
    signal: vi.fn(),
    end: vi.fn(),
  });
  const session = new InteractiveSession('id', 'shell', 'dev', channel as unknown as ClientChannel, 60_000);
  const emit = (s: string) => channel.emit('data', Buffer.from(s));
  function markers() {
    const line = channel.write.mock.calls[0][0];
    const b = /printf '%s%s\\n' '([^']+)' '([^']+)'/.exec(line)!;
    const e = /printf '%s%s__%s__%s\\n' '([^']+)' '([^']+)'/.exec(line)!;
    return { begin: b[1] + b[2], end: e[1] + e[2] };
  }
  return { channel, session, emit, markers };
}

describe('interactive completion framing', () => {
  it('waits for the complete newline-terminated trailer, including long CWDs', async () => {
    const { channel, session, emit, markers } = fixture();
    const run = session.run('pwd', 1000);
    const { begin, end } = markers();
    emit(begin + '\nhello\n' + end + '__7__/tmp');
    const stillReading = channel.listenerCount('data') === 1;
    const rest = '/' + 'x'.repeat(200) + '/directory ';
    emit(rest);
    emit('\r');
    const waitingForNewline = channel.listenerCount('data') === 1;
    emit('\n');
    const result = await run;
    expect(stillReading).toBe(true);
    expect(waitingForNewline).toBe(true);
    expect(result).toMatchObject({ stdout: 'hello', exitCode: 7, cwd: '/tmp' + rest });
    expect(channel.listenerCount('data')).toBe(0);
  });

  it('refuses another command while the same shell already has an unfinished one', async () => {
    const { channel, session, emit, markers } = fixture();
    const run = session.run('echo first', 1000);
    const { begin, end } = markers();
    const second = session.run('echo second', 100);
    const observed = second.catch(error => error);
    emit(begin + '\nfirst\n' + end + '__0__/tmp\n');
    expect((await run).stdout).toBe('first');
    expect(await observed).toMatchObject({ message: expect.stringMatching(/busy|already.*running/i) });
    expect(channel.write).toHaveBeenCalledTimes(1);
  });

  it('rejects a disconnected shell promptly and detaches command listeners', async () => {
    const { channel, session } = fixture();
    const controller = new AbortController();
    const detach = vi.spyOn(controller.signal, 'removeEventListener');
    const pending = session.run('sleep 10', 300, controller.signal);
    const result = pending.catch(error => error);
    channel.emit('close');
    expect(await result).toMatchObject({ message: expect.stringMatching(/closed|disconnect/i) });
    expect(channel.listenerCount('data')).toBe(0);
    expect(channel.listenerCount('close')).toBe(1);
    expect(detach).toHaveBeenCalled();
  });

  it('does not reuse a shell after a timed-out command with uncertain completion', async () => {
    const { session, channel } = fixture();
    const pending = session.run('sleep 10', 20);
    await expect(pending).rejects.toThrow(/timed out/);
    await expect(session.run('echo next', 20)).rejects.toThrow(/not active/);
    expect(channel.write.mock.calls.filter(c => c[0].includes('echo next'))).toHaveLength(0);
    channel.emit('close');
  });
});

describe('bounded interactive output and active-command lifetime', () => {
  it('discloses overflow rather than returning a suffix as complete output', async () => {
    const { session, emit, markers } = fixture();
    const run = session.run('echo large', 2000);
    const { begin, end } = markers();
    emit(begin + '\n');
    emit('x'.repeat(2 * 1_048_576 + 100));
    emit('\n' + end + '__0__/tmp\n');
    const result = await run;
    expect(result).toMatchObject({ exitCode: 0, stdout: '', outputIncomplete: true });
    const { commandOutput } = await import('../../../src/tools/results.js');
    expect(commandOutput(result).content[0].text).toContain('interactive output exceeded');
  });
  it('does not reap an interactive shell while a bounded command is in flight', async () => {
    const { session, emit, markers } = fixture();
    session.ttlMs = 1;
    const run = session.run('sleep 1', 2000);
    const { begin, end } = markers();
    session.lastActivity = new Date(Date.now() - 1000);
    expect(session.isExpired()).toBe(false);
    emit(begin + '\nfinished\n' + end + '__0__/tmp\n');
    expect(await run).toMatchObject({ stdout: 'finished', exitCode: 0 });
    session.lastActivity = new Date(Date.now() - 1000);
    expect(session.isExpired()).toBe(true);
  });
});

describe('interactive channel teardown', () => {
  it('waits for acknowledged close and blocks another command during teardown', async () => {
    const { session, channel } = fixture();
    let settled = false;
    const first = session.close().then(result => { settled = true; return result; });
    const second = session.close();
    await Promise.resolve();
    await Promise.resolve();
    const premature = settled;
    const endCalls = channel.end.mock.calls.length;
    await expect(session.run('echo should-not-run', 100)).rejects.toThrow(/not active/);
    channel.emit('close');
    expect(await first).toBe('closed');
    expect(await second).toBe('closed');
    expect(premature).toBe(false);
    expect(endCalls).toBe(1);
    expect(channel.listenerCount('close')).toBe(1);
  });

  it('does not claim acknowledged closure when the peer never closes', async () => {
    vi.useFakeTimers();
    try {
      const { session, channel } = fixture();
      const result = session.close();
      await vi.advanceTimersByTimeAsync(4000);
      expect(await result).toBe('stop-unconfirmed');
      expect(channel.listenerCount('close')).toBe(1);
      await expect(session.run('echo should-not-run', 100)).rejects.toThrow(/not active/);
    } finally { vi.useRealTimers(); }
  });
});
