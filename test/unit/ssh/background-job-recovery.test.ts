import { describe, it, expect, vi } from 'vitest';
import { EventEmitter } from 'node:events';
import type { ClientChannel } from 'ssh2';
import { SessionManager } from '../../../src/ssh/session-manager.js';
import { BackgroundSession } from '../../../src/ssh/session.js';
import { makeProfile } from '../../fixtures/profile.js';

function channel() {
  return Object.assign(new EventEmitter(), { stderr: new EventEmitter(), end: vi.fn() });
}

function fixture(limit = 5, timeout = 60_000) {
  const channels: ReturnType<typeof channel>[] = [];
  let release: (() => void) | undefined;
  const hold = new Promise<void>(resolve => { release = resolve; });
  let held = false;
  const openExec = vi.fn(async () => {
    if (held) await hold;
    const ch = channel();
    channels.push(ch);
    return ch as unknown as ClientChannel;
  });
  const manager = new SessionManager({
    profile: () => makeProfile({ sessionMaxPerConnection: limit, timeout }),
    openExec,
    openShell: async () => { throw new Error('not used'); },
    onChannelOpened: () => {},
    onChannelClosed: () => {},
  });
  const open = (name: string) => manager.open({ name, type: 'background', command: 'echo done' });
  return { channels, manager, openExec, open, hold: () => { held = true; }, release: () => release!() };
}

describe('background job identity and terminal receipts', () => {
  it('reserves a name before an asynchronous channel open', async () => {
    const f = fixture();
    f.hold();
    const first = f.open('same');
    const second = f.open('same').catch(error => error);
    f.release();
    await first;
    expect(await second).toMatchObject({ message: expect.stringMatching(/already exists|starting/) });
    expect(f.openExec).toHaveBeenCalledTimes(1);
  });

  it('counts pending opens against the profile limit', async () => {
    const f = fixture(1);
    f.hold();
    const first = f.open('one');
    const second = f.open('two').catch(error => error);
    f.release();
    await first;
    expect(await second).toMatchObject({ message: expect.stringMatching(/limit/) });
    expect(f.openExec).toHaveBeenCalledTimes(1);
  });

  it('keeps a completed job readable and refuses an accidental repeat', async () => {
    const f = fixture();
    const first = await f.open('build');
    f.channels[0].emit('data', Buffer.from('build finished\n'));
    f.channels[0].emit('close', 7);
    expect(f.manager.size).toBe(0);
    expect(f.manager.get('build')).toBeUndefined();
    const job = f.manager.getJob('build');
    expect(job?.info).toMatchObject({ id: first.id, jobState: 'failed', exitCode: 7 });
    expect((job?.session as BackgroundSession).readOutput()).toBe('build finished');
    expect(f.manager.listInfo(true)).toContainEqual(expect.objectContaining({ id: first.id, exitCode: 7 }));
    await expect(f.open('build')).rejects.toThrow(/already exists|retained/);
    expect(f.openExec).toHaveBeenCalledTimes(1);
    await f.manager.close('build', first.id);
    const next = await f.open('build');
    expect(next.id).not.toBe(first.id);
    expect(() => f.manager.getJob('build', first.id)).toThrow(/identity|id mismatch/i);
  });

  it('does not invent success when the channel closes without exit status', async () => {
    const f = fixture();
    const first = await f.open('unknown');
    f.channels[0].emit('close');
    expect(f.manager.getJob('unknown', first.id)?.info).toMatchObject({
      jobState: 'unknown', exitCode: null,
    });
    await expect(f.open('unknown')).rejects.toThrow(/already exists|retained/);
  });

  it('keeps terminal receipt expiry fixed even while results are polled', async () => {
    const f = fixture();
    vi.useFakeTimers();
    try {
      const first = await f.open('short');
      f.channels[0].emit('close', 0);
      vi.advanceTimersByTime(14 * 60_000);
      expect(f.manager.getJob('short', first.id)?.info.jobState).toBe('succeeded');
      vi.advanceTimersByTime(2 * 60_000);
      await f.manager.reapExpired();
      expect(f.manager.getJob('short')).toBeUndefined();
      expect(f.manager.retainedJobCount).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it('bounds retained terminal jobs without occupying active channel slots', async () => {
    const f = fixture(1);
    for (let i = 0; i < 20; i++) {
      await f.open('job-' + i);
      f.channels[i].emit('close', 0);
    }
    expect(f.manager.size).toBe(0);
    expect(f.manager.retainedJobCount).toBeLessThanOrEqual(16);
    expect(f.manager.getJob('job-19')?.info.jobState).toBe('succeeded');
  });
});

describe('uncertain background dispatch', () => {
  it('never automatically repeats an ambiguous exec acknowledgement failure', async () => {
    const f = fixture();
    f.openExec.mockRejectedValueOnce(new Error('Unable to exec'));
    await expect(f.open('ambiguous')).rejects.toThrow(/outcome unknown/i);
    expect(f.openExec).toHaveBeenCalledTimes(1);
    const receipt = f.manager.getJob('ambiguous');
    expect(receipt?.info).toMatchObject({ jobState: 'unknown', exitCode: null });
    expect(receipt?.session).toBeUndefined();
    await expect(f.open('ambiguous')).rejects.toThrow(/already exists/);
    await expect(f.manager.close('ambiguous')).rejects.toThrow(/exact sessionId/);
    expect(await f.manager.close('ambiguous', receipt!.info.id)).toBe('acknowledged');
    expect(f.openExec).toHaveBeenCalledTimes(1);
  });

  it('bounds waiting for a background exec acknowledgement and retains the reservation', async () => {
    const f = fixture(5, 30);
    f.hold();
    vi.useFakeTimers();
    try {
      const pending = f.open('slow').catch(error => error);
      await vi.advanceTimersByTimeAsync(31);
      expect(await pending).toMatchObject({ message: expect.stringMatching(/outcome unknown/i) });
      expect(f.manager.getJob('slow')?.info.jobState).toBe('unknown');
      await expect(f.open('slow')).rejects.toThrow(/already exists/);
      f.release();
      await vi.advanceTimersByTimeAsync(3501);
      expect(f.manager.get('slow')).toBeUndefined();
      expect(f.openExec).toHaveBeenCalledTimes(1);
    } finally {
      vi.useRealTimers();
    }
  });
});
