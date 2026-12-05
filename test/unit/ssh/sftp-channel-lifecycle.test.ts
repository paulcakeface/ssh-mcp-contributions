import { describe, it, expect, vi } from 'vitest';
import { EventEmitter } from 'node:events';
import { Readable, Writable } from 'node:stream';
import type { SFTPWrapper } from 'ssh2';
import { SSHConnection } from '../../../src/ssh/connection.js';
import { SftpClient } from '../../../src/ssh/sftp.js';
import { makeProfile } from '../../fixtures/profile.js';

function fixture(timeout = 100) {
  const handle = Object.assign(new EventEmitter(), {
    stat: (_path: string, cb: Function) => cb(undefined, { size: 3 }),
    createReadStream: vi.fn(() => Readable.from([Buffer.from('abc')])),
    createWriteStream: vi.fn(() => new Writable({ write(_chunk, _enc, cb) { cb(); } })),
    end: vi.fn(),
  });
  const open = vi.fn((cb: Function) => cb(undefined, handle));
  const conn = new SSHConnection(makeProfile({ timeout, transferTimeoutMs: timeout }), {} as never, new Map());
  vi.spyOn(conn, 'ensureConnected').mockResolvedValue(undefined);
  vi.spyOn(conn, 'getClient').mockReturnValue({ sftp: open } as never);
  return { handle, open, conn, ftp: new SftpClient(conn) };
}

describe('SFTP subsystem lifetime', () => {
  it('keeps the connection leased and waits for peer close before returning', async () => {
    const f = fixture();
    let settled = false;
    const result = f.ftp.download({ remotePath: '/tmp/test' }).finally(() => { settled = true; });
    await vi.waitFor(() => expect(f.handle.end).toHaveBeenCalledTimes(1));
    expect(settled).toBe(false);
    expect(f.conn.toInfo().activeOperations).toBe(1);
    f.handle.emit('close');
    expect(await result).toEqual(Buffer.from('abc'));
    expect(f.conn.toInfo().activeOperations).toBe(0);
    expect(f.handle.listenerCount('close')).toBe(0);
  });

  it('does not wait indefinitely for a missing subsystem acknowledgement or reopen it', async () => {
    const f = fixture(30);
    let callback: Function | undefined;
    f.open.mockImplementation(cb => { callback = cb; });
    await expect(f.ftp.download({ remotePath: '/tmp/test' })).rejects.toThrow(/SFTP channel open timed out/);
    expect(f.open).toHaveBeenCalledTimes(1);
    expect(f.conn.toInfo().activeOperations).toBe(0);
    // The abandoned SFTP subsystem must not remain open if the ack arrives later.
    callback!(undefined, f.handle as unknown as SFTPWrapper);
    expect(f.handle.end).toHaveBeenCalledTimes(1);
    expect(f.handle.createReadStream).not.toHaveBeenCalled();
  }, 2000);

  it('closes a late handle after cancellation without dispatching file operations', async () => {
    const f = fixture();
    const abort = new AbortController();
    let callback: Function | undefined;
    f.open.mockImplementation(cb => { callback = cb; });
    const pending = f.ftp.download({ remotePath: '/tmp/test', abortSignal: abort.signal }).catch(error => error);
    await vi.waitFor(() => expect(f.open).toHaveBeenCalledTimes(1));
    abort.abort(new Error('cancelled by test'));
    expect(await pending).toMatchObject({ message: 'cancelled by test' });
    callback!(undefined, f.handle);
    expect(f.handle.end).toHaveBeenCalledTimes(1);
    expect(f.handle.createReadStream).not.toHaveBeenCalled();
    expect(f.conn.toInfo().activeOperations).toBe(0);
  });

  it('retains the completed bytes when only channel teardown is unconfirmed, bounded by the profile', async () => {
    const f = fixture(30);
    const warn = vi.spyOn(console, 'error').mockImplementation(() => {});
    try {
      expect(await f.ftp.download({ remotePath: '/tmp/test' })).toEqual(Buffer.from('abc'));
      expect(warn).toHaveBeenCalledWith(expect.stringMatching(/SFTP.*close.*unconfirmed/i));
      expect(f.conn.toInfo().activeOperations).toBe(0);
      expect(f.handle.listenerCount('close')).toBe(0);
    } finally { warn.mockRestore(); }
  }, 2000);

  it('bounds a legacy download which stops delivering bytes', async () => {
    const f = fixture(30);
    f.handle.createReadStream.mockImplementation(() => new Readable({ read() {} }));
    f.handle.end.mockImplementation(() => f.handle.emit('close'));
    await expect(f.ftp.download({ remotePath: '/tmp/test' })).rejects.toThrow(/stalled|timed out/);
    expect(f.conn.toInfo().activeOperations).toBe(0);
  }, 2000);

  it('does not report a clean premature read close as a complete legacy file', async () => {
    const f = fixture();
    f.handle.createReadStream.mockImplementation(() => new Readable({
      read() { this.push(Buffer.from('a')); this.destroy(); },
    }));
    f.handle.end.mockImplementation(() => f.handle.emit('close'));
    await expect(f.ftp.download({ remotePath: '/tmp/test' })).rejects.toThrow(/premature|closed/i);
  });

  it('does not start a legacy upload after cancellation', async () => {
    const f = fixture();
    const abort = new AbortController();
    abort.abort(new Error('cancelled before upload'));
    await expect(f.ftp.upload({ remotePath: '/tmp/test', content: 'abc', abortSignal: abort.signal })).rejects.toThrow(/cancelled before upload/);
    expect(f.open).not.toHaveBeenCalled();
    expect(f.handle.createWriteStream).not.toHaveBeenCalled();
  });
});
