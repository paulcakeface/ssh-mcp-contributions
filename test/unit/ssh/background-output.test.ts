import { describe, it, expect } from 'vitest';
import { EventEmitter } from 'node:events';
import type { ClientChannel } from 'ssh2';
import { BackgroundSession } from '../../../src/ssh/session.js';

function fixture() {
  const channel = Object.assign(new EventEmitter(), { stderr: new EventEmitter() });
  const session = new BackgroundSession('id', 'job', 'dev', channel as unknown as ClientChannel, 0);
  const emit = (s: string, stream = channel) => stream.emit('data', Buffer.from(s));
  return { channel, session, emit };
}

describe('bounded background output retention', () => {
  it('never retains an unbounded partial line, or returns a misleading suffix of it', () => {
    const { session, emit } = fixture();
    emit('old\n');
    for (let i = 0; i < 300; i++) emit('x'.repeat(1000));
    expect(session.readOutput()).toBe('');
    emit('more\nlast\n');
    expect(session.readOutput()).toBe('last');
    expect(session.outputSnapshot()).toMatchObject({
      output: 'last', omittedChars: 300009, omittedLines: 2, partialDiscarded: false,
    });
  });

  it('bounds the combined complete and partial output window', () => {
    const { session, emit } = fixture();
    emit('a'.repeat(60000) + '\n');
    emit('b'.repeat(60000));
    expect(session.readOutput()).toBe('b'.repeat(60000));
    expect(session.outputSnapshot()).toMatchObject({ omittedChars: 60001, omittedLines: 1 });
  });

  it('accounts for evicted newline-terminated records without inventing newlines', () => {
    const { session, emit, channel } = fixture();
    emit('x\n'.repeat(10001));
    expect(session.outputSnapshot()).toMatchObject({ omittedChars: 2, omittedLines: 1 });
    emit('last');
    channel.emit('close', 0);
    expect(session.readOutput(2)).toBe('x\nlast');
    expect(session.outputSnapshot()).toMatchObject({ omittedChars: 4, omittedLines: 2 });
  });

  it('retains stderr separately and preserves valid Unicode across chunks', () => {
    const { session, channel, emit } = fixture();
    emit('stdout\n');
    for (const byte of Buffer.from('café\n')) channel.stderr.emit('data', Buffer.from([byte]));
    expect(session.readOutput()).toBe('stdout');
    expect(session.outputSnapshot('stderr')).toMatchObject({ output: 'café', omittedChars: 0 });
  });

  it('accounts for an oversized final line at channel close', () => {
    const { session, emit, channel } = fixture();
    emit('a'.repeat(100001));
    expect(session.outputSnapshot()).toMatchObject({ output: '', omittedChars: 100001, omittedLines: 0, partialDiscarded: true });
    channel.emit('close', 0);
    expect(session.outputSnapshot()).toMatchObject({ output: '', omittedChars: 100001, omittedLines: 1, partialDiscarded: false });
  });
});
