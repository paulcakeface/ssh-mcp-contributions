export interface BackgroundOutputSnapshot {
  /** The retained logical lines, matching the historical readOutput format. */
  output: string;
  /** UTF-16 code units discarded from the original stream, including newlines. */
  omittedChars: number;
  /** Complete logical lines discarded (also counts an unterminated line on EOF). */
  omittedLines: number;
  /** An oversized in-flight line is being discarded until its next newline. */
  partialDiscarded: boolean;
}

interface Line {
  text: string;
  chars: number;
}

/**
 * Bounded per-stream retention. Both completed lines and the unfinished line
 * count against the limits. An overlong line is dropped whole, not cut through
 * a possible secret assignment; retain the complete suffix after that line.
 * Counts refer to decoded UTF-16 units before display formatting/redaction.
 */
export class BackgroundOutput {
  private static readonly MAX_CHARS = 100_000;
  private static readonly MAX_LINES = 10_000;
  private lines: Line[] = [];
  private head = 0;
  private chars = 0;
  private total = 0;
  private partial = '';
  private discarding = false;
  private omittedLines = 0;

  append(text: string): void {
    this.total += text.length;
    let start = 0;
    while (start < text.length) {
      const newline = text.indexOf('\n', start);
      const end = newline < 0 ? text.length : newline;
      const length = end - start;
      if (!this.discarding) {
        if (this.partial.length + length + (newline < 0 ? 0 : 1) > BackgroundOutput.MAX_CHARS) {
          // Drop older records too, so the retained window is a contiguous
          // tail and the cumulative omission count describes a prefix.
          while (this.head < this.lines.length) this.evict();
          this.partial = '';
          this.discarding = true;
        } else {
          this.partial += text.slice(start, end);
        }
      }
      if (newline >= 0) {
        if (this.discarding) {
          this.omittedLines++;
        } else {
          this.lines.push({ text: this.partial, chars: this.partial.length + 1 });
          this.chars += this.partial.length + 1;
        }
        this.partial = '';
        this.discarding = false;
        this.trim();
      }
      start = newline < 0 ? text.length : newline + 1;
    }
    this.trim();
    this.compact();
  }

  finish(): void {
    if (this.discarding) {
      this.omittedLines++;
      this.discarding = false;
    } else if (this.partial) {
      this.lines.push({ text: this.partial, chars: this.partial.length });
      this.chars += this.partial.length;
      this.partial = '';
    }
    this.trim();
    this.compact();
  }

  private evict(): void {
    this.chars -= this.lines[this.head].chars;
    // Release the evicted string immediately, not only when compacting.
    this.lines[this.head++] = { text: '', chars: 0 };
    this.omittedLines++;
  }

  private trim(): void {
    while (this.head < this.lines.length &&
      (this.chars + this.partial.length > BackgroundOutput.MAX_CHARS ||
       this.lines.length - this.head + Number(Boolean(this.partial)) > BackgroundOutput.MAX_LINES)) {
      this.evict();
    }
    this.compact();
  }

  private compact(): void {
    // Avoid an O(n) shift for each record in a chatty command, but release
    // evicted strings regularly so the physical allocation is bounded too.
    if (this.head && (this.head >= 1024 || this.head === this.lines.length)) {
      this.lines.splice(0, this.head);
      this.head = 0;
    }
  }

  readTail(lines: number): string {
    const retained = this.lines.slice(this.head).map(line => line.text);
    if (this.partial) retained.push(this.partial);
    return retained.slice(-lines).join('\n');
  }

  snapshot(): BackgroundOutputSnapshot {
    return {
      output: this.readTail(BackgroundOutput.MAX_LINES),
      omittedChars: this.total - this.chars - this.partial.length,
      omittedLines: this.omittedLines,
      partialDiscarded: this.discarding,
    };
  }
}
