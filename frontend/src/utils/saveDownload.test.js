import { afterEach, describe, expect, it, vi } from 'vitest';
import { fileNameOf, saveDownload } from './saveDownload';

const answer = (disposition) => ({
  headers: new Headers(disposition ? { 'Content-Disposition': disposition } : {}),
  blob: async () => new Blob(['x']),
});

describe('the name of a download', () => {
  it.each([
    ['attachment; filename="EPOS_Connect_for_Win_8.8.0.53078.zip"', 'EPOS_Connect_for_Win_8.8.0.53078.zip'],
    ['attachment; filename="B_ro.zip"; filename*=UTF-8\'\'B%C3%BCro%20%281%29.zip', 'Büro (1).zip'],
    ['attachment; filename="a \\"b\\"; c.zip"', 'a "b"; c.zip'],
    ['attachment; filename=plain.bin', 'plain.bin'],
    ['attachment; filename="a.zip"; filename*=UTF-8\'\'%zz', 'a.zip'],
    ['', 'selva-1.4.5'],
  ])('%s', (header, name) => {
    expect(fileNameOf(answer(header), 'selva-1.4.5')).toBe(name);
  });
});

describe('saving', () => {
  afterEach(() => vi.restoreAllMocks());
  it('uses the name of the server', async () => {
    window.URL.createObjectURL = vi.fn(() => 'blob:x');
    window.URL.revokeObjectURL = vi.fn();
    let saved = '';
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function click() { saved = this.download; });
    await saveDownload(answer('attachment; filename="tool 8.8.0.zip"'), 'tool-1.4.5');
    expect(saved).toBe('tool 8.8.0.zip');
  });
});
