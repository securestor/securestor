// Puts PNG pictures of the same size into one animated PNG. Browsers and
// GitHub show it like any picture; other programs show the first frame.
import { crc32 } from 'node:zlib';

const SIGNATURE = Buffer.from('89504e470d0a1a0a', 'hex');

function* chunks(png) {
  for (let i = SIGNATURE.length; i < png.length;) {
    const length = png.readUInt32BE(i);
    yield { type: png.toString('latin1', i + 4, i + 8), data: png.subarray(i + 8, i + 8 + length) };
    i += length + 12;
  }
}

const chunk = (type, data) => {
  const body = Buffer.concat([Buffer.from(type, 'latin1'), data]);
  const out = Buffer.alloc(body.length + 8);
  out.writeUInt32BE(data.length, 0);
  body.copy(out, 4);
  out.writeUInt32BE(crc32(body) >>> 0, body.length + 4);
  return out;
};

const words = (...values) => {
  const b = Buffer.alloc(values.length * 4);
  values.forEach((v, i) => b.writeUInt32BE(v, i * 4));
  return b;
};

// animate joins the frames; each is shown for `seconds`, all of them `plays`
// times, and the last one stays.
export function animate(frames, { seconds = 4, plays = 2 } = {}) {
  const parts = frames.map((f) => [...chunks(f)]);
  const header = parts[0].find((c) => c.type === 'IHDR').data;
  const out = [SIGNATURE, chunk('IHDR', header), chunk('acTL', words(frames.length, plays))];
  let sequence = 0;
  parts.forEach((frame, i) => {
    if (!frame.find((c) => c.type === 'IHDR').data.equals(header)) throw new Error('the frames differ in size or color type');
    const timing = Buffer.alloc(6); // seconds as a fraction, then: replace the last frame
    timing.writeUInt16BE(Math.round(seconds * 10), 0);
    timing.writeUInt16BE(10, 2);
    out.push(chunk('fcTL', Buffer.concat([words(sequence++, header.readUInt32BE(0), header.readUInt32BE(4), 0, 0), timing])));
    for (const { type, data } of frame) {
      if (type === 'IDAT') out.push(i === 0 ? chunk('IDAT', data) : chunk('fdAT', Buffer.concat([words(sequence++), data])));
    }
  });
  out.push(chunk('IEND', Buffer.alloc(0)));
  return Buffer.concat(out);
}
