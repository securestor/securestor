// Names and versions can have 255 characters. Shorten them in the middle for
// display: versions often differ only at the end. Give the full text in a
// title attribute.
export const shorten = (text, max = 60) => {
  const chars = Array.from(String(text ?? ''));
  if (chars.length <= max) return chars.join('');
  const end = Math.floor((max - 1) / 3);
  return `${chars.slice(0, max - 1 - end).join('')}…${chars.slice(-end).join('')}`;
};

export const shortName = (name) => shorten(name, 60);
export const shortVersion = (version) => shorten(version, 32);

// shortLabel is "name:version", each shortened.
export const shortLabel = (name, version, separator = ':') =>
  [shortName(name), shortVersion(version)].filter(Boolean).join(separator);
