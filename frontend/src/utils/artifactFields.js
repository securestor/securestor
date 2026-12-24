/**
 * Length limits of an artifact's text fields, as the server enforces them
 * (internal/validation/fields.go). Lengths count characters, not UTF-16 units.
 */
export const ARTIFACT_LIMITS = { name: 255, version: 255, license: 100, tag: 100 };

const length = (value) => [...value].length;

/** "production, stable" as a list, without blanks and duplicates. */
export const splitTags = (value) => [...new Set(String(value || '').split(',').map((t) => t.trim()).filter(Boolean))];

const tooLong = (label, value, max) => {
  const n = length(String(value || '').trim());
  return n > max ? `${label} has ${n} characters. The limit is ${max}.` : '';
};

/** Problems with the fields' lengths, by field: {} when all of them fit. */
export const artifactFieldErrors = ({ name, version, license, tags }) => {
  const errors = {
    name: tooLong('Name', name, ARTIFACT_LIMITS.name),
    version: tooLong('Version', version, ARTIFACT_LIMITS.version),
    license: tooLong('License', license, ARTIFACT_LIMITS.license),
    tags: '',
  };
  const long = splitTags(tags).find((t) => length(t) > ARTIFACT_LIMITS.tag);
  if (long) errors.tags = tooLong(`Tag "${[...long].slice(0, 20).join('')}…"`, long, ARTIFACT_LIMITS.tag);
  return Object.fromEntries(Object.entries(errors).filter(([, message]) => message));
};
