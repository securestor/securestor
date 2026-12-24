// Links from packages, scanners and builds come from outside: only web
// addresses may become links ("javascript:" would run in the user's session).
export const safeUrl = (value) => {
  try {
    const url = new URL(String(value));
    return url.protocol === 'https:' || url.protocol === 'http:' ? url.href : undefined;
  } catch {
    return undefined;
  }
};
