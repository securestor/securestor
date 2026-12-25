// fileNameOf is the name the server gives a download, or the fallback.
// filename* (RFC 6266) carries letters outside ASCII, so it comes first.
export function fileNameOf(response, fallback = 'download') {
  const header = response.headers.get('Content-Disposition') || '';
  const extended = /filename\*=(?:UTF-8)''([^;]+)/i.exec(header)?.[1];
  if (extended) {
    try {
      return decodeURIComponent(extended.trim());
    } catch { /* badly encoded: use the plain name */ }
  }
  const quoted = /filename="((?:[^"\\]|\\.)*)"/i.exec(header)?.[1];
  return quoted?.replace(/\\(.)/g, '$1') || /filename=([^";]+)/i.exec(header)?.[1].trim() || fallback;
}

// saveDownload stores the body of a response as a file, under the server's name.
export async function saveDownload(response, fallback) {
  const name = fileNameOf(response, fallback);
  const url = window.URL.createObjectURL(await response.blob());
  const link = document.createElement('a');
  link.href = url;
  link.download = name;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.setTimeout(() => window.URL.revokeObjectURL(url), 0);
  return name;
}
