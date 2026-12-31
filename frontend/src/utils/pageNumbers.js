/**
 * The page numbers to show in a pagination: up to `count` in a row, with the
 * current page in the middle where possible.
 */
export const pageNumbers = (current, total, count = 5) => {
  const length = Math.min(count, total);
  const first = Math.max(1, Math.min(current - Math.floor(count / 2), total - length + 1));
  return Array.from({ length }, (_, i) => first + i);
};
