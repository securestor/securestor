/**
 * The only place that writes to the browser console. A production build stays
 * silent: error objects can hold server replies, addresses and names, and
 * screens show the user what went wrong themselves.
 */
const write = (method) => (...args) => {
  if (process.env.NODE_ENV !== 'production') {
    // eslint-disable-next-line no-console
    console[method](...args);
  }
};

const logger = {
  debug: write('debug'),
  warn: write('warn'),
  error: write('error'),
};

export default logger;
