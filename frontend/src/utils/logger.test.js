import logger from './logger';

const env = process.env.NODE_ENV;
afterEach(() => {
  process.env.NODE_ENV = env;
  vi.restoreAllMocks();
});

test.each(['debug', 'warn', 'error'])('%s is silent in production', (method) => {
  const spy = vi.spyOn(console, method).mockImplementation(() => {});
  logger[method]('while developing', { a: 1 });
  expect(spy).toHaveBeenCalledWith('while developing', { a: 1 });
  process.env.NODE_ENV = 'production';
  logger[method]('secret');
  expect(spy).toHaveBeenCalledTimes(1);
});
