// Screens read the signed-in user's roles through useCurrentUser. In tests it
// returns the user set with setTestUser (src/testUtils/currentUser), a tenant
// admin by default, instead of calling /api/auth/me. A plain function, not a
// jest.fn, so resetMocks does not clear it; a test file may still mock the
// hook itself.
import { TextDecoder, TextEncoder } from 'util';
import { getTestUser, resetTestUser } from './testUtils/currentUser';

jest.mock('./hooks/useCurrentUser', () => {
  const actual = jest.requireActual('./hooks/useCurrentUser');
  const users = jest.requireActual('./testUtils/currentUser');
  return { ...actual, useCurrentUser: () => users.getTestUser() };
});

// react-router needs these; the jsdom version of react-scripts lacks them
Object.assign(global, { TextEncoder, TextDecoder });

afterEach(() => resetTestUser());

export { getTestUser };
