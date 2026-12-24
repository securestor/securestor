// Screens read the signed-in user's roles through useCurrentUser. In tests it
// returns the user set with setTestUser (src/testUtils/currentUser), a tenant
// admin by default, instead of calling /api/auth/me. A plain function, not a
// vi.fn, so mockReset does not clear it; a test file may still mock the
// hook itself.
import { getTestUser, resetTestUser } from './testUtils/currentUser';

vi.mock('./hooks/useCurrentUser', async () => {
  const actual = await vi.importActual('./hooks/useCurrentUser');
  const users = await vi.importActual('./testUtils/currentUser');
  return { ...actual, useCurrentUser: () => users.getTestUser() };
});

afterEach(() => resetTestUser());

export { getTestUser };
