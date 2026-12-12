import { AuthSignupService } from './AuthSignup.service';

it('returns an interactive user on the first OIDC sign-in without a database reload', async () => {
  const query = {
    findOne: jest.fn().mockResolvedValue(undefined),
    // MariaDB inserts return the supplied fields and the generated ID.
    insert: async (fields: object) => ({ ...fields, id: 7 }),
  };
  const service = new AuthSignupService(
    { get: () => ({ disabled: false }) } as any,
    { emitAsync: jest.fn() } as any,
    { createTenant: async () => ({ id: 1, organizationId: 'org' }) } as any,
    { set: jest.fn() } as any,
    { query: () => query } as any,
  );

  const user = await service.signUpWithIdentity({
    email: 'new@example.test',
    firstName: 'New',
    lastName: 'Member',
  });

  expect(user).toMatchObject({
    identityType: 'user',
    active: true,
    verified: true,
  });
});
