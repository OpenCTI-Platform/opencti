import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { killUserSessions } from '../../../src/database/session';
import { addUser, findById, meEditField, userDelete } from '../../../src/domain/user';
import { SYSTEM_USER } from '../../../src/utils/access';

// Password history is not part of this LTS, so only the forced-change gate is covered here.
const EXTERNAL_EMAIL = 'forced.change.external@opencti.invalid';
const EXTERNAL_PASSWORD = 'Forced-Change-Ext-1!';

describe('Forced password change for an external account on an SSO session', () => {
  let userId: string;

  beforeAll(async () => {
    const user = await addUser(testContext, ADMIN_USER, { name: 'Forced change external', user_email: EXTERNAL_EMAIL, password: EXTERNAL_PASSWORD } as any);
    userId = user.id;
  });

  afterAll(async () => {
    await killUserSessions(userId);
    await userDelete(testContext, ADMIN_USER, userId);
  });

  it('lets an external account renew its password without the current one only when the session is flagged', async () => {
    // The forced-change flag, not the account validity date, is what skips the current-password check.
    const expired = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
    const expiredExternalUser = { ...(await findById(testContext, SYSTEM_USER, userId)), external: true, password_valid_until: expired };

    // An unrestricted session (no flag) must still confirm the current password, even though the date has passed
    const unrestricted = { ...testContext, req: { session: { id: 'sso-session' } } } as any;
    await expect(meEditField(unrestricted, expiredExternalUser, userId, [{ key: 'password', value: ['Forced-Change-Ext-2!'] }]))
      .rejects.toThrow();

    // A session flagged for a forced change renews without providing the current password
    const flagged = { ...testContext, req: { session: { id: 'sso-session' } }, password_change_required: true } as any;
    const updated = await meEditField(flagged, expiredExternalUser, userId, [{ key: 'password', value: ['Forced-Change-Ext-2!'] }]);
    expect(updated.id).toEqual(userId);
  });
});
