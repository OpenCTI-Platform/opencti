import { describe, expect, it } from 'vitest';
import { ADMIN_USER, AMBER_STRICT_GROUP, testContext } from '../../../utils/testQuery';
import { addUser, assignGroupToUser, findById as findUserById, userDelete } from '../../../../src/modules/user/user-domain';
import { addDataTableView } from '../../../../src/modules/dataTableView/dataTableView-domain';
import { storeLoadById } from '../../../../src/database/middleware-loader';
import { ENTITY_TYPE_DATATABLE_VIEW } from '../../../../src/modules/dataTableView/dataTableView-types';
import { SYSTEM_USER } from '../../../../src/utils/access';

describe('DataTableView of a deleted user', () => {
  it('should be deleted with the user: nobody could read it any more', async () => {
    const email = 'dtv-user-to-delete@opencti.io';
    const added = await addUser(testContext, ADMIN_USER, {
      password: 'changeme',
      user_email: email,
      name: 'dtv-user-to-delete',
      firstname: 'dtv',
      lastname: 'opencti',
    });
    await assignGroupToUser(testContext, ADMIN_USER, added.id, AMBER_STRICT_GROUP.name);
    const user = await findUserById(testContext, ADMIN_USER, added.id);
    const columns = JSON.stringify([{ id: 'name', visible: true, percentWidth: 30 }]);
    const view = await addDataTableView(testContext, user, { name: 'View of a deleted user', scope: 'view-reports', columns });
    expect(await storeLoadById(testContext, SYSTEM_USER, view.id, ENTITY_TYPE_DATATABLE_VIEW)).toBeDefined();

    await userDelete(testContext, ADMIN_USER, added.id);

    expect(await storeLoadById(testContext, SYSTEM_USER, view.id, ENTITY_TYPE_DATATABLE_VIEW)).toBeUndefined();
  });
});
