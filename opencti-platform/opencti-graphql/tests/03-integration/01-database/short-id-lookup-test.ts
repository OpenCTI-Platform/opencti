import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import gql from 'graphql-tag';
import { ADMIN_USER, getAuthUser, testContext, USER_EDITOR } from '../../utils/testQuery';
import { queryAsAdminWithSuccess } from '../../utils/testQueryHelper';
import { stixDomainObjectDelete } from '../../../src/domain/stixDomainObject';
import { addCaseIncident } from '../../../src/modules/case/case-incident/case-incident-domain';
import { ENTITY_TYPE_CONTAINER_CASE_INCIDENT } from '../../../src/modules/case/case-incident/case-incident-types';
import { createEntity } from '../../../src/database/middleware';
import { storeLoadById } from '../../../src/database/middleware-loader';
import { getClientBase } from '../../../src/database/redis';
import { findEntitiesByShortId, parseShortId } from '../../../src/database/short-id';
import type { AuthUser } from '../../../src/types/user';
import type { BasicStoreEntity } from '../../../src/types/store';

// A short ID is not unique (rare duplicates are accepted, then repaired): every lookup returns a list.

const SHORT_ID = 'x_opencti_short_id';
const SHORT_ID_SEQUENCE = 'x_opencti_short_id_sequence';

const BY_SHORT_ID_QUERY = gql`
  query StixDomainObjectsByShortId($shortId: String!) {
    stixDomainObjectsByShortId(shortId: $shortId) {
      id
      entity_type
    }
  }
`;

const createdIds: string[] = [];
const createCaseIncident = async (name: string, input: Record<string, unknown> = {}) => {
  const created = input.authorized_members
    ? await createEntity(testContext, ADMIN_USER, { name, ...input }, ENTITY_TYPE_CONTAINER_CASE_INCIDENT)
    : await addCaseIncident(testContext, ADMIN_USER, { name });
  createdIds.push(created.id);
  return await storeLoadById<BasicStoreEntity>(testContext, ADMIN_USER, created.id, ENTITY_TYPE_CONTAINER_CASE_INCIDENT) as BasicStoreEntity & Record<string, any>;
};

describe('RFC-OCTI-0011/TST-018 Short ID parsing', () => {
  it('should give the numbered type and the canonical short ID', () => {
    expect(parseShortId('IR-42')).toEqual({ type: ENTITY_TYPE_CONTAINER_CASE_INCIDENT, shortId: 'IR-42' });
    expect(parseShortId(' ir-042 ')).toEqual({ type: ENTITY_TYPE_CONTAINER_CASE_INCIDENT, shortId: 'IR-42' });
    expect(parseShortId('RPT-1204')?.shortId).toBe('RPT-1204');
  });

  it('should refuse what names no numbered type', () => {
    ['', 'IR', 'IR-', 'IR-0', 'IR-4a', 'NOTE-3', 'IR--3', 'report--0a1b', '3b3ec9a4-60f4-4f1e-8a3b-6a4d0f0f2c11', 'IR-99999999999999999999']
      .forEach((value) => expect(parseShortId(value)).toBeNull());
  });
});

describe('Lookup by short ID', () => {
  let editor: AuthUser;
  beforeAll(async () => {
    editor = await getAuthUser(USER_EDITOR.id);
  });

  afterAll(async () => {
    for (let i = 0; i < createdIds.length; i += 1) {
      const existing = await storeLoadById(testContext, ADMIN_USER, createdIds[i], ENTITY_TYPE_CONTAINER_CASE_INCIDENT);
      if (existing) {
        await stixDomainObjectDelete(testContext, ADMIN_USER, createdIds[i], ENTITY_TYPE_CONTAINER_CASE_INCIDENT);
      }
    }
  });

  it('RFC-OCTI-0011/TST-018 should find the entity of a short ID, whatever its case', async () => {
    const created = await createCaseIncident(`Short ID lookup ${Date.now()}`);
    const found = await findEntitiesByShortId(testContext, ADMIN_USER, created[SHORT_ID].toLowerCase());
    expect(found.map((element) => element.id)).toEqual([created.id]);
  });

  it('RFC-OCTI-0011/TST-018 should find nothing for an unknown short ID or a short ID of another type', async () => {
    const created = await createCaseIncident(`Short ID lookup other type ${Date.now()}`);
    expect(await findEntitiesByShortId(testContext, ADMIN_USER, `IR-${created[SHORT_ID_SEQUENCE] + 1000000}`)).toEqual([]);
    expect(await findEntitiesByShortId(testContext, ADMIN_USER, `RFI-${created[SHORT_ID_SEQUENCE]}`)).not.toContainEqual(expect.objectContaining({ id: created.id }));
    expect(await findEntitiesByShortId(testContext, ADMIN_USER, created.id)).toEqual([]);
  });

  it('RFC-OCTI-0011/TST-019 should return every entity of a duplicated short ID, oldest first', async () => {
    const first = await createCaseIncident(`Short ID duplicate first ${Date.now()}`);
    // A counter behind the data, as after the restore of an old Redis backup: the next creation reuses the short ID
    await getClientBase().set('sequence:IR', first[SHORT_ID_SEQUENCE] - 1);
    const second = await createCaseIncident(`Short ID duplicate second ${Date.now()}`);
    expect(second[SHORT_ID]).toBe(first[SHORT_ID]);
    const found = await findEntitiesByShortId(testContext, ADMIN_USER, first[SHORT_ID]);
    expect(found.map((element) => element.id)).toEqual([first.id, second.id]);
    const { data } = await queryAsAdminWithSuccess({ query: BY_SHORT_ID_QUERY, variables: { shortId: first[SHORT_ID] } });
    expect(data?.stixDomainObjectsByShortId.map((element: { id: string }) => element.id)).toEqual([first.id, second.id]);
  });

  it('RFC-OCTI-0011/TST-019 should return only the entities the user can access', async () => {
    const restricted = await createCaseIncident(`Short ID restricted ${Date.now()}`, {
      authorized_members: [{ id: ADMIN_USER.id, access_right: 'admin' }],
    });
    expect((await findEntitiesByShortId(testContext, ADMIN_USER, restricted[SHORT_ID])).map((element) => element.id)).toContain(restricted.id);
    expect((await findEntitiesByShortId(testContext, editor, restricted[SHORT_ID])).map((element) => element.id)).not.toContain(restricted.id);
  });
});
