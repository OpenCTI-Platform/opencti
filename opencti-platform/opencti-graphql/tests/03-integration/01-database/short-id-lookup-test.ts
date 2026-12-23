import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import gql from 'graphql-tag';
import { ADMIN_USER, getAuthUser, testContext, USER_EDITOR } from '../../utils/testQuery';
import { queryAsAdminWithError, queryAsAdminWithSuccess, queryAsAuthUser, queryUnauthenticatedIsExpectedForbidden } from '../../utils/testQueryHelper';
import { stixDomainObjectDelete } from '../../../src/domain/stixDomainObject';
import { addCaseIncident } from '../../../src/modules/case/case-incident/case-incident-domain';
import { ENTITY_TYPE_CONTAINER_CASE_INCIDENT } from '../../../src/modules/case/case-incident/case-incident-types';
import { createEntity } from '../../../src/database/middleware';
import { storeLoadById } from '../../../src/database/middleware-loader';
import { elBulk, elRawGet, elRawSearch } from '../../../src/database/engine';
import { getClientBase } from '../../../src/database/redis';
import { READ_INDEX_DELETED_OBJECTS } from '../../../src/database/utils';
import { ENABLED_FEATURE_FLAGS } from '../../../src/config/conf';
import { FORBIDDEN_ACCESS } from '../../../src/config/errors';
import { findEntitiesByShortId, parseShortId } from '../../../src/database/short-id';
import { generateInternalId } from '../../../src/schema/identifier';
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

const GLOBAL_SEARCH_QUERY = gql`
  query GlobalSearch($search: String!) {
    stixCoreObjects(search: $search, first: 10) {
      edges {
        node {
          id
        }
      }
    }
  }
`;

const CASE_INCIDENT_PAGE_QUERY = gql`
  query CaseIncidentPage($id: String!) {
    caseIncident(id: $id) {
      id
      name
      x_opencti_short_id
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

// A counter behind the data, as after the restore of an old Redis backup: the next creation reuses the short ID
const createDuplicateOf = async (entity: Record<string, any>, name: string) => {
  await getClientBase().set('sequence:IR', entity[SHORT_ID_SEQUENCE] - 1);
  const duplicate = await createCaseIncident(name);
  expect(duplicate[SHORT_ID]).toBe(entity[SHORT_ID]);
  return duplicate;
};

const findIds = async (shortId: string, user: AuthUser = ADMIN_USER) => {
  return (await findEntitiesByShortId(testContext, user, shortId)).map((element) => element.id);
};

describe('Short ID parsing', () => {
  it('RFC-OCTI-0025/TST-054 should give the numbered type and the canonical short ID', () => {
    expect(parseShortId('IR-42')).toEqual({ type: ENTITY_TYPE_CONTAINER_CASE_INCIDENT, shortId: 'IR-42' });
    expect(parseShortId(' ir-042 ')).toEqual({ type: ENTITY_TYPE_CONTAINER_CASE_INCIDENT, shortId: 'IR-42' });
    expect(parseShortId('RPT-1204')?.shortId).toBe('RPT-1204');
  });

  it('RFC-OCTI-0025/TST-054 should refuse what names no numbered type', () => {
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

  it('RFC-OCTI-0025/TST-018 should find the entity of a short ID', async () => {
    const created = await createCaseIncident(`Short ID lookup ${Date.now()}`);
    expect(await findIds(created[SHORT_ID])).toEqual([created.id]);
  });

  it('RFC-OCTI-0025/TST-054 should read the canonical form, and find nothing for a prefix of no numbered type', async () => {
    const created = await createCaseIncident(`Short ID lookup forms ${Date.now()}`);
    const sequence = created[SHORT_ID_SEQUENCE];
    expect(await findIds(`ir-${sequence}`)).toEqual([created.id]);
    expect(await findIds(`ir-0${sequence}`)).toEqual([created.id]);
    expect(await findIds(`NOTE-${sequence}`)).toEqual([]);
    expect(await findIds(`RFI-${sequence}`)).not.toContain(created.id);
    expect(await findIds(`IR-${sequence + 1000000}`)).toEqual([]);
    expect(await findIds(created.id)).toEqual([]);
  });

  it('RFC-OCTI-0025/TST-018 should leave out an entity in the trash', async () => {
    const trashed = await createCaseIncident(`Short ID trashed ${Date.now()}`);
    const live = await createDuplicateOf(trashed, `Short ID live ${Date.now()}`);
    expect(await findIds(live[SHORT_ID])).toEqual([trashed.id, live.id]);
    await stixDomainObjectDelete(testContext, ADMIN_USER, trashed.id, ENTITY_TYPE_CONTAINER_CASE_INCIDENT);
    const trash = await elRawSearch(testContext, ADMIN_USER, null, {
      index: READ_INDEX_DELETED_OBJECTS,
      body: { query: { term: { 'internal_id.keyword': trashed.id } } },
    });
    expect(trash.hits.hits.map((hit: any) => hit._source[SHORT_ID])).toEqual([live[SHORT_ID]]);
    expect(await findIds(live[SHORT_ID])).toEqual([live.id]);
  });

  it('RFC-OCTI-0025/TST-019 should return every entity of a duplicated short ID, oldest first, without breaking the search or the pages', async () => {
    const first = await createCaseIncident(`Short ID duplicate first ${Date.now()}`);
    const second = await createDuplicateOf(first, `Short ID duplicate second ${Date.now()}`);
    expect(await findIds(first[SHORT_ID])).toEqual([first.id, second.id]);
    const { data } = await queryAsAdminWithSuccess({ query: BY_SHORT_ID_QUERY, variables: { shortId: first[SHORT_ID] } });
    expect(data?.stixDomainObjectsByShortId.map((element: { id: string }) => element.id)).toEqual([first.id, second.id]);
    // Finding them by their number is the work of the search itself (TST-057): here it only has to answer
    const search = await queryAsAdminWithSuccess({ query: GLOBAL_SEARCH_QUERY, variables: { search: first[SHORT_ID] } });
    expect(search.data.stixCoreObjects.edges).toBeDefined();
    for (const entity of [first, second]) {
      const page = await queryAsAdminWithSuccess({ query: CASE_INCIDENT_PAGE_QUERY, variables: { id: entity.id } });
      expect(page.data.caseIncident).toEqual({ id: entity.id, name: entity.name, x_opencti_short_id: first[SHORT_ID] });
    }
  });

  it('RFC-OCTI-0025/TST-019 should return only the 50 oldest entities of a short ID', async () => {
    const newest = await createCaseIncident(`Short ID cap ${Date.now()}`);
    const { _source: source } = await elRawGet({ index: newest._index, id: newest.internal_id });
    // Copies written straight to the index, each one minute older than the one before
    const copies = Array.from({ length: 50 }, (_, i) => {
      const id = generateInternalId();
      const createdAt = new Date(new Date(source.created_at).getTime() - (i + 1) * 60000).toISOString();
      return { ...source, id, internal_id: id, standard_id: `case-incident--${id}`, created_at: createdAt };
    });
    try {
      await elBulk(testContext, { refresh: true, body: copies.flatMap((copy) => [{ index: { _index: newest._index, _id: copy.internal_id } }, copy]) });
      expect(await findIds(newest[SHORT_ID])).toEqual(copies.map((copy) => copy.internal_id).reverse());
    } finally {
      await elBulk(testContext, { refresh: true, body: copies.map((copy) => ({ delete: { _index: newest._index, _id: copy.internal_id } })) });
    }
  });

  it('RFC-OCTI-0025/TST-019 should return only the entities the user can access', async () => {
    const restricted = await createCaseIncident(`Short ID restricted ${Date.now()}`, {
      authorized_members: [{ id: ADMIN_USER.id, access_right: 'admin' }],
    });
    expect(await findIds(restricted[SHORT_ID])).toContain(restricted.id);
    expect(await findIds(restricted[SHORT_ID], editor)).not.toContain(restricted.id);
  });

  it('RFC-OCTI-0025/TST-043 should refuse a caller who is not authenticated or has no access to knowledge', async () => {
    const request = { query: BY_SHORT_ID_QUERY, variables: { shortId: 'IR-1' } };
    await queryUnauthenticatedIsExpectedForbidden(request);
    // Every test user has access to knowledge, through the default group: this one keeps a settings capability only
    const withoutKnowledge = { ...editor, capabilities: [{ name: 'SETTINGS' }], capabilitiesInDraft: [] };
    const refused = await queryAsAuthUser(withoutKnowledge, request);
    expect(refused.errors?.map((error) => error.extensions?.code)).toEqual([FORBIDDEN_ACCESS]);
    const allowed = await queryAsAuthUser(editor, request);
    expect(allowed.errors).toBeUndefined();
  });

  it('RFC-OCTI-0025/TST-064 should refuse the lookup while the feature flag is off', async () => {
    const enabledFlags = ENABLED_FEATURE_FLAGS.splice(0, ENABLED_FEATURE_FLAGS.length);
    try {
      await queryAsAdminWithError({ query: BY_SHORT_ID_QUERY, variables: { shortId: 'IR-1' } }, 'Feature is disabled', FORBIDDEN_ACCESS);
    } finally {
      ENABLED_FEATURE_FLAGS.push(...enabledFlags);
    }
  });
});
