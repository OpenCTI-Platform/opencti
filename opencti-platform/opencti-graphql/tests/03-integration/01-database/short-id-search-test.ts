import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { ADMIN_USER, getAuthUser, testContext, USER_EDITOR } from '../../utils/testQuery';
import { stixDomainObjectDelete } from '../../../src/domain/stixDomainObject';
import { findStixCoreObjectPaginated } from '../../../src/domain/stixCoreObject';
import { addCaseIncident } from '../../../src/modules/case/case-incident/case-incident-domain';
import { ENTITY_TYPE_CONTAINER_CASE_INCIDENT } from '../../../src/modules/case/case-incident/case-incident-types';
import { storeLoadById } from '../../../src/database/middleware-loader';
import { createEntity, storeLoadByIdWithRefs, updateAttributeFromLoadedWithRefs } from '../../../src/database/middleware';
import { FilterMode, FilterOperator } from '../../../src/generated/graphql';
import type { AuthUser } from '../../../src/types/user';
import type { BasicStoreEntity } from '../../../src/types/store';

// A short ID (IR-42) is found by the global search and by an exact filter, whatever its case.

const SHORT_ID = 'x_opencti_short_id';
const SHORT_ID_SEQUENCE = 'x_opencti_short_id_sequence';

// Names without digits: only the short ID can match a searched number
const uniqueWord = () => Array.from({ length: 12 }, () => String.fromCharCode(97 + Math.floor(Math.random() * 26))).join('');

const createIncident = async (name: string, input: Record<string, unknown> = {}) => {
  const created = input.authorized_members
    ? await createEntity(testContext, ADMIN_USER, { name, ...input }, ENTITY_TYPE_CONTAINER_CASE_INCIDENT)
    : await addCaseIncident(testContext, ADMIN_USER, { name, ...input });
  return await storeLoadById<BasicStoreEntity>(testContext, ADMIN_USER, created.id, ENTITY_TYPE_CONTAINER_CASE_INCIDENT) as BasicStoreEntity & Record<string, any>;
};

// Give an existing short ID that starts with another one (IR-12 then IR-120), without raising the counter
const giveShortId = async (id: string, shortId: string, sequence: number) => {
  const element = await storeLoadByIdWithRefs(testContext, ADMIN_USER, id, { type: ENTITY_TYPE_CONTAINER_CASE_INCIDENT });
  await updateAttributeFromLoadedWithRefs(testContext, ADMIN_USER, element, [
    { key: SHORT_ID, value: [shortId] },
    { key: SHORT_ID_SEQUENCE, value: [sequence] },
  ]);
  return await storeLoadById<BasicStoreEntity>(testContext, ADMIN_USER, id, ENTITY_TYPE_CONTAINER_CASE_INCIDENT) as BasicStoreEntity & Record<string, any>;
};

const search = async (text: string, user: AuthUser = ADMIN_USER) => {
  const { edges } = await findStixCoreObjectPaginated(testContext, user, { types: [ENTITY_TYPE_CONTAINER_CASE_INCIDENT], search: text, first: 50 });
  return edges.map(({ node }: { node: BasicStoreEntity }) => node.id);
};

describe('Short ID search', () => {
  let exact: BasicStoreEntity & Record<string, any>;
  let longer: BasicStoreEntity & Record<string, any>;
  let citing: BasicStoreEntity & Record<string, any>;
  let restricted: BasicStoreEntity & Record<string, any>;

  beforeAll(async () => {
    exact = await createIncident(`Short ID search ${uniqueWord()}`);
    const other = await createIncident(`Short ID search ${uniqueWord()}`);
    longer = await giveShortId(other.id, `${exact[SHORT_ID]}0`, exact[SHORT_ID_SEQUENCE] * 10);
    expect(longer[SHORT_ID]).toBe(`${exact[SHORT_ID]}0`);
    citing = await createIncident(`Short ID search ${exact[SHORT_ID]}`, { description: `Same actor as ${exact[SHORT_ID]}` });
    restricted = await createIncident(`Short ID search ${uniqueWord()}`, {
      authorized_members: [{ id: ADMIN_USER.id, access_right: 'admin' }],
    });
  });

  afterAll(async () => {
    await stixDomainObjectDelete(testContext, ADMIN_USER, exact.id, ENTITY_TYPE_CONTAINER_CASE_INCIDENT);
    await stixDomainObjectDelete(testContext, ADMIN_USER, longer.id, ENTITY_TYPE_CONTAINER_CASE_INCIDENT);
    await stixDomainObjectDelete(testContext, ADMIN_USER, citing.id, ENTITY_TYPE_CONTAINER_CASE_INCIDENT);
    await stixDomainObjectDelete(testContext, ADMIN_USER, restricted.id, ENTITY_TYPE_CONTAINER_CASE_INCIDENT);
  });

  it('RFC-OCTI-0025/TST-016 should find the exact short ID first, then the short IDs it starts', async () => {
    const found = await search(exact[SHORT_ID]);
    expect(found[0]).toBe(exact.id);
    expect(found.indexOf(longer.id)).toBeGreaterThan(0);
  });

  it('RFC-OCTI-0025/TST-016 should find a short ID whatever its case', async () => {
    expect((await search(exact[SHORT_ID].toLowerCase()))[0]).toBe(exact.id);
  });

  it('RFC-OCTI-0025/TST-060 should find a quoted short ID exactly, before the entities citing it', async () => {
    const quoted = await search(`"${exact[SHORT_ID]}"`);
    expect(quoted[0]).toBe(exact.id);
    expect(quoted.indexOf(citing.id)).toBeGreaterThan(0);
    // Never by prefix
    expect(quoted).not.toContain(longer.id);
  });

  it('RFC-OCTI-0025/TST-067 should ignore the short IDs after the first 10 of a search', async () => {
    const unknown = Array.from({ length: 10 }, (_, index) => `IR-${900000001 + index}`);
    expect(await search([...unknown.slice(0, 9), exact[SHORT_ID]].join(' '))).toContain(exact.id);
    expect(await search([...unknown, exact[SHORT_ID]].join(' '))).not.toContain(exact.id);
  });

  it('RFC-OCTI-0025/TST-046 should not find an entity the user cannot access, by its short ID or its number', async () => {
    const editor = await getAuthUser(USER_EDITOR.id);
    const searches = (entity: Record<string, any>) => [entity[SHORT_ID], `"${entity[SHORT_ID]}"`, String(entity[SHORT_ID_SEQUENCE])];
    for (const text of searches(restricted)) {
      expect(await search(text)).toContain(restricted.id);
      expect(await search(text, editor)).not.toContain(restricted.id);
    }
    // The same user finds an entity they can access
    for (const text of searches(exact)) {
      expect(await search(text, editor)).toContain(exact.id);
    }
  });

  it('RFC-OCTI-0025/TST-016 should find a short ID from its number alone', async () => {
    const found = await search(String(exact[SHORT_ID_SEQUENCE]));
    expect(found[0]).toBe(exact.id);
  });

  it('RFC-OCTI-0025/TST-016 should not fail on a number above the highest sequence', async () => {
    await expect(search('33612345678')).resolves.toBeDefined();
  });

  it('RFC-OCTI-0025/TST-016 should filter on the exact short ID only', async () => {
    const filters = {
      mode: FilterMode.And,
      filters: [{ key: [SHORT_ID], values: [exact[SHORT_ID].toLowerCase()], operator: FilterOperator.Eq }],
      filterGroups: [],
    };
    const { edges } = await findStixCoreObjectPaginated(testContext, ADMIN_USER, { types: [ENTITY_TYPE_CONTAINER_CASE_INCIDENT], filters });
    expect(edges.map(({ node }: { node: BasicStoreEntity }) => node.id)).toEqual([exact.id]);
  });
});
