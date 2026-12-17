import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { stixDomainObjectDelete } from '../../../src/domain/stixDomainObject';
import { findStixCoreObjectPaginated } from '../../../src/domain/stixCoreObject';
import { addCaseIncident } from '../../../src/modules/case/case-incident/case-incident-domain';
import { ENTITY_TYPE_CONTAINER_CASE_INCIDENT } from '../../../src/modules/case/case-incident/case-incident-types';
import { storeLoadById } from '../../../src/database/middleware-loader';
import { storeLoadByIdWithRefs, updateAttributeFromLoadedWithRefs } from '../../../src/database/middleware';
import { FilterMode, FilterOperator } from '../../../src/generated/graphql';
import type { BasicStoreEntity } from '../../../src/types/store';

// A short ID (IR-42) is found by the global search and by an exact filter, whatever its case.

const SHORT_ID = 'x_opencti_short_id';
const SHORT_ID_SEQUENCE = 'x_opencti_short_id_sequence';

// Names without digits: only the short ID can match a searched number
const uniqueWord = () => Array.from({ length: 12 }, () => String.fromCharCode(97 + Math.floor(Math.random() * 26))).join('');

const createIncident = async (name: string) => {
  const created = await addCaseIncident(testContext, ADMIN_USER, { name });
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

const search = async (text: string) => {
  const { edges } = await findStixCoreObjectPaginated(testContext, ADMIN_USER, { types: [ENTITY_TYPE_CONTAINER_CASE_INCIDENT], search: text, first: 50 });
  return edges.map(({ node }: { node: BasicStoreEntity }) => node.id);
};

describe('RFC-OCTI-0025/TST-016 Short ID search', () => {
  let exact: BasicStoreEntity & Record<string, any>;
  let longer: BasicStoreEntity & Record<string, any>;

  beforeAll(async () => {
    exact = await createIncident(`Short ID search ${uniqueWord()}`);
    const other = await createIncident(`Short ID search ${uniqueWord()}`);
    longer = await giveShortId(other.id, `${exact[SHORT_ID]}0`, exact[SHORT_ID_SEQUENCE] * 10);
    expect(longer[SHORT_ID]).toBe(`${exact[SHORT_ID]}0`);
  });

  afterAll(async () => {
    await stixDomainObjectDelete(testContext, ADMIN_USER, exact.id, ENTITY_TYPE_CONTAINER_CASE_INCIDENT);
    await stixDomainObjectDelete(testContext, ADMIN_USER, longer.id, ENTITY_TYPE_CONTAINER_CASE_INCIDENT);
  });

  it('should find the exact short ID first, then the short IDs it starts', async () => {
    const found = await search(exact[SHORT_ID]);
    expect(found[0]).toBe(exact.id);
    expect(found.indexOf(longer.id)).toBeGreaterThan(0);
  });

  it('should find a short ID whatever its case, inside quotes too', async () => {
    expect((await search(exact[SHORT_ID].toLowerCase()))[0]).toBe(exact.id);
    const quoted = await search(`"${exact[SHORT_ID]}"`);
    expect(quoted[0]).toBe(exact.id);
    // A quoted short ID only matches itself
    expect(quoted).not.toContain(longer.id);
  });

  it('should find a short ID from its number alone', async () => {
    const found = await search(String(exact[SHORT_ID_SEQUENCE]));
    expect(found[0]).toBe(exact.id);
  });

  it('should not fail on a number above the highest sequence', async () => {
    await expect(search('33612345678')).resolves.toBeDefined();
  });

  it('should filter on the exact short ID only', async () => {
    const filters = {
      mode: FilterMode.And,
      filters: [{ key: [SHORT_ID], values: [exact[SHORT_ID].toLowerCase()], operator: FilterOperator.Eq }],
      filterGroups: [],
    };
    const { edges } = await findStixCoreObjectPaginated(testContext, ADMIN_USER, { types: [ENTITY_TYPE_CONTAINER_CASE_INCIDENT], filters });
    expect(edges.map(({ node }: { node: BasicStoreEntity }) => node.id)).toEqual([exact.id]);
  });
});
