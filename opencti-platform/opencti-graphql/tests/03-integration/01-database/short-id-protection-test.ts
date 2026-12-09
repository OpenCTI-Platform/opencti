import { afterAll, describe, expect, it } from 'vitest';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { addIncident } from '../../../src/domain/incident';
import { addReport } from '../../../src/domain/report';
import { stixDomainObjectDelete } from '../../../src/domain/stixDomainObject';
import { createEntity, mergeEntities, storeLoadByIdWithRefs, updateAttribute, updateAttributeFromLoadedWithRefs } from '../../../src/database/middleware';
import { fullEntitiesList, storeLoadById } from '../../../src/database/middleware-loader';
import { ENTITY_TYPE_CONTAINER_REPORT, ENTITY_TYPE_INCIDENT } from '../../../src/schema/stixDomainObject';
import { ENTITY_TYPE_DELETE_OPERATION } from '../../../src/modules/deleteOperation/deleteOperation-types';
import { restoreDelete } from '../../../src/modules/deleteOperation/deleteOperation-domain';
import { FilterMode, FilterOperator } from '../../../src/generated/graphql';
import { wait } from '../../../src/database/utils';
import { elUpdate } from '../../../src/database/engine';
import type { BasicStoreEntity } from '../../../src/types/store';

// The short ID (IR-42) and its sequence (42) are given by the platform only:
// no create, upsert, synchronized upsert, patch or merge may write them from an input.

const SHORT_ID = 'x_opencti_short_id';
const SHORT_ID_SEQUENCE = 'x_opencti_short_id_sequence';
const PUBLISHED = '2026-11-02T00:00:00.000Z';

const createdIds: { id: string; type: string }[] = [];

// Stands for the platform numbering: an internal write that skips the input validation
const givePlatformShortId = async (id: string, type: string, shortId: string, sequence: number) => {
  const element = await storeLoadByIdWithRefs(testContext, ADMIN_USER, id, { type });
  await updateAttributeFromLoadedWithRefs(testContext, ADMIN_USER, element, [
    { key: SHORT_ID, value: [shortId] },
    { key: SHORT_ID_SEQUENCE, value: [sequence] },
  ]);
};

const loadShortId = async (id: string, type: string) => {
  const element = await storeLoadById<BasicStoreEntity>(testContext, ADMIN_USER, id, type) as Record<string, any>;
  return { shortId: element[SHORT_ID], sequence: element[SHORT_ID_SEQUENCE] };
};

// Stands for an entity created before the numbering: its short ID is removed from the index
const removeShortId = async (element: { id: string; _index: string }) => {
  await elUpdate(testContext, element._index, element.id, {
    script: { source: `ctx._source.remove('${SHORT_ID}'); ctx._source.remove('${SHORT_ID_SEQUENCE}')` },
  });
};

const createIncident = async (name: string, input: Record<string, any> = {}) => {
  const incident = await addIncident(testContext, ADMIN_USER, { name, ...input });
  createdIds.push({ id: incident.id, type: ENTITY_TYPE_INCIDENT });
  return incident;
};

describe('Short ID protection', () => {
  afterAll(async () => {
    for (let i = 0; i < createdIds.length; i += 1) {
      const existing = await storeLoadById(testContext, ADMIN_USER, createdIds[i].id, createdIds[i].type);
      if (existing) {
        await stixDomainObjectDelete(testContext, ADMIN_USER, createdIds[i].id, createdIds[i].type);
      }
    }
  });

  it('RFC-OCTI-0025/TST-006 should ignore a short ID given at creation', async () => {
    const report = await addReport(testContext, ADMIN_USER, {
      name: `Short ID creation ${Date.now()}`,
      published: PUBLISHED,
      [SHORT_ID]: 'RPT-1204',
      [SHORT_ID_SEQUENCE]: 1204,
    });
    createdIds.push({ id: report.id, type: ENTITY_TYPE_CONTAINER_REPORT });
    // The platform gives its own short ID instead
    const { shortId, sequence } = await loadShortId(report.id, ENTITY_TYPE_CONTAINER_REPORT);
    expect(shortId).not.toBe('RPT-1204');
    expect(shortId).toBe(`RPT-${sequence}`);
  });

  it('RFC-OCTI-0025/TST-006 should refuse a patch of the short ID', async () => {
    const incident = await createIncident(`Short ID patch ${Date.now()}`);
    const given = await loadShortId(incident.id, ENTITY_TYPE_INCIDENT);
    await expect(updateAttribute(testContext, ADMIN_USER, incident.id, ENTITY_TYPE_INCIDENT, [{ key: SHORT_ID, value: ['IR-1'] }]))
      .rejects.toThrow('You cannot update incompatible attribute');
    await expect(updateAttribute(testContext, ADMIN_USER, incident.id, ENTITY_TYPE_INCIDENT, [{ key: SHORT_ID_SEQUENCE, value: [1] }]))
      .rejects.toThrow('You cannot update incompatible attribute');
    expect(await loadShortId(incident.id, ENTITY_TYPE_INCIDENT)).toEqual(given);
  });

  it('RFC-OCTI-0025/TST-006 should keep the short ID on an upsert, a forced upsert and a synchronized upsert', async () => {
    const name = `Short ID upsert ${Date.now()}`;
    const incident = await createIncident(name);
    await givePlatformShortId(incident.id, ENTITY_TYPE_INCIDENT, 'IR-17', 17);
    // Same name and created: same standard_id, so each call below upserts the incident
    const input = { name, created: incident.created, [SHORT_ID]: 'IR-99', [SHORT_ID_SEQUENCE]: 99 };
    // Plain upsert
    const upserted = await addIncident(testContext, ADMIN_USER, input);
    expect(upserted.id).toBe(incident.id);
    expect(await loadShortId(incident.id, ENTITY_TYPE_INCIDENT)).toEqual({ shortId: 'IR-17', sequence: 17 });
    // Forced upsert
    const upsertOperations = [{ key: SHORT_ID, value: ['IR-99'] }, { key: SHORT_ID_SEQUENCE, value: [99] }];
    const forced = await createEntity(testContext, ADMIN_USER, { ...input, upsertOperations }, ENTITY_TYPE_INCIDENT);
    expect(forced.id).toBe(incident.id);
    expect(await loadShortId(incident.id, ENTITY_TYPE_INCIDENT)).toEqual({ shortId: 'IR-17', sequence: 17 });
    // Synchronized upsert (full synchronization replaces every given attribute)
    const synchronized = await createEntity({ ...testContext, synchronizedUpsert: true }, ADMIN_USER, input, ENTITY_TYPE_INCIDENT);
    expect(synchronized.id).toBe(incident.id);
    expect(await loadShortId(incident.id, ENTITY_TYPE_INCIDENT)).toEqual({ shortId: 'IR-17', sequence: 17 });
  });

  it('RFC-OCTI-0025/TST-006 should not fill an empty short ID on an upsert', async () => {
    const name = `Short ID empty upsert ${Date.now()}`;
    const incident = await createIncident(name);
    await removeShortId(incident);
    const input = { name, created: incident.created, [SHORT_ID]: 'IR-98', [SHORT_ID_SEQUENCE]: 98 };
    const upserted = await addIncident(testContext, ADMIN_USER, input);
    expect(upserted.id).toBe(incident.id);
    const upsertOperations = [{ key: SHORT_ID, value: ['IR-98'] }];
    await createEntity({ ...testContext, synchronizedUpsert: true }, ADMIN_USER, { ...input, upsertOperations }, ENTITY_TYPE_INCIDENT);
    expect(await loadShortId(incident.id, ENTITY_TYPE_INCIDENT)).toEqual({ shortId: undefined, sequence: undefined });
  });

  it('RFC-OCTI-0025/TST-016 should find an entity by its exact short ID', async () => {
    const incident = await createIncident(`Short ID filter ${Date.now()}`);
    const shortId = `IR-${Date.now()}`;
    await givePlatformShortId(incident.id, ENTITY_TYPE_INCIDENT, shortId, 17);
    const filters = {
      mode: FilterMode.And,
      filters: [{ key: [SHORT_ID], values: [shortId], operator: FilterOperator.Eq }],
      filterGroups: [],
    };
    const found = await fullEntitiesList(testContext, ADMIN_USER, [ENTITY_TYPE_INCIDENT], { filters });
    expect(found.map((e) => e.id)).toEqual([incident.id]);
  });

  it('RFC-OCTI-0025/TST-009 should keep the short ID of the merge target and never take the one of a source', async () => {
    const target = await createIncident(`Short ID merge target ${Date.now()}`);
    await removeShortId(target);
    const numberedSource = await createIncident(`Short ID merge source ${Date.now()}`);
    await givePlatformShortId(numberedSource.id, ENTITY_TYPE_INCIDENT, 'IR-31', 31);
    await mergeEntities(testContext, ADMIN_USER, target.id, [numberedSource.id]);
    expect(await loadShortId(target.id, ENTITY_TYPE_INCIDENT)).toEqual({ shortId: undefined, sequence: undefined });
    await givePlatformShortId(target.id, ENTITY_TYPE_INCIDENT, 'IR-32', 32);
    const otherSource = await createIncident(`Short ID merge other source ${Date.now()}`);
    await givePlatformShortId(otherSource.id, ENTITY_TYPE_INCIDENT, 'IR-33', 33);
    await mergeEntities(testContext, ADMIN_USER, target.id, [otherSource.id]);
    expect(await loadShortId(target.id, ENTITY_TYPE_INCIDENT)).toEqual({ shortId: 'IR-32', sequence: 32 });
  });

  it('RFC-OCTI-0025/TST-009 should keep the short ID on a restore from the trash', async () => {
    const incident = await createIncident(`Short ID restore ${Date.now()}`);
    await givePlatformShortId(incident.id, ENTITY_TYPE_INCIDENT, 'IR-41', 41);
    await stixDomainObjectDelete(testContext, ADMIN_USER, incident.id, ENTITY_TYPE_INCIDENT);
    const filters = {
      mode: FilterMode.And,
      filters: [{ key: ['main_entity_id'], values: [incident.id] }],
      filterGroups: [],
    };
    const [deleteOperation] = await fullEntitiesList(testContext, ADMIN_USER, [ENTITY_TYPE_DELETE_OPERATION], { filters });
    // The lock refuses an element deleted less than 5 seconds ago (redisFetchLatestDeletions)
    await wait(5500);
    await restoreDelete(testContext, ADMIN_USER, deleteOperation.id);
    expect(await loadShortId(incident.id, ENTITY_TYPE_INCIDENT)).toEqual({ shortId: 'IR-41', sequence: 41 });
  });
});
