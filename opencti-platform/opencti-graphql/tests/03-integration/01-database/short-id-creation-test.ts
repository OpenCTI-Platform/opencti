import { afterAll, describe, expect, it } from 'vitest';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { addReport } from '../../../src/domain/report';
import { addNote } from '../../../src/domain/note';
import { addOpinion } from '../../../src/domain/opinion';
import { stixDomainObjectDelete } from '../../../src/domain/stixDomainObject';
import { addCaseIncident } from '../../../src/modules/case/case-incident/case-incident-domain';
import { ENTITY_TYPE_CONTAINER_CASE_INCIDENT } from '../../../src/modules/case/case-incident/case-incident-types';
import { addGrouping } from '../../../src/modules/grouping/grouping-domain';
import { ENTITY_TYPE_CONTAINER_GROUPING } from '../../../src/modules/grouping/grouping-types';
import { addDraftWorkspace } from '../../../src/modules/draftWorkspace/draftWorkspace-domain';
import { ENTITY_TYPE_DRAFT_WORKSPACE } from '../../../src/modules/draftWorkspace/draftWorkspace-types';
import { ENTITY_TYPE_DELETE_OPERATION } from '../../../src/modules/deleteOperation/deleteOperation-types';
import { restoreDelete } from '../../../src/modules/deleteOperation/deleteOperation-domain';
import { deleteElementById } from '../../../src/database/middleware';
import { fullEntitiesList, storeLoadById } from '../../../src/database/middleware-loader';
import { getClientBase } from '../../../src/database/redis';
import { initShortIdSequences } from '../../../src/database/short-id';
import { wait } from '../../../src/database/utils';
import { FilterMode } from '../../../src/generated/graphql';
import { ENTITY_TYPE_CONTAINER_NOTE, ENTITY_TYPE_CONTAINER_OPINION, ENTITY_TYPE_CONTAINER_REPORT } from '../../../src/schema/stixDomainObject';
import type { AuthContext } from '../../../src/types/user';
import type { BasicStoreEntity } from '../../../src/types/store';

// The platform gives the short ID (IR-42) once, at the creation of a numbered type, from the Redis counter of its prefix.

const SHORT_ID = 'x_opencti_short_id';
const SHORT_ID_SEQUENCE = 'x_opencti_short_id_sequence';
const PUBLISHED = '2026-11-03T00:00:00.000Z';

const createdIds: { id: string; type: string }[] = [];
const track = <T extends { id: string }>(element: T, type: string) => {
  createdIds.push({ id: element.id, type });
  return element;
};

const loadShortId = async (id: string, type: string, context: AuthContext = testContext) => {
  const element = await storeLoadById<BasicStoreEntity>(context, ADMIN_USER, id, type) as Record<string, any>;
  return { shortId: element[SHORT_ID], sequence: element[SHORT_ID_SEQUENCE] };
};

const createReport = async (name: string, context: AuthContext = testContext) => {
  return track(await addReport(context, ADMIN_USER, { name, published: PUBLISHED }), ENTITY_TYPE_CONTAINER_REPORT);
};

const createGrouping = async (name: string) => {
  return track(await addGrouping(testContext, ADMIN_USER, { name, context: 'suspicious-activity' }), ENTITY_TYPE_CONTAINER_GROUPING);
};

describe('Short ID at creation', () => {
  afterAll(async () => {
    for (let i = 0; i < createdIds.length; i += 1) {
      const existing = await storeLoadById(testContext, ADMIN_USER, createdIds[i].id, createdIds[i].type);
      if (existing) {
        await stixDomainObjectDelete(testContext, ADMIN_USER, createdIds[i].id, createdIds[i].type);
      }
    }
  });

  it('RFC-OCTI-0025/TST-001 RFC-OCTI-0025/TST-003 should give distinct short IDs to parallel creations', async () => {
    const now = Date.now();
    const created = await Promise.all(Array.from({ length: 20 }, (_, i) => addCaseIncident(testContext, ADMIN_USER, { name: `Short ID parallel ${i} ${now}` })));
    created.forEach((element) => track(element, ENTITY_TYPE_CONTAINER_CASE_INCIDENT));
    const shortIds = await Promise.all(created.map((element) => loadShortId(element.id, ENTITY_TYPE_CONTAINER_CASE_INCIDENT)));
    shortIds.forEach(({ shortId, sequence }) => {
      expect(Number.isSafeInteger(sequence)).toBe(true);
      expect(shortId).toBe(`IR-${sequence}`);
    });
    expect(new Set(shortIds.map(({ sequence }) => sequence)).size).toBe(20);
  });

  it('RFC-OCTI-0025/TST-004 should give a short ID above every stored one, the trash included, once the counter is lost', async () => {
    const report = await createReport(`Short ID lost counter ${Date.now()}`);
    const { sequence: highest } = await loadShortId(report.id, ENTITY_TYPE_CONTAINER_REPORT);
    // The highest report goes to the trash, then the counter is lost
    await stixDomainObjectDelete(testContext, ADMIN_USER, report.id, ENTITY_TYPE_CONTAINER_REPORT);
    await getClientBase().del('sequence:RPT');
    const next = await createReport(`Short ID after lost counter ${Date.now()}`);
    const { shortId, sequence } = await loadShortId(next.id, ENTITY_TYPE_CONTAINER_REPORT);
    expect(sequence).toBeGreaterThan(highest);
    expect(shortId).toBe(`RPT-${sequence}`);
  });

  it('RFC-OCTI-0025/TST-004 should raise a counter left below the stored short IDs at startup', async () => {
    const grouping = await createGrouping(`Short ID startup ${Date.now()}`);
    const { sequence: highest } = await loadShortId(grouping.id, ENTITY_TYPE_CONTAINER_GROUPING);
    // A counter behind the data, as after the restore of an old Redis backup
    await getClientBase().set('sequence:GRP', 0);
    await initShortIdSequences(testContext);
    const next = await createGrouping(`Short ID after startup ${Date.now()}`);
    expect((await loadShortId(next.id, ENTITY_TYPE_CONTAINER_GROUPING)).sequence).toBeGreaterThan(highest);
  });

  it('RFC-OCTI-0025/TST-009 should give no short ID in a draft', async () => {
    const draft = await addDraftWorkspace(testContext, ADMIN_USER, { name: `Short ID draft ${Date.now()}` });
    const draftContext = { ...testContext, draft_context: draft.id };
    try {
      const inDraft = await addReport(draftContext, ADMIN_USER, { name: `Short ID draft report ${Date.now()}`, published: PUBLISHED });
      expect(await loadShortId(inDraft.id, ENTITY_TYPE_CONTAINER_REPORT, draftContext)).toEqual({ shortId: undefined, sequence: undefined });
    } finally {
      await deleteElementById(testContext, ADMIN_USER, draft.id, ENTITY_TYPE_DRAFT_WORKSPACE);
    }
  });

  it('RFC-OCTI-0025/TST-009 should keep the short ID on a restore from the trash', async () => {
    const report = await createReport(`Short ID restore ${Date.now()}`);
    const before = await loadShortId(report.id, ENTITY_TYPE_CONTAINER_REPORT);
    await stixDomainObjectDelete(testContext, ADMIN_USER, report.id, ENTITY_TYPE_CONTAINER_REPORT);
    const filters = { mode: FilterMode.And, filters: [{ key: ['main_entity_id'], values: [report.id] }], filterGroups: [] };
    const [deleteOperation] = await fullEntitiesList(testContext, ADMIN_USER, [ENTITY_TYPE_DELETE_OPERATION], { filters });
    // The lock refuses an element deleted less than 5 seconds ago (redisFetchLatestDeletions)
    await wait(5500);
    await restoreDelete(testContext, ADMIN_USER, deleteOperation.id);
    expect(await loadShortId(report.id, ENTITY_TYPE_CONTAINER_REPORT)).toEqual(before);
  });

  it('RFC-OCTI-0025/TST-001 should give no short ID to a note or an opinion', async () => {
    const note = track(await addNote(testContext, ADMIN_USER, { content: `Short ID note ${Date.now()}` }), ENTITY_TYPE_CONTAINER_NOTE);
    expect(await loadShortId(note.id, ENTITY_TYPE_CONTAINER_NOTE)).toEqual({ shortId: undefined, sequence: undefined });
    const opinion = track(await addOpinion(testContext, ADMIN_USER, { opinion: 'agree', explanation: `Short ID opinion ${Date.now()}` }), ENTITY_TYPE_CONTAINER_OPINION);
    expect(await loadShortId(opinion.id, ENTITY_TYPE_CONTAINER_OPINION)).toEqual({ shortId: undefined, sequence: undefined });
  });
});
