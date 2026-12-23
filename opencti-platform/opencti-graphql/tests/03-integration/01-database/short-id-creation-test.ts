import gql from 'graphql-tag';
import { v4 as uuidv4 } from 'uuid';
import { afterAll, describe, expect, it, vi } from 'vitest';
import { ADMIN_USER, FIVE_MINUTES, queryInitPlatformAsAdmin, testContext } from '../../utils/testQuery';
import { validateDraftAndImport } from '../../utils/draftValidationHelper';
import { ENABLED_FEATURE_FLAGS } from '../../../src/config/conf';
import * as engine from '../../../src/database/engine';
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
import { confirmDelete, restoreDelete } from '../../../src/modules/deleteOperation/deleteOperation-domain';
import { createInferredEntity, deleteElementById, deleteInferredRuleElement } from '../../../src/database/middleware';
import { fullEntitiesList, internalLoadById, storeLoadById } from '../../../src/database/middleware-loader';
import { getClientBase, SEQUENCE_MAX } from '../../../src/database/redis';
import { initShortIdSequences } from '../../../src/database/short-id';
import { wait } from '../../../src/database/utils';
import { FilterMode } from '../../../src/generated/graphql';
import { ENTITY_TYPE_CONTAINER_NOTE, ENTITY_TYPE_CONTAINER_OPINION, ENTITY_TYPE_CONTAINER_REPORT, ENTITY_TYPE_INCIDENT } from '../../../src/schema/stixDomainObject';
import { RULE_PREFIX } from '../../../src/schema/general';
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

const findReportsByName = (name: string) => {
  const filters = { mode: FilterMode.And, filters: [{ key: ['name'], values: [name] }], filterGroups: [] };
  return fullEntitiesList<BasicStoreEntity>(testContext, ADMIN_USER, [ENTITY_TYPE_CONTAINER_REPORT], { filters });
};

const findDeleteOperation = async (id: string) => {
  const filters = { mode: FilterMode.And, filters: [{ key: ['main_entity_id'], values: [id] }], filterGroups: [] };
  const [deleteOperation] = await fullEntitiesList(testContext, ADMIN_USER, [ENTITY_TYPE_DELETE_OPERATION], { filters });
  return deleteOperation;
};

const readCounter = async (prefix: string) => Number(await getClientBase().get(`sequence:${prefix}`));

// Runs the callback and counts the Redis commands that touch the counter of the prefix, whatever the command.
const countCounterCalls = async (prefix: string, callback: () => Promise<unknown>) => {
  const sendSpy = vi.spyOn(getClientBase(), 'sendCommand');
  try {
    await callback();
    return sendSpy.mock.calls.filter(([command]) => command.args.some((arg) => String(arg).endsWith(`sequence:${prefix}`))).length;
  } finally {
    sendSpy.mockRestore();
  }
};

// Only the read of the highest stored sequence fails, the other searches go through.
const failHighestSequenceRead = () => {
  const { elRawSearch } = engine;
  return vi.spyOn(engine, 'elRawSearch').mockImplementation((...args: Parameters<typeof elRawSearch>) => {
    return JSON.stringify(args[3]).includes(SHORT_ID_SEQUENCE) ? Promise.reject(new Error('Highest sequence read failed')) : elRawSearch(...args);
  });
};

describe('Short ID at creation', () => {
  afterAll(async () => {
    for (let i = 0; i < createdIds.length; i += 1) {
      const existing = await storeLoadById(testContext, ADMIN_USER, createdIds[i].id, createdIds[i].type);
      if (existing) {
        await stixDomainObjectDelete(testContext, ADMIN_USER, createdIds[i].id, createdIds[i].type);
      }
    }
  }, FIVE_MINUTES);

  it('RFC-OCTI-0025/TST-001 RFC-OCTI-0025/TST-003 should give distinct short IDs to 200 parallel creations on two nodes', async () => {
    const now = Date.now();
    const perNode = 100;
    const indexes = Array.from({ length: perNode }, (_, i) => i);
    // The API started by the global setup runs in another process, with its own Redis clients: it is the second node
    const mutation = gql`mutation CaseIncidentAdd($input: CaseIncidentAddInput!) { caseIncidentAdd(input: $input) { id } }`;
    const [firstNode, secondNode] = await Promise.all([
      Promise.all(indexes.map((i) => addCaseIncident(testContext, ADMIN_USER, { name: `Short ID node 1 ${i} ${now}` }))),
      Promise.all(indexes.map((i) => queryInitPlatformAsAdmin(mutation, { input: { name: `Short ID node 2 ${i} ${now}` } }))),
    ]);
    secondNode.forEach((result) => expect(result.errors).toBeUndefined());
    const created = [...firstNode, ...secondNode.map((result) => result.data.caseIncidentAdd as { id: string })];
    created.forEach((element) => track(element, ENTITY_TYPE_CONTAINER_CASE_INCIDENT));
    const shortIds = await Promise.all(created.map((element) => loadShortId(element.id, ENTITY_TYPE_CONTAINER_CASE_INCIDENT)));
    shortIds.forEach(({ shortId, sequence }) => {
      expect(Number.isSafeInteger(sequence)).toBe(true);
      expect(shortId).toBe(`IR-${sequence}`);
    });
    expect(new Set(shortIds.map(({ sequence }) => sequence)).size).toBe(2 * perNode);
  }, FIVE_MINUTES);

  it('RFC-OCTI-0025/TST-003 should call Redis once for the number, twice when the counter is missing', async () => {
    await createReport(`Short ID Redis calls, first ${Date.now()}`);
    expect(await countCounterCalls('RPT', () => createReport(`Short ID Redis calls, counter there ${Date.now()}`))).toBe(1);
    await getClientBase().del('sequence:RPT');
    expect(await countCounterCalls('RPT', () => createReport(`Short ID Redis calls, counter missing ${Date.now()}`))).toBe(2);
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

  it('RFC-OCTI-0025/TST-004 should refuse the creation when the counter is missing and the highest sequence cannot be read', async () => {
    await getClientBase().del('sequence:RPT');
    const name = `Short ID failed read ${Date.now()}`;
    const readSpy = failHighestSequenceRead();
    try {
      await expect(createReport(name)).rejects.toThrow('Highest sequence read failed');
    } finally {
      readSpy.mockRestore();
    }
    // No report without a number, and no counter started from 0
    expect(await findReportsByName(name)).toEqual([]);
    expect(await getClientBase().exists('sequence:RPT')).toBe(0);
    const report = await createReport(name);
    expect((await loadShortId(report.id, ENTITY_TYPE_CONTAINER_REPORT)).sequence).toBeGreaterThan(1);
  });

  it('RFC-OCTI-0025/TST-005 should refuse the creation when Redis does not answer for the counter', async () => {
    const name = `Short ID Redis down ${Date.now()}`;
    const evalSpy = vi.spyOn(getClientBase(), 'eval').mockRejectedValue(new Error('Connection is closed.'));
    try {
      await expect(createReport(name)).rejects.toThrow('Connection is closed.');
    } finally {
      evalSpy.mockRestore();
    }
    expect(await findReportsByName(name)).toEqual([]);
  });

  it('RFC-OCTI-0025/TST-051 should refuse the creation when the counter is at the integer limit', async () => {
    await createReport(`Short ID before the limit ${Date.now()}`);
    const counter = await readCounter('RPT');
    const name = `Short ID above the limit ${Date.now()}`;
    await getClientBase().set('sequence:RPT', SEQUENCE_MAX);
    try {
      await expect(createReport(name)).rejects.toThrow('sequence overflow');
      // No report without a number, and a counter neither raised nor wrapped
      expect(await findReportsByName(name)).toEqual([]);
      expect(await readCounter('RPT')).toBe(SEQUENCE_MAX);
    } finally {
      await getClientBase().set('sequence:RPT', counter);
    }
  });

  it('RFC-OCTI-0025/TST-006 should not consume a number on an upsert of an existing entity', async () => {
    const name = `Short ID upsert ${Date.now()}`;
    const report = await createReport(name);
    const before = await loadShortId(report.id, ENTITY_TYPE_CONTAINER_REPORT);
    const counter = await readCounter('RPT');
    const upserted = await addReport(testContext, ADMIN_USER, { name, published: PUBLISHED });
    expect(upserted.id).toBe(report.id);
    expect(await loadShortId(report.id, ENTITY_TYPE_CONTAINER_REPORT)).toEqual(before);
    expect(await readCounter('RPT')).toBe(counter);
  });

  it('RFC-OCTI-0025/TST-058 should not give again the number of the last entity once it is deleted for good', async () => {
    const last = await createGrouping(`Short ID deleted for good ${Date.now()}`);
    const { sequence } = await loadShortId(last.id, ENTITY_TYPE_CONTAINER_GROUPING);
    await stixDomainObjectDelete(testContext, ADMIN_USER, last.id, ENTITY_TYPE_CONTAINER_GROUPING);
    const deleteOperation = await findDeleteOperation(last.id);
    await confirmDelete(testContext, ADMIN_USER, deleteOperation.id);
    expect(await findDeleteOperation(last.id)).toBeUndefined();
    expect(await readCounter('GRP')).toBe(sequence);
    const next = await createGrouping(`Short ID after a deletion for good ${Date.now()}`);
    expect((await loadShortId(next.id, ENTITY_TYPE_CONTAINER_GROUPING)).sequence).toBe(sequence + 1);
  });

  it('RFC-OCTI-0025/TST-064 should give no short ID while the feature flag is off, and give them again once it is on', async () => {
    const flags = [...ENABLED_FEATURE_FLAGS];
    const counter = await readCounter('RPT');
    ENABLED_FEATURE_FLAGS.splice(0, ENABLED_FEATURE_FLAGS.length);
    try {
      const report = await createReport(`Short ID flag off ${Date.now()}`);
      expect(await loadShortId(report.id, ENTITY_TYPE_CONTAINER_REPORT)).toEqual({ shortId: undefined, sequence: undefined });
      expect(await readCounter('RPT')).toBe(counter);
    } finally {
      ENABLED_FEATURE_FLAGS.splice(0, ENABLED_FEATURE_FLAGS.length, ...flags);
    }
    const next = await createReport(`Short ID flag on again ${Date.now()}`);
    expect(await loadShortId(next.id, ENTITY_TYPE_CONTAINER_REPORT)).toEqual({ shortId: `RPT-${counter + 1}`, sequence: counter + 1 });
  });

  it('RFC-OCTI-0025/TST-001 should give no short ID to an entity inferred by a rule', async () => {
    const rule = 'sighting_incident';
    const counter = await readCounter('INC');
    const content = { explanation: [uuidv4()], dependencies: [uuidv4()], data: {}, hash: uuidv4() };
    const ruleContent = { field: `${RULE_PREFIX}${rule}`, content } as unknown as Parameters<typeof createInferredEntity>[2];
    const { element } = await createInferredEntity(testContext, { name: `Short ID inferred ${Date.now()}` }, ruleContent, ENTITY_TYPE_INCIDENT) as { element: BasicStoreEntity };
    try {
      expect(await loadShortId(element.id, ENTITY_TYPE_INCIDENT)).toEqual({ shortId: undefined, sequence: undefined });
      expect(await readCounter('INC')).toBe(counter);
    } finally {
      const inferred = await internalLoadById<BasicStoreEntity>(testContext, ADMIN_USER, element.id);
      await deleteInferredRuleElement(rule, inferred, []);
    }
  });

  it('RFC-OCTI-0025/TST-009 should give no short ID in a draft, and give it at the draft validation', async () => {
    const draft = await addDraftWorkspace(testContext, ADMIN_USER, { name: `Short ID draft ${Date.now()}` });
    const draftContext = { ...testContext, draft_context: draft.id };
    try {
      const name = `Short ID draft report ${Date.now()}`;
      const inDraft = await addReport(draftContext, ADMIN_USER, { name, published: PUBLISHED });
      expect(await loadShortId(inDraft.id, ENTITY_TYPE_CONTAINER_REPORT, draftContext)).toEqual({ shortId: undefined, sequence: undefined });
      const counter = await readCounter('RPT');
      await validateDraftAndImport(draft.id);
      // The validation creates the live report under a new internal id
      const live = await findReportsByName(name);
      live.forEach((report) => track(report, ENTITY_TYPE_CONTAINER_REPORT));
      expect(live.length).toBe(1);
      expect(await loadShortId(live[0].id, ENTITY_TYPE_CONTAINER_REPORT)).toEqual({ shortId: `RPT-${counter + 1}`, sequence: counter + 1 });
    } finally {
      await deleteElementById(testContext, ADMIN_USER, draft.id, ENTITY_TYPE_DRAFT_WORKSPACE);
    }
  }, FIVE_MINUTES);

  it('RFC-OCTI-0025/TST-009 should keep the short ID on a restore from the trash', async () => {
    const report = await createReport(`Short ID restore ${Date.now()}`);
    const before = await loadShortId(report.id, ENTITY_TYPE_CONTAINER_REPORT);
    await stixDomainObjectDelete(testContext, ADMIN_USER, report.id, ENTITY_TYPE_CONTAINER_REPORT);
    const deleteOperation = await findDeleteOperation(report.id);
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
