import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import type { AuthContext } from '../../../src/types/user';
import { ADMIN_USER, getUserIdByEmail, USER_EDITOR } from '../../utils/testQuery';
import { addReport, findById as findReportById } from '../../../src/domain/report';
import { stixDomainObjectDelete } from '../../../src/domain/stixDomainObject';
import { editAuthorizedMembers } from '../../../src/utils/authorizedMembers';
import { KNOWLEDGE_KNUPDATE_KNMANAGEAUTHMEMBERS } from '../../../src/utils/access';
import { executeRemoveAuthMembers } from '../../../src/domain/stixCoreObject';
import { ENTITY_TYPE_CONTAINER_REPORT, ENTITY_TYPE_MALWARE } from '../../../src/schema/stixDomainObject';
import { taskQuery } from '../../../src/manager/taskManager';
import { addMalware } from '../../../src/domain/malware';
import { addStixCyberObservable, stixCyberObservableDelete } from '../../../src/domain/stixCyberObservable';
import { pirAdd, pirFlagElement, deletePir } from '../../../src/modules/pir/pir-domain';
import { FilterMode, PirType } from '../../../src/generated/graphql';
import * as entrepriseEdition from '../../../src/enterprise-edition/ee';
import { INSTANCE_REGARDING_OF, PIR_SCORE_FILTER } from '../../../src/utils/filtering/filtering-constants';

describe('TaskManager executeRemoveAuthMembers tests', () => {
  const adminContext = { user: ADMIN_USER, source: 'taskManager-integration-test', otp_mandatory: false, user_inside_platform_organization: false } as AuthContext;
  let reportId: string;
  afterAll(async () => {
    await stixDomainObjectDelete(adminContext, adminContext.user, reportId, ENTITY_TYPE_CONTAINER_REPORT); // + 1 delete
    const report = await findReportById(adminContext, adminContext.user, reportId);
    expect(report).toBeUndefined();
  });
  it('Should REMOVE authorized members', async () => {
    // Create Report + 1 create
    const reportInput = {
      name: 'test report remove authorized members',
      published: '2023-10-06T22:00:00.000Z',
    };
    const report = await addReport(adminContext, adminContext.user, reportInput);
    expect(report.id).toBeDefined();
    reportId = report.id;

    // Add authorized members : + 1 update
    const userEditorId = await getUserIdByEmail(USER_EDITOR.email);
    if (adminContext.user) {
      await editAuthorizedMembers(adminContext, adminContext.user, {
        entityType: report.entityType,
        requiredCapabilities: [KNOWLEDGE_KNUPDATE_KNMANAGEAUTHMEMBERS],
        entityId: report.id,
        input: [
          {
            id: userEditorId,
            access_right: 'admin',
          },
        ],
      });
    }

    // Verify authorized members
    const reportWithAuthorizedMembers = await findReportById(adminContext, adminContext.user, reportId);
    expect(reportWithAuthorizedMembers.restricted_members).toEqual([
      {
        id: userEditorId,
        access_right: 'admin',
      },
    ]);

    // Admin user removes authorized members: + 1 update
    await executeRemoveAuthMembers(adminContext, adminContext.user, report);

    // Verify there are no authorized
    const reportAfterRemove = await findReportById(adminContext, adminContext.user, reportId);
    expect(reportAfterRemove.restricted_members).toBeUndefined();
  });
});

describe('TaskManager query task on a PIR list', () => {
  const adminContext = { user: ADMIN_USER, source: 'taskManager-pir-integration-test', otp_mandatory: false, user_inside_platform_organization: false } as AuthContext;
  const MALWARE_NAMES = ['pir-task-high-score', 'pir-task-low-score', 'pir-task-high-score-excluded', 'pir-task-outside-pir'];
  let pirId: string;
  let highScoreId: string;
  let lowScoreId: string;
  let excludedHighScoreId: string;
  let outsidePirId: string;
  let observableId: string;

  const collectTaskIds = async (filters: unknown, search: string | null, excludedIds: string[]) => {
    const ids: string[] = [];
    const task = {
      task_filters: JSON.stringify(filters),
      task_search: search,
      task_excluded_ids: excludedIds,
    };
    await taskQuery(adminContext, adminContext.user, task, (elements: { internal_id: string }[]) => {
      ids.push(...elements.map((e) => e.internal_id));
    });
    return ids;
  };

  const pirContextFilter = () => ({
    key: [INSTANCE_REGARDING_OF],
    operator: 'eq',
    mode: 'and',
    values: [
      { key: 'id', values: [pirId], operator: 'eq', mode: 'or' },
      { key: 'relationship_type', values: ['in-pir'], operator: 'eq', mode: 'or' },
    ],
  });
  const pirScoreFilter = (score: string) => ({
    key: [PIR_SCORE_FILTER],
    values: [
      { key: 'score', values: [score], operator: 'gte' },
      { key: 'pir_ids', values: [pirId] },
    ],
  });
  const entityTypeFilter = () => ({ key: ['entity_type'], values: [ENTITY_TYPE_MALWARE], operator: 'eq', mode: 'or' });
  // the PIR Threats list only shows domain objects, the task must not reach a cyber observable flagged by the PIR
  const domainObjectsFilter = () => ({ key: ['entity_type'], values: ['Stix-Domain-Object'], operator: 'eq', mode: 'or' });

  const flag = async (sourceId: string, criterionToId: string, weight: number) => {
    await pirFlagElement(adminContext, ADMIN_USER, pirId, {
      relationshipId: `relationship-${sourceId}`,
      sourceId,
      matchingCriteria: [{
        weight,
        filters: { mode: FilterMode.And, filterGroups: [], filters: [{ key: ['toId'], values: [criterionToId] }] },
      }],
    });
  };

  beforeAll(async () => {
    vi.spyOn(entrepriseEdition, 'checkEnterpriseEdition').mockResolvedValue();
    vi.spyOn(entrepriseEdition, 'isEnterpriseEdition').mockResolvedValue(true);
    const criterion = (weight: number, toId: string) => ({
      weight,
      filters: { mode: FilterMode.And, filterGroups: [], filters: [{ key: ['toId'], values: [toId] }] },
    });
    const pir = await pirAdd(adminContext, ADMIN_USER, {
      name: 'pir-task-test',
      pir_type: PirType.ThreatLandscape,
      pir_rescan_days: 0,
      pir_filters: { mode: FilterMode.And, filterGroups: [], filters: [{ key: ['confidence'], values: ['0'] }] },
      pir_criteria: [criterion(2, '24b6365f-dd85-4ee3-a28d-bb4b37e1619c'), criterion(1, 'd17360d5-0b58-4a21-bebc-84aa5a3f32b4')],
    });
    pirId = pir.id;
    const [high, low, excluded, outside] = await Promise.all(MALWARE_NAMES.map((name) => addMalware(adminContext, adminContext.user, { name })));
    highScoreId = high.id;
    lowScoreId = low.id;
    excludedHighScoreId = excluded.id;
    outsidePirId = outside.id;
    const observable = await addStixCyberObservable(adminContext, ADMIN_USER, { type: 'IPv4-Addr', IPv4Addr: { value: '198.51.100.77' } });
    observableId = observable.id;
    // weight 2 of 3 gives a score of 67, weight 1 of 3 gives a score of 33
    await flag(highScoreId, '24b6365f-dd85-4ee3-a28d-bb4b37e1619c', 2);
    await flag(excludedHighScoreId, '24b6365f-dd85-4ee3-a28d-bb4b37e1619c', 2);
    await flag(observableId, '24b6365f-dd85-4ee3-a28d-bb4b37e1619c', 2);
    await flag(lowScoreId, 'd17360d5-0b58-4a21-bebc-84aa5a3f32b4', 1);
  });

  afterAll(async () => {
    if (pirId) await deletePir(adminContext, ADMIN_USER, pirId);
    for (const id of [highScoreId, lowScoreId, excludedHighScoreId, outsidePirId]) {
      if (id) await stixDomainObjectDelete(adminContext, adminContext.user, id, ENTITY_TYPE_MALWARE);
    }
    if (observableId) await stixCyberObservableDelete(adminContext, ADMIN_USER, observableId);
    vi.restoreAllMocks();
  });

  it('should only target the domain objects of the PIR, not an entity of the same type outside of it nor a flagged observable', async () => {
    const ids = await collectTaskIds({ mode: 'and', filters: [pirContextFilter(), domainObjectsFilter()], filterGroups: [] }, null, []);
    expect(ids).toEqual(expect.arrayContaining([highScoreId, lowScoreId, excludedHighScoreId]));
    expect(ids).not.toContain(outsidePirId);
    expect(ids).not.toContain(observableId);
  });

  it('should reach a flagged observable when the domain objects restriction is missing', async () => {
    const ids = await collectTaskIds({ mode: 'and', filters: [pirContextFilter()], filterGroups: [] }, null, []);
    expect(ids).toContain(observableId);
    expect(ids).not.toContain(outsidePirId);
  });

  it('should only target the PIR entities matching the PIR score filter', async () => {
    const filters = { mode: 'and', filters: [pirContextFilter(), domainObjectsFilter(), entityTypeFilter()], filterGroups: [{ mode: 'and', filters: [pirScoreFilter('50')], filterGroups: [] }] };
    const ids = await collectTaskIds(filters, null, []);
    expect(ids).toEqual(expect.arrayContaining([highScoreId, excludedHighScoreId]));
    expect(ids).not.toContain(lowScoreId);
    expect(ids).not.toContain(outsidePirId);
  });

  it('should apply the search term and skip the excluded ids', async () => {
    const filters = { mode: 'and', filters: [pirContextFilter(), domainObjectsFilter(), entityTypeFilter()], filterGroups: [{ mode: 'and', filters: [pirScoreFilter('50')], filterGroups: [] }] };
    const searched = await collectTaskIds(filters, 'pir-task-high-score', [excludedHighScoreId]);
    expect(searched).toEqual([highScoreId]);
  });
});
