import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import gql from 'graphql-tag';
import { ADMIN_USER, getAuthUser, getUserIdByEmail, testContext, USER_EDITOR } from '../../utils/testQuery';
import { queryAsAdmin, queryAsAdminWithSuccess } from '../../utils/testQueryHelper';
import { createEntity, createRelation, deleteElementById, storeLoadByIdWithRefs } from '../../../src/database/middleware';
import { fullRelationsList, internalLoadById } from '../../../src/database/middleware-loader';
import { changeEntityType } from '../../../src/database/change-type';
import { getEntitiesListFromCache } from '../../../src/database/cache';
import { createStatus, createStatusTemplate, statusDelete, statusTemplateDelete } from '../../../src/domain/status';
import { addIndicator } from '../../../src/modules/indicator/indicator-domain';
import { ENTITY_TYPE_INDICATOR } from '../../../src/modules/indicator/indicator-types';
import { PreviewFieldStatus, PreviewRelationAction, previewChangeType, previewMerge, type TypeChangePreview } from '../../../src/database/change-type-preview';
import { MARKING_TLP_AMBER, MARKING_TLP_GREEN, MARKING_TLP_RED, X_WORKFLOW_ID } from '../../../src/schema/identifier';
import { ENTITY_TYPE_STATUS } from '../../../src/schema/internalObject';
import { ABSTRACT_STIX_CORE_OBJECT, ABSTRACT_STIX_CORE_RELATIONSHIP } from '../../../src/schema/general';
import {
  ENTITY_TYPE_ATTACK_PATTERN,
  ENTITY_TYPE_CAMPAIGN,
  ENTITY_TYPE_CONTAINER_NOTE,
  ENTITY_TYPE_CONTAINER_REPORT,
  ENTITY_TYPE_COURSE_OF_ACTION,
  ENTITY_TYPE_INTRUSION_SET,
  ENTITY_TYPE_LOCATION_COUNTRY,
  ENTITY_TYPE_MALWARE,
  ENTITY_TYPE_THREAT_ACTOR_GROUP,
  ENTITY_TYPE_TOOL,
} from '../../../src/schema/stixDomainObject';
import { ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL } from '../../../src/modules/threatActorIndividual/threatActorIndividual-types';
import { ENTITY_TYPE_VULNERABILITY } from '../../../src/modules/vulnerability/vulnerability-types';
import {
  RELATION_ATTRIBUTED_TO,
  RELATION_CITIZEN_OF,
  RELATION_DELIVERS,
  RELATION_EMPLOYED_BY,
  RELATION_EXPLOITS,
  RELATION_INDICATES,
  RELATION_LOCATED_AT,
  RELATION_ORIGINATES_FROM,
  RELATION_PART_OF,
  RELATION_PARTICIPATES_IN,
  RELATION_RELATED_TO,
  RELATION_REMEDIATES,
  RELATION_RESIDES_IN,
  RELATION_TARGETS,
  RELATION_USES,
  RELATION_VARIANT_OF,
} from '../../../src/schema/stixCoreRelationship';
import { StatusScope } from '../../../src/generated/graphql';
import type { AuthUser } from '../../../src/types/user';
import type { BasicStoreEntity, BasicStoreRelation } from '../../../src/types/store';

type End = 'country' | 'otherCountry' | 'campaign' | 'attackPattern' | 'vulnerability' | 'courseOfAction' | 'otherMalware' | 'otherGroup';
interface RelationSpec { type: string; side: 'from' | 'to'; end: End; dated?: boolean }

const suffix = Date.now();
const DATES = { start_time: '2021-01-01T00:00:00.000Z', stop_time: '2022-01-01T00:00:00.000Z' };

// Kept, changed, related-to and combined relations for each pair
const SCENARIOS: Array<{ sourceType: string; targetType: string; input: Record<string, unknown>; relations: RelationSpec[] }> = [
  {
    sourceType: ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL,
    targetType: ENTITY_TYPE_INTRUSION_SET,
    input: { date_of_birth: '1980-01-01T00:00:00.000Z', first_seen: '2020-01-01T00:00:00.000Z', description: 'An individual' },
    relations: [
      { type: RELATION_USES, side: 'from', end: 'attackPattern' },
      { type: RELATION_TARGETS, side: 'from', end: 'country', dated: true },
      // Both become "originates from" the same country: combined into one
      { type: RELATION_RESIDES_IN, side: 'from', end: 'country' },
      { type: RELATION_CITIZEN_OF, side: 'from', end: 'country' },
      { type: RELATION_RESIDES_IN, side: 'from', end: 'otherCountry' },
      { type: RELATION_EMPLOYED_BY, side: 'from', end: 'otherGroup' },
      { type: RELATION_PARTICIPATES_IN, side: 'from', end: 'campaign' },
    ],
  },
  {
    sourceType: ENTITY_TYPE_THREAT_ACTOR_GROUP,
    targetType: ENTITY_TYPE_INTRUSION_SET,
    input: { threat_actor_types: ['crime-syndicate'], sophistication: 'expert' },
    relations: [
      { type: RELATION_USES, side: 'from', end: 'attackPattern' },
      { type: RELATION_LOCATED_AT, side: 'from', end: 'country' },
      { type: RELATION_PARTICIPATES_IN, side: 'from', end: 'campaign' },
      { type: RELATION_PART_OF, side: 'from', end: 'otherGroup' },
    ],
  },
  {
    sourceType: ENTITY_TYPE_MALWARE,
    targetType: ENTITY_TYPE_TOOL,
    // The default dates the API gives a malware created without them
    input: { malware_types: ['trojan'], is_family: true, first_seen: '1970-01-01T00:00:00.000Z', last_seen: '5138-11-16T09:46:40.000Z' },
    relations: [
      { type: RELATION_USES, side: 'from', end: 'attackPattern' },
      { type: RELATION_EXPLOITS, side: 'from', end: 'vulnerability', dated: true },
      // Already a "targets" relation with the same dates: the converted one is combined into it
      { type: RELATION_TARGETS, side: 'from', end: 'vulnerability', dated: true },
      { type: RELATION_DELIVERS, side: 'to', end: 'attackPattern' },
      { type: RELATION_REMEDIATES, side: 'to', end: 'courseOfAction' },
      { type: RELATION_VARIANT_OF, side: 'from', end: 'otherMalware' },
    ],
  },
  {
    sourceType: ENTITY_TYPE_INTRUSION_SET,
    targetType: ENTITY_TYPE_THREAT_ACTOR_GROUP,
    input: { goals: ['espionage'], resource_level: 'government' },
    relations: [
      { type: RELATION_USES, side: 'from', end: 'attackPattern' },
      { type: RELATION_ORIGINATES_FROM, side: 'from', end: 'country' },
      { type: RELATION_ATTRIBUTED_TO, side: 'from', end: 'otherGroup' },
    ],
  },
];

const createdIds: string[] = [];
const track = <T extends { internal_id: string }>(element: T) => {
  createdIds.push(element.internal_id);
  return element;
};
const ends: Record<End, BasicStoreEntity> = {} as Record<End, BasicStoreEntity>;
// Workflow statuses of the source types, and the ones created for the tests
const sourceStatuses: Record<string, { id: string; name: string }> = {};
const statuses: Array<{ type: string; id: string }> = [];
const templateIds: string[] = [];

const createRelations = async (entity: BasicStoreEntity, specs: RelationSpec[], extra: Record<string, unknown> = {}) => {
  const relations: BasicStoreRelation[] = [];
  for (const spec of specs) {
    const other = ends[spec.end];
    const dates = spec.dated ? DATES : {};
    const [fromId, toId] = spec.side === 'from' ? [entity.internal_id, other.internal_id] : [other.internal_id, entity.internal_id];
    relations.push(await createRelation(testContext, ADMIN_USER, { fromId, toId, relationship_type: spec.type, ...dates, ...extra }) as BasicStoreRelation);
  }
  return relations;
};

// Relations of the entity once done, by relationship type, as the preview says
const expectedTypes = (preview: TypeChangePreview) => {
  const counts: Record<string, number> = {};
  preview.relationGroups.filter((g) => g.action !== PreviewRelationAction.Removed).forEach((group) => {
    const type = group.action === PreviewRelationAction.Kept ? group.relationshipType : group.newRelationshipType as string;
    counts[type] = (counts[type] ?? 0) + group.count - group.combined;
  });
  return counts;
};
const countTypes = (relations: BasicStoreRelation[]) => {
  const counts: Record<string, number> = {};
  relations.forEach((r) => {
    counts[r.relationship_type] = (counts[r.relationship_type] ?? 0) + 1;
  });
  return counts;
};

describe('RFC-OCTI-0013/TST-004 Preview of a change of type or a merge', () => {
  let editor: AuthUser;

  beforeAll(async () => {
    const create = async (type: string, input: Record<string, unknown>) => track(await createEntity(testContext, ADMIN_USER, input, type) as BasicStoreEntity);
    ends.country = await create(ENTITY_TYPE_LOCATION_COUNTRY, { name: `CTP country ${suffix}` });
    ends.otherCountry = await create(ENTITY_TYPE_LOCATION_COUNTRY, { name: `CTP other country ${suffix}` });
    ends.campaign = await create(ENTITY_TYPE_CAMPAIGN, { name: `CTP campaign ${suffix}` });
    ends.attackPattern = await create(ENTITY_TYPE_ATTACK_PATTERN, { name: `CTP attack pattern ${suffix}` });
    ends.vulnerability = await create(ENTITY_TYPE_VULNERABILITY, { name: `CTP-${suffix}` });
    ends.courseOfAction = await create(ENTITY_TYPE_COURSE_OF_ACTION, { name: `CTP course of action ${suffix}` });
    ends.otherMalware = await create(ENTITY_TYPE_MALWARE, { name: `CTP other malware ${suffix}` });
    ends.otherGroup = await create(ENTITY_TYPE_THREAT_ACTOR_GROUP, { name: `CTP other group ${suffix}` });
    editor = await getAuthUser(await getUserIdByEmail(USER_EDITOR.email));
    // A workflow on both sides of the Malware to Tool change: the status starts over
    for (const type of [ENTITY_TYPE_MALWARE, ENTITY_TYPE_TOOL]) {
      const template = await createStatusTemplate(testContext, ADMIN_USER, { name: `CTP ${type} status ${suffix}`, color: '#000000' });
      templateIds.push(template.id);
      const status = await createStatus(testContext, ADMIN_USER, type, { template_id: template.id, order: 1, scope: StatusScope.Global });
      statuses.push({ type, id: status.id });
      sourceStatuses[type] = { id: status.id, name: template.name };
    }
  });

  afterAll(async () => {
    // Entities changed type during the tests: deleted by their abstract type
    for (const id of createdIds.reverse()) {
      await deleteElementById(testContext, ADMIN_USER, id, ABSTRACT_STIX_CORE_OBJECT, { forceDelete: true }).catch(() => {});
    }
    for (const { type, id } of statuses) {
      await statusDelete(testContext, ADMIN_USER, type, id);
    }
    for (const id of templateIds) {
      await statusTemplateDelete(testContext, ADMIN_USER, id);
    }
  });

  it.each(SCENARIOS)('previews what changing $sourceType into $targetType does', async ({ sourceType, targetType, input, relations: specs }) => {
    const name = `CTP ${sourceType} to ${targetType} ${suffix}`;
    const sourceStatus = sourceType === ENTITY_TYPE_MALWARE ? sourceStatuses[sourceType] : undefined;
    const entity = track(await createEntity(testContext, ADMIN_USER, { name, ...input, x_opencti_workflow_id: sourceStatus?.id }, sourceType) as BasicStoreEntity);
    track(await createEntity(testContext, ADMIN_USER, {
      name: `CTP report ${sourceType} ${suffix}`, published: '2024-01-01T00:00:00.000Z', objects: [entity.internal_id],
    }, ENTITY_TYPE_CONTAINER_REPORT) as BasicStoreEntity);
    const originals = await createRelations(entity, specs);

    const preview = await previewChangeType(testContext, ADMIN_USER, entity.internal_id, targetType);
    expect(preview.sourceType).toBe(sourceType);
    expect(preview.targetType).toBe(targetType);
    expect(preview.hasHiddenContent).toBe(false);
    expect(preview.content).toEqual([{ entityType: ENTITY_TYPE_CONTAINER_REPORT, count: 1 }]);
    expect(preview.relationGroups.reduce((total, g) => total + g.count, 0)).toBe(originals.length);
    // Nothing written
    const unchanged = await internalLoadById<BasicStoreEntity>(testContext, ADMIN_USER, entity.internal_id);
    expect(unchanged.entity_type).toBe(sourceType);

    const result = await changeEntityType(testContext, ADMIN_USER, entity.internal_id, { fromType: sourceType, toType: targetType });

    // Relations: converted, combined and removed as previewed
    const { relationsSummary: summary } = preview;
    expect(summary.changed + summary.relatedTo).toBe(result.relationsConverted);
    expect(summary.removed).toBe(result.relationsCombined + result.relationsRemoved);
    const after = await fullRelationsList<BasicStoreRelation>(testContext, ADMIN_USER, ABSTRACT_STIX_CORE_RELATIONSHIP, { fromOrToId: entity.internal_id });
    expect(countTypes(after)).toEqual(expectedTypes(preview));

    // Fields: the ones previewed to the note are the ones in the note, the kept ones are still there
    const noteFields = preview.fields.filter((f) => f.status === PreviewFieldStatus.Note);
    if (noteFields.length > 0) {
      const note = track(await internalLoadById<any>(testContext, ADMIN_USER, result.noteIds[0]));
      expect(note.entity_type).toBe(ENTITY_TYPE_CONTAINER_NOTE);
      const rows = note.content.split('\n').filter((line: string) => line.startsWith('| ') && !line.startsWith('| Field'));
      expect(rows.map((row: string) => row.split(' | ')[0].slice(2))).toEqual(noteFields.map((f) => f.label));
    } else {
      expect(result.noteIds).toEqual([]);
    }
    const changed = await storeLoadByIdWithRefs<any>(testContext, ADMIN_USER, entity.internal_id);
    preview.fields.filter((f) => f.status === PreviewFieldStatus.Kept && f.kind === 'attribute').forEach((field) => {
      expect(changed[field.name]).toBeDefined();
    });
    expect(preview.fields.find((f) => f.name === 'name')?.value).toBe(name);
    // Workflow status: the one the entity had, and the one the engine set
    const workflow = preview.fields.find((f) => f.name === X_WORKFLOW_ID);
    const cachedStatuses = await getEntitiesListFromCache<any>(testContext, ADMIN_USER, ENTITY_TYPE_STATUS);
    const statusName = (id: string | undefined) => cachedStatuses.find((status) => status.internal_id === id)?.name ?? null;
    expect(workflow?.value ?? null).toBe(statusName(changed[X_WORKFLOW_ID]));
    if (sourceStatus) {
      expect(workflow).toMatchObject({ status: PreviewFieldStatus.Reset, sourceValue: sourceStatus.name });
      expect(workflow?.value).not.toBeNull();
    }
    // A date with no value holds a default date: neither listed nor written in the note
    const defaultDates = ['1970-01-01T00:00:00.000Z', '5138-11-16T09:46:40.000Z'];
    expect(preview.fields.filter((f) => defaultDates.some((date) => [f.value, f.sourceValue].includes(date)))).toEqual([]);
  });

  it('lists what the user can see and says that hidden content moves too', async () => {
    const entity = track(await createEntity(testContext, ADMIN_USER, { name: `CTP hidden ${suffix}` }, ENTITY_TYPE_MALWARE) as BasicStoreEntity);
    const red = await internalLoadById<BasicStoreEntity>(testContext, ADMIN_USER, MARKING_TLP_RED);
    await createRelations(entity, [{ type: RELATION_USES, side: 'from', end: 'attackPattern' }]);
    await createRelations(entity, [{ type: RELATION_EXPLOITS, side: 'from', end: 'vulnerability' }], { objectMarking: [red.internal_id] });
    track(await createEntity(testContext, ADMIN_USER, {
      name: `CTP hidden report ${suffix}`, published: '2024-01-01T00:00:00.000Z', objects: [entity.internal_id], objectMarking: [red.internal_id],
    }, ENTITY_TYPE_CONTAINER_REPORT) as BasicStoreEntity);

    const asAdmin = await previewChangeType(testContext, ADMIN_USER, entity.internal_id, ENTITY_TYPE_TOOL);
    expect(asAdmin.hasHiddenContent).toBe(false);
    expect(asAdmin.relationGroups.map((g) => g.relationshipType).sort()).toEqual([RELATION_EXPLOITS, RELATION_USES]);
    expect(asAdmin.content).toEqual([{ entityType: ENTITY_TYPE_CONTAINER_REPORT, count: 1 }]);

    const asEditor = await previewChangeType(testContext, editor, entity.internal_id, ENTITY_TYPE_TOOL);
    expect(asEditor.hasHiddenContent).toBe(true);
    expect(asEditor.relationGroups.map((g) => g.relationshipType)).toEqual([RELATION_USES]);
    expect(asEditor.content).toEqual([]);
  });

  it('says that a hidden report moves too when the user sees an indicator of the entity', async () => {
    const entity = track(await createEntity(testContext, ADMIN_USER, { name: `CTP hidden report ${suffix} malware` }, ENTITY_TYPE_MALWARE) as BasicStoreEntity);
    const indicator = track(await addIndicator(testContext, ADMIN_USER, {
      name: `CTP indicator ${suffix}`, pattern: `[domain-name:value = 'ctp-${suffix}.com']`, pattern_type: 'stix',
    } as any) as BasicStoreEntity);
    await createRelation(testContext, ADMIN_USER, { fromId: indicator.internal_id, toId: entity.internal_id, relationship_type: RELATION_INDICATES });
    const red = await internalLoadById<BasicStoreEntity>(testContext, ADMIN_USER, MARKING_TLP_RED);
    track(await createEntity(testContext, ADMIN_USER, {
      name: `CTP hidden report of the indicated ${suffix}`, published: '2024-01-01T00:00:00.000Z', objects: [entity.internal_id], objectMarking: [red.internal_id],
    }, ENTITY_TYPE_CONTAINER_REPORT) as BasicStoreEntity);

    const asEditor = await previewChangeType(testContext, editor, entity.internal_id, ENTITY_TYPE_TOOL);
    expect(asEditor.content).toEqual([{ entityType: ENTITY_TYPE_INDICATOR, count: 1 }]);
    expect(asEditor.hasHiddenContent).toBe(true);
  });

  it('previews a merge into an entity of another type', async () => {
    const green = await internalLoadById<BasicStoreEntity>(testContext, ADMIN_USER, MARKING_TLP_GREEN);
    const amber = await internalLoadById<BasicStoreEntity>(testContext, ADMIN_USER, MARKING_TLP_AMBER);
    const survivor = track(await createEntity(testContext, ADMIN_USER, {
      name: `CTP merge tool ${suffix}`, aliases: ['tool alias'], tool_version: '2.0', objectMarking: [green.internal_id],
    }, ENTITY_TYPE_TOOL) as BasicStoreEntity);
    const source = track(await createEntity(testContext, ADMIN_USER, {
      name: `CTP merge malware ${suffix}`,
      // As today's merge does: one alias of each, case aside, and none with the survivor's name
      aliases: ['TOOL ALIAS', survivor.name.toLowerCase()],
      description: 'From the malware',
      malware_types: ['trojan'],
      objectMarking: [amber.internal_id],
    }, ENTITY_TYPE_MALWARE) as BasicStoreEntity);
    // Same relation on both: combined
    await createRelations(survivor, [{ type: RELATION_USES, side: 'from', end: 'attackPattern' }]);
    await createRelations(source, [
      { type: RELATION_USES, side: 'from', end: 'attackPattern' },
      // Becomes "targets": the survivor already targets it
      { type: RELATION_EXPLOITS, side: 'from', end: 'vulnerability' },
      { type: RELATION_VARIANT_OF, side: 'from', end: 'otherMalware' },
    ]);
    await createRelations(survivor, [
      { type: RELATION_TARGETS, side: 'from', end: 'vulnerability' },
      // The "related-to" the source's "variant-of" becomes: combined
      { type: RELATION_RELATED_TO, side: 'from', end: 'otherMalware' },
      // An other end the source has no relation with
      { type: RELATION_RELATED_TO, side: 'from', end: 'country' },
    ]);
    // Between the two: removed
    await createRelation(testContext, ADMIN_USER, { fromId: source.internal_id, toId: survivor.internal_id, relationship_type: RELATION_USES });
    track(await createEntity(testContext, ADMIN_USER, {
      name: `CTP merge report ${suffix}`, published: '2024-01-01T00:00:00.000Z', objects: [source.internal_id],
    }, ENTITY_TYPE_CONTAINER_REPORT) as BasicStoreEntity);

    const preview = await previewMerge(testContext, ADMIN_USER, survivor.internal_id, source.internal_id);
    expect(preview.survivorId).toBe(survivor.internal_id);
    expect(preview.targetType).toBe(ENTITY_TYPE_TOOL);
    expect(preview.content).toEqual([{ entityType: ENTITY_TYPE_CONTAINER_REPORT, count: 1 }]);
    const field = (name: string) => preview.fields.find((f) => f.name === name);
    expect(field('name')).toMatchObject({ status: PreviewFieldStatus.Kept, value: survivor.name });
    expect(field('aliases')).toMatchObject({ status: PreviewFieldStatus.Merged, value: `tool alias, ${source.name}` });
    expect(field('description')).toMatchObject({ status: PreviewFieldStatus.Kept, survivorValue: null, value: 'From the malware' });
    expect(field('malware_types')).toMatchObject({ status: PreviewFieldStatus.Note, sourceValue: 'trojan' });
    expect(field('objectMarking')).toMatchObject({ status: PreviewFieldStatus.Merged, value: 'TLP:AMBER' });

    const group = (relationshipType: string) => preview.relationGroups.find((g) => g.relationshipType === relationshipType && g.otherId === null);
    expect(group(RELATION_USES)).toMatchObject({ action: PreviewRelationAction.Kept, count: 1, combined: 1 });
    expect(group(RELATION_EXPLOITS)).toMatchObject({ action: PreviewRelationAction.Changed, newRelationshipType: RELATION_TARGETS, count: 1, combined: 1 });
    expect(group(RELATION_VARIANT_OF)).toMatchObject({ action: PreviewRelationAction.RelatedTo, count: 1, combined: 1 });
    const between = preview.relationGroups.filter((g) => g.otherId === survivor.internal_id);
    expect(between).toEqual([expect.objectContaining({ relationshipType: RELATION_USES, action: PreviewRelationAction.Removed, count: 1 })]);
    expect(preview.relationsSummary).toEqual({ kept: 0, changed: 0, relatedTo: 0, removed: 4 });
  });

  it('is served by the API, with the full list of a group on demand', async () => {
    const entity = track(await createEntity(testContext, ADMIN_USER, { name: `CTP api ${suffix}` }, ENTITY_TYPE_MALWARE) as BasicStoreEntity);
    const [relation] = await createRelations(entity, [{ type: RELATION_VARIANT_OF, side: 'from', end: 'otherMalware' }]);
    const { data } = await queryAsAdminWithSuccess({
      query: gql`
        query ChangeTypePreview($id: String!, $newType: String!) {
          stixDomainObjectChangeTypePreview(id: $id, newType: $newType) {
            sourceType
            targetType
            hasHiddenContent
            relationsSummary { kept changed relatedTo removed }
            relationGroups {
              relationshipType
              side
              otherType
              action
              newRelationshipType
              count
              combined
              relations(first: 10) { edges { node { id } } }
            }
          }
        }
      `,
      variables: { id: entity.internal_id, newType: ENTITY_TYPE_TOOL },
    });
    const preview = data?.stixDomainObjectChangeTypePreview;
    expect(preview.relationsSummary).toEqual({ kept: 0, changed: 0, relatedTo: 1, removed: 0 });
    expect(preview.relationGroups).toEqual([{
      relationshipType: RELATION_VARIANT_OF,
      side: 'from',
      otherType: ENTITY_TYPE_MALWARE,
      action: 'related_to',
      newRelationshipType: 'related-to',
      count: 1,
      combined: 0,
      relations: { edges: [{ node: { id: relation.internal_id } }] },
    }]);
    // A group's relations a page at a time, without computing the preview again
    const { data: page } = await queryAsAdminWithSuccess({
      query: gql`
        query ChangeTypePreviewRelations($id: String!, $relationshipType: String!, $side: TypeChangePreviewSide!, $otherType: String!) {
          stixDomainObjectChangeTypePreviewRelations(id: $id, relationshipType: $relationshipType, side: $side, otherType: $otherType, first: 10) {
            pageInfo { globalCount hasNextPage }
            edges { node { id } }
          }
        }
      `,
      variables: { id: entity.internal_id, relationshipType: RELATION_VARIANT_OF, side: 'from', otherType: ENTITY_TYPE_MALWARE },
    });
    expect(page?.stixDomainObjectChangeTypePreviewRelations).toEqual({
      pageInfo: { globalCount: 1, hasNextPage: false },
      edges: [{ node: { id: relation.internal_id } }],
    });
    // Same-type merges keep today's merge screen
    const sameType = await queryAsAdmin({
      query: gql`query MergePreview($survivorId: String!, $sourceId: String!) { stixDomainObjectsMergePreview(survivorId: $survivorId, sourceId: $sourceId) { targetType } }`,
      variables: { survivorId: entity.internal_id, sourceId: ends.otherMalware.internal_id },
    });
    expect(sameType.errors?.[0]?.message).toBe('A merge preview is only for entities of different types');
  });

  it('lists the types an entity can be changed into: the other types of its group only', async () => {
    const targets = async (entityType: string) => {
      const { data } = await queryAsAdminWithSuccess({
        query: gql`query ChangeTypeTargets($entityType: String!) { stixDomainObjectChangeTypeTargets(entityType: $entityType) }`,
        variables: { entityType },
      });
      return data?.stixDomainObjectChangeTypeTargets;
    };
    expect(await targets(ENTITY_TYPE_MALWARE)).toEqual([ENTITY_TYPE_TOOL]);
    expect(await targets(ENTITY_TYPE_INTRUSION_SET)).toEqual([ENTITY_TYPE_THREAT_ACTOR_GROUP, ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL]);
    expect(await targets(ENTITY_TYPE_CONTAINER_REPORT)).toEqual([]);
  });
});
