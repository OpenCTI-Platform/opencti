import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { createEntity, createRelation, deleteElementById, storeLoadByIdWithRefs } from '../../../src/database/middleware';
import { fullEntitiesList, fullRelationsList, internalLoadById } from '../../../src/database/middleware-loader';
import { mergeAcrossTypes } from '../../../src/database/change-type';
import { previewMerge, PreviewRelationAction, PreviewFieldStatus, type TypeChangePreview } from '../../../src/database/change-type-preview';
import { stixObjectMerge } from '../../../src/domain/stix';
import { generateMergeMessage } from '../../../src/database/data-changes';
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
import { relationKey } from '../../../src/database/change-type';
import type { BasicStoreEntity, BasicStoreRelation } from '../../../src/types/store';

type End = 'country' | 'campaign' | 'attackPattern' | 'vulnerability' | 'courseOfAction' | 'otherMalware' | 'otherGroup';
interface RelationSpec { type: string; side: 'from' | 'to'; end: End; dated?: boolean }

const suffix = Date.now();
const DATES = { start_time: '2021-01-01T00:00:00.000Z', stop_time: '2022-01-01T00:00:00.000Z' };

// Relations each type can have: kept, changed or related-to depending on the survivor's type
const RELATIONS: Record<string, RelationSpec[]> = {
  [ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL]: [
    { type: RELATION_TARGETS, side: 'from', end: 'country', dated: true },
    { type: RELATION_RESIDES_IN, side: 'from', end: 'country' },
    { type: RELATION_CITIZEN_OF, side: 'from', end: 'country' },
    { type: RELATION_EMPLOYED_BY, side: 'from', end: 'otherGroup' },
    { type: RELATION_PARTICIPATES_IN, side: 'from', end: 'campaign' },
  ],
  [ENTITY_TYPE_THREAT_ACTOR_GROUP]: [
    { type: RELATION_LOCATED_AT, side: 'from', end: 'country' },
    { type: RELATION_PARTICIPATES_IN, side: 'from', end: 'campaign' },
    { type: RELATION_PART_OF, side: 'from', end: 'otherGroup' },
  ],
  [ENTITY_TYPE_INTRUSION_SET]: [
    { type: RELATION_ORIGINATES_FROM, side: 'from', end: 'country' },
    { type: RELATION_ATTRIBUTED_TO, side: 'from', end: 'otherGroup' },
  ],
  [ENTITY_TYPE_MALWARE]: [
    // Becomes "targets" with the same dates as the survivor's: combined, dated
    { type: RELATION_EXPLOITS, side: 'from', end: 'vulnerability', dated: true },
    { type: RELATION_DELIVERS, side: 'to', end: 'attackPattern' },
    { type: RELATION_REMEDIATES, side: 'to', end: 'courseOfAction' },
    { type: RELATION_VARIANT_OF, side: 'from', end: 'otherMalware' },
  ],
  [ENTITY_TYPE_TOOL]: [
    { type: RELATION_DELIVERS, side: 'from', end: 'otherMalware' },
  ],
};
// Relations of both entities: identical once merged, one undated and one dated, so both are combined
const SHARED: RelationSpec[] = [
  { type: RELATION_USES, side: 'from', end: 'attackPattern' },
  { type: RELATION_TARGETS, side: 'from', end: 'vulnerability', dated: true },
];
const INPUTS: Record<string, Record<string, unknown>> = {
  [ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL]: { date_of_birth: '1980-01-01T00:00:00.000Z', first_seen: '2020-01-01T00:00:00.000Z' },
  [ENTITY_TYPE_THREAT_ACTOR_GROUP]: { threat_actor_types: ['crime-syndicate'], sophistication: 'expert' },
  [ENTITY_TYPE_INTRUSION_SET]: { goals: ['espionage'], resource_level: 'government' },
  [ENTITY_TYPE_MALWARE]: { malware_types: ['trojan'], is_family: true },
  [ENTITY_TYPE_TOOL]: { tool_types: ['remote-access'], tool_version: '2.0' },
};
const PAIRS: Array<{ sourceType: string; targetType: string }> = [
  { sourceType: ENTITY_TYPE_MALWARE, targetType: ENTITY_TYPE_TOOL },
  { sourceType: ENTITY_TYPE_TOOL, targetType: ENTITY_TYPE_MALWARE },
  { sourceType: ENTITY_TYPE_INTRUSION_SET, targetType: ENTITY_TYPE_THREAT_ACTOR_GROUP },
  { sourceType: ENTITY_TYPE_INTRUSION_SET, targetType: ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL },
  { sourceType: ENTITY_TYPE_THREAT_ACTOR_GROUP, targetType: ENTITY_TYPE_INTRUSION_SET },
  { sourceType: ENTITY_TYPE_THREAT_ACTOR_GROUP, targetType: ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL },
  { sourceType: ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL, targetType: ENTITY_TYPE_INTRUSION_SET },
  { sourceType: ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL, targetType: ENTITY_TYPE_THREAT_ACTOR_GROUP },
];

const createdIds: string[] = [];
const track = <T extends { internal_id: string }>(element: T) => {
  createdIds.push(element.internal_id);
  return element;
};
const ends: Record<End, BasicStoreEntity> = {} as Record<End, BasicStoreEntity>;
const create = async (type: string, input: Record<string, unknown>) => track(await createEntity(testContext, ADMIN_USER, input, type) as BasicStoreEntity);

const createRelations = async (entity: BasicStoreEntity, specs: RelationSpec[]) => {
  for (const spec of specs) {
    const other = ends[spec.end];
    const [fromId, toId] = spec.side === 'from' ? [entity.internal_id, other.internal_id] : [other.internal_id, entity.internal_id];
    await createRelation(testContext, ADMIN_USER, { fromId, toId, relationship_type: spec.type, ...(spec.dated ? DATES : {}) });
  }
};

const relationsOf = (id: string) => fullRelationsList<BasicStoreRelation>(testContext, ADMIN_USER, ABSTRACT_STIX_CORE_RELATIONSHIP, { fromOrToId: id });
const countTypes = (relations: BasicStoreRelation[]) => {
  const counts: Record<string, number> = {};
  relations.forEach((r) => {
    counts[r.relationship_type] = (counts[r.relationship_type] ?? 0) + 1;
  });
  return counts;
};
// What the survivor gets from the absorbed entity, as the preview says
const movingTypes = (preview: TypeChangePreview) => {
  const counts: Record<string, number> = {};
  preview.relationGroups.filter((g) => g.action !== PreviewRelationAction.Removed).forEach((group) => {
    const type = group.action === PreviewRelationAction.Kept ? group.relationshipType : group.newRelationshipType as string;
    counts[type] = (counts[type] ?? 0) + group.count - group.combined;
  });
  return counts;
};
const notesAbout = async (id: string) => fullEntitiesList<BasicStoreEntity>(testContext, ADMIN_USER, [ENTITY_TYPE_CONTAINER_NOTE], {
  filters: { mode: 'and', filters: [{ key: ['objects'], values: [id] }], filterGroups: [] },
} as any);

describe('Merge of entities of different types', () => {
  beforeAll(async () => {
    ends.country = await create(ENTITY_TYPE_LOCATION_COUNTRY, { name: `CTM country ${suffix}` });
    ends.campaign = await create(ENTITY_TYPE_CAMPAIGN, { name: `CTM campaign ${suffix}` });
    ends.attackPattern = await create(ENTITY_TYPE_ATTACK_PATTERN, { name: `CTM attack pattern ${suffix}` });
    ends.vulnerability = await create(ENTITY_TYPE_VULNERABILITY, { name: `CTM-${suffix}` });
    ends.courseOfAction = await create(ENTITY_TYPE_COURSE_OF_ACTION, { name: `CTM course of action ${suffix}` });
    ends.otherMalware = await create(ENTITY_TYPE_MALWARE, { name: `CTM other malware ${suffix}` });
    ends.otherGroup = await create(ENTITY_TYPE_THREAT_ACTOR_GROUP, { name: `CTM other group ${suffix}` });
  });

  afterAll(async () => {
    for (const id of createdIds.reverse()) {
      await deleteElementById(testContext, ADMIN_USER, id, ABSTRACT_STIX_CORE_OBJECT, { forceDelete: true }).catch(() => {});
    }
  });

  it.each(PAIRS)('merges a $sourceType into a $targetType as the preview says', async ({ sourceType, targetType }) => {
    const survivor = await create(targetType, { name: `CTM survivor ${sourceType} into ${targetType} ${suffix}`, ...INPUTS[targetType] });
    const source = await create(sourceType, { name: `CTM absorbed ${sourceType} into ${targetType} ${suffix}`, ...INPUTS[sourceType] });
    await createRelations(survivor, SHARED);
    await createRelations(source, [...SHARED, ...RELATIONS[sourceType]]);
    // Between the two: removed
    await createRelation(testContext, ADMIN_USER, { fromId: source.internal_id, toId: survivor.internal_id, relationship_type: RELATION_RELATED_TO });
    const report = await create(ENTITY_TYPE_CONTAINER_REPORT, {
      name: `CTM report ${sourceType} into ${targetType} ${suffix}`, published: '2024-01-01T00:00:00.000Z', objects: [source.internal_id],
    });
    const preview = await previewMerge(testContext, ADMIN_USER, survivor.internal_id, source.internal_id);
    const before = countTypes((await relationsOf(survivor.internal_id)).filter((r) => r.fromId !== source.internal_id && r.toId !== source.internal_id));
    const absorbed = await storeLoadByIdWithRefs<any>(testContext, ADMIN_USER, source.internal_id);

    // Through the merge API, as the merge task and the synchronization do
    await stixObjectMerge(testContext, ADMIN_USER, survivor.internal_id, [source.internal_id]);

    expect(await internalLoadById(testContext, ADMIN_USER, source.internal_id)).toBeUndefined();
    const merged = await storeLoadByIdWithRefs<any>(testContext, ADMIN_USER, survivor.internal_id);
    expect(merged.entity_type).toBe(targetType);
    // Relations: the survivor's, plus the absorbed entity's as previewed, combined when identical, none to itself
    const after = await relationsOf(survivor.internal_id);
    const expected = { ...before };
    Object.entries(movingTypes(preview)).forEach(([type, count]) => {
      expected[type] = (expected[type] ?? 0) + count;
    });
    expect(countTypes(after)).toEqual(expected);
    expect(after.filter((r) => r.fromId === r.toId)).toEqual([]);
    const keys = after.map((r) => `${r.relationship_type}|${relationKey(r.fromId, r.toId, r.start_time, r.stop_time)}`);
    expect(new Set(keys).size).toBe(keys.length);
    // The absorbed entity's ids: its standard id with the STIX ids, its alias ids for the redirect of later imports
    expect(merged.x_opencti_stix_ids).toContain(absorbed.standard_id);
    expect(merged.i_redirect_ids).toEqual(expect.arrayContaining(absorbed.i_aliases_ids ?? []));
    // Today's merge rules: the absorbed name becomes an alias, the report contains the survivor
    const aliases = merged.aliases ?? merged.x_opencti_aliases ?? [];
    expect(aliases).toContain(source.name);
    const reloadedReport = await storeLoadByIdWithRefs<any>(testContext, ADMIN_USER, report.internal_id);
    expect(reloadedReport.objects.map((o: { internal_id: string }) => o.internal_id)).toContain(survivor.internal_id);
    // The values the survivor's type has no field for are in a note
    const noteFields = preview.fields.filter((f) => f.status === PreviewFieldStatus.Note);
    const notes = (await notesAbout(survivor.internal_id)).filter((n: any) => n.attribute_abstract === `Values from absorbed ${sourceType} ${source.name}`);
    expect(notes.length).toBe(noteFields.length > 0 ? 1 : 0);
    notes.forEach((note) => track(note));
  });

  it('keeps a same-type merge as it is', async () => {
    const first = await create(ENTITY_TYPE_MALWARE, { name: `CTM same type 1 ${suffix}` });
    const second = await create(ENTITY_TYPE_MALWARE, { name: `CTM same type 2 ${suffix}` });
    expect(await mergeAcrossTypes(testContext, ADMIN_USER, first.internal_id, [second.internal_id])).toBeUndefined();
  });

  it('refuses more than two entities, and types from different groups', async () => {
    const tool = await create(ENTITY_TYPE_TOOL, { name: `CTM refused tool ${suffix}` });
    const malware = await create(ENTITY_TYPE_MALWARE, { name: `CTM refused malware ${suffix}` });
    const otherMalware = await create(ENTITY_TYPE_MALWARE, { name: `CTM refused malware 2 ${suffix}` });
    const intrusionSet = await create(ENTITY_TYPE_INTRUSION_SET, { name: `CTM refused intrusion set ${suffix}` });
    await expect(stixObjectMerge(testContext, ADMIN_USER, tool.internal_id, [malware.internal_id, otherMalware.internal_id]))
      .rejects.toThrowError('Only two entities can be merged when their types differ');
    await expect(stixObjectMerge(testContext, ADMIN_USER, tool.internal_id, [intrusionSet.internal_id]))
      .rejects.toThrowError('Types from different groups can\'t be merged');
    // Nothing changed
    expect((await internalLoadById<BasicStoreEntity>(testContext, ADMIN_USER, malware.internal_id)).entity_type).toBe(ENTITY_TYPE_MALWARE);
  });

  it('creates the note once when the merge is replayed with its note already there', async () => {
    const tool = await create(ENTITY_TYPE_TOOL, { name: `CTM replayed tool ${suffix}` });
    const malware = await create(ENTITY_TYPE_MALWARE, { name: `CTM replayed malware ${suffix}`, malware_types: ['trojan'] });
    // The note comes first through the stream of the platform where the merge was made
    const abstract = `Values from absorbed ${ENTITY_TYPE_MALWARE} ${malware.name}`;
    await create(ENTITY_TYPE_CONTAINER_NOTE, { attribute_abstract: abstract, content: 'From the stream', objects: [malware.internal_id] });

    await stixObjectMerge(testContext, ADMIN_USER, tool.standard_id, [malware.standard_id]);

    const notes = (await notesAbout(tool.internal_id)).filter((n: any) => n.attribute_abstract === abstract);
    expect(notes.map((n: any) => n.content)).toEqual(['From the stream']);
  });

  it('names the absorbed entity with its type in the merge message', () => {
    const tool = { entity_type: ENTITY_TYPE_TOOL, name: 'Mimikatz' };
    expect(generateMergeMessage(tool, [{ entity_type: ENTITY_TYPE_MALWARE, name: 'Mimikatz (malware)' }]))
      .toBe('merges Malware `Mimikatz (malware)` in Tool `Mimikatz`');
    expect(generateMergeMessage(tool, [{ entity_type: ENTITY_TYPE_TOOL, name: 'Other' }])).toBe('merges Tool `Other` in `Mimikatz`');
  });
});
