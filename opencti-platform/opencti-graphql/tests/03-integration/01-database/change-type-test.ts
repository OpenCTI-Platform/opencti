import { afterAll, beforeAll, describe, expect, it, onTestFinished } from 'vitest';
import gql from 'graphql-tag';
import { ADMIN_USER, getAuthUser, getUserIdByEmail, PLATFORM_ORGANIZATION, TEST_ORGANIZATION, testContext, USER_EDITOR } from '../../utils/testQuery';
import { queryAsAdmin, queryAsAdminWithSuccess } from '../../utils/testQueryHelper';
import conf from '../../../src/config/conf';
import { lockResources } from '../../../src/lock/master-lock';
import { createEntity, createRelation, deleteElementById, storeLoadByIdWithRefs } from '../../../src/database/middleware';
import { fullEntitiesList, fullRelationsList, internalLoadById } from '../../../src/database/middleware-loader';
import { buildChangeTypeEvent, changeEntityType } from '../../../src/database/change-type';
import { elIndex, elRawDelete, elRawGet } from '../../../src/database/engine';
import { getClientBase, redisGetChangeTypePendingEvent, redisSetChangeTypePendingEvent } from '../../../src/database/redis';
import { LIVE_STREAM_NAME } from '../../../src/database/stream/stream-utils';
import { ACTION_TYPE_CHANGE_TYPE, createListTask } from '../../../src/domain/backgroundTask-common';
import { createQueryTask } from '../../../src/domain/backgroundTask';
import { BackgroundTaskScope, FilterMode } from '../../../src/generated/graphql';
import { stixObjectMerge } from '../../../src/domain/stix';
import { STIX_EXT_OCTI } from '../../../src/types/stix-2-1-extensions';
import { resolveRelationConversion } from '../../../src/database/type-conversion';
import { checkStixCoreRelationshipMapping } from '../../../src/database/stix';
import { generateAliasesIdsForInstance, generateStandardId, MARKING_TLP_RED } from '../../../src/schema/identifier';
import { ABSTRACT_STIX_CORE_OBJECT, ABSTRACT_STIX_CORE_RELATIONSHIP, buildRefRelationKey } from '../../../src/schema/general';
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
  RELATION_MITIGATES,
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
import { RELATION_OBJECT } from '../../../src/schema/stixRefRelationship';
import { deleteTask, findById as findTaskById } from '../../../src/domain/backgroundTask';
import { fileToReadStream, loadFile, uploadToStorage } from '../../../src/database/file-storage';
import { allFilesForPaths } from '../../../src/modules/internal/document/document-domain';
import { stixCoreObjectImportPush } from '../../../src/domain/stixCoreObject';
import { ENTITY_HASHED_OBSERVABLE_STIX_FILE } from '../../../src/schema/stixCyberObservable';
import { taskHandlerGenerator } from '../../../src/manager/taskManager';
import type { BasicStoreEntity, BasicStoreRelation } from '../../../src/types/store';

type End = 'country' | 'campaign' | 'attackPattern' | 'vulnerability' | 'courseOfAction' | 'otherMalware' | 'otherGroup';
// A relation of the changed entity: "from" when the entity is the source
interface RelationSpec { type: string; side: 'from' | 'to'; end: End; dated?: boolean }

const suffix = Date.now();
const SOURCES: Record<string, { input: Record<string, unknown>; relations: RelationSpec[] }> = {
  [ENTITY_TYPE_INTRUSION_SET]: {
    input: { goals: ['espionage'], resource_level: 'government', first_seen: '2020-01-01T00:00:00.000Z' },
    relations: [
      { type: RELATION_USES, side: 'from', end: 'attackPattern' },
      { type: RELATION_TARGETS, side: 'from', end: 'country', dated: true },
      { type: RELATION_ORIGINATES_FROM, side: 'from', end: 'country' },
      { type: RELATION_ATTRIBUTED_TO, side: 'from', end: 'otherGroup' },
    ],
  },
  [ENTITY_TYPE_THREAT_ACTOR_GROUP]: {
    input: { threat_actor_types: ['crime-syndicate'], sophistication: 'expert', first_seen: '2020-01-01T00:00:00.000Z' },
    relations: [
      { type: RELATION_USES, side: 'from', end: 'attackPattern' },
      { type: RELATION_TARGETS, side: 'from', end: 'country' },
      { type: RELATION_LOCATED_AT, side: 'from', end: 'country' },
      { type: RELATION_PARTICIPATES_IN, side: 'from', end: 'campaign' },
      { type: RELATION_PART_OF, side: 'from', end: 'otherGroup' },
    ],
  },
  [ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL]: {
    input: { date_of_birth: '1980-01-01T00:00:00.000Z', first_seen: '2020-01-01T00:00:00.000Z' },
    relations: [
      { type: RELATION_USES, side: 'from', end: 'attackPattern' },
      { type: RELATION_TARGETS, side: 'from', end: 'country' },
      // Both become the same relation for an Intrusion Set (originates from), and are combined into one
      { type: RELATION_RESIDES_IN, side: 'from', end: 'country' },
      { type: RELATION_CITIZEN_OF, side: 'from', end: 'country' },
      { type: RELATION_EMPLOYED_BY, side: 'from', end: 'otherGroup' },
      { type: RELATION_PARTICIPATES_IN, side: 'from', end: 'campaign' },
    ],
  },
  [ENTITY_TYPE_MALWARE]: {
    input: { malware_types: ['trojan'], is_family: true, first_seen: '2020-01-01T00:00:00.000Z' },
    relations: [
      { type: RELATION_USES, side: 'from', end: 'attackPattern' },
      { type: RELATION_EXPLOITS, side: 'from', end: 'vulnerability', dated: true },
      { type: RELATION_DELIVERS, side: 'to', end: 'attackPattern' },
      { type: RELATION_REMEDIATES, side: 'to', end: 'courseOfAction' },
      { type: RELATION_VARIANT_OF, side: 'from', end: 'otherMalware' },
    ],
  },
  [ENTITY_TYPE_TOOL]: {
    input: { tool_types: ['remote-access'], tool_version: '1.0' },
    relations: [
      { type: RELATION_USES, side: 'from', end: 'attackPattern' },
      { type: RELATION_DELIVERS, side: 'from', end: 'otherMalware' },
      { type: RELATION_TARGETS, side: 'from', end: 'vulnerability' },
      { type: RELATION_MITIGATES, side: 'to', end: 'courseOfAction' },
    ],
  },
};

const PAIRS: Array<[string, string]> = [
  [ENTITY_TYPE_INTRUSION_SET, ENTITY_TYPE_THREAT_ACTOR_GROUP],
  [ENTITY_TYPE_INTRUSION_SET, ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL],
  [ENTITY_TYPE_THREAT_ACTOR_GROUP, ENTITY_TYPE_INTRUSION_SET],
  [ENTITY_TYPE_THREAT_ACTOR_GROUP, ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL],
  [ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL, ENTITY_TYPE_INTRUSION_SET],
  [ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL, ENTITY_TYPE_THREAT_ACTOR_GROUP],
  [ENTITY_TYPE_MALWARE, ENTITY_TYPE_TOOL],
  [ENTITY_TYPE_TOOL, ENTITY_TYPE_MALWARE],
];

const createdIds: Array<{ id: string; type: string }> = [];
const track = <T extends { internal_id: string; entity_type: string }>(element: T) => {
  createdIds.push({ id: element.internal_id, type: element.entity_type });
  return element;
};

const ends: Record<End, BasicStoreEntity> = {} as Record<End, BasicStoreEntity>;

describe('RFC-OCTI-0013/TST-002 Change of type in place', () => {
  beforeAll(async () => {
    const create = async (type: string, input: Record<string, unknown>) => track(await createEntity(testContext, ADMIN_USER, input, type) as BasicStoreEntity);
    ends.country = await create(ENTITY_TYPE_LOCATION_COUNTRY, { name: `CT country ${suffix}` });
    ends.campaign = await create(ENTITY_TYPE_CAMPAIGN, { name: `CT campaign ${suffix}` });
    ends.attackPattern = await create(ENTITY_TYPE_ATTACK_PATTERN, { name: `CT attack pattern ${suffix}` });
    ends.vulnerability = await create(ENTITY_TYPE_VULNERABILITY, { name: `CT-${suffix}` });
    ends.courseOfAction = await create(ENTITY_TYPE_COURSE_OF_ACTION, { name: `CT course of action ${suffix}` });
    ends.otherMalware = await create(ENTITY_TYPE_MALWARE, { name: `CT other malware ${suffix}` });
    ends.otherGroup = await create(ENTITY_TYPE_THREAT_ACTOR_GROUP, { name: `CT other group ${suffix}` });
  });

  afterAll(async () => {
    // Entities changed type during the tests: deleted by their abstract type
    for (const { id } of createdIds.reverse()) {
      await deleteElementById(testContext, ADMIN_USER, id, ABSTRACT_STIX_CORE_OBJECT, { forceDelete: true }).catch(() => {});
    }
  });

  it.each(PAIRS)('changes %s into %s', async (sourceType, targetType) => {
    const { input, relations: specs } = SOURCES[sourceType];
    const name = `CT ${sourceType} to ${targetType} ${suffix}`;
    const alias = `CT alias ${sourceType} to ${targetType} ${suffix}`;
    const entity = track(await createEntity(testContext, ADMIN_USER, { name, aliases: [alias], ...input }, sourceType) as BasicStoreEntity);
    const report = track(await createEntity(testContext, ADMIN_USER, {
      name: `CT report ${sourceType} to ${targetType} ${suffix}`, published: '2024-01-01T00:00:00.000Z', objects: [entity.internal_id],
    }, ENTITY_TYPE_CONTAINER_REPORT) as BasicStoreEntity);
    const originals: BasicStoreRelation[] = [];
    for (const spec of specs) {
      const other = ends[spec.end];
      const dates = spec.dated ? { start_time: '2021-01-01T00:00:00.000Z', stop_time: '2022-01-01T00:00:00.000Z' } : {};
      const relationInput = spec.side === 'from'
        ? { fromId: entity.internal_id, toId: other.internal_id, relationship_type: spec.type, ...dates }
        : { fromId: other.internal_id, toId: entity.internal_id, relationship_type: spec.type, ...dates };
      originals.push(await createRelation(testContext, ADMIN_USER, relationInput) as BasicStoreRelation);
    }

    const result = await changeEntityType(testContext, ADMIN_USER, entity.internal_id, { fromType: sourceType, toType: targetType });

    // The entity: same internal_id, new type and ids, old ids kept
    const changed = await storeLoadByIdWithRefs<any>(testContext, ADMIN_USER, entity.internal_id);
    expect(changed.entity_type).toBe(targetType);
    expect(changed.standard_id).toBe(generateStandardId(targetType, { ...entity, entity_type: targetType }));
    expect(changed.x_opencti_stix_ids).toContain(entity.standard_id);
    expect(changed.i_aliases_ids).toEqual(generateAliasesIdsForInstance({ ...entity, entity_type: targetType }));
    expect(changed.i_redirect_ids).toEqual(expect.arrayContaining(entity.i_aliases_ids ?? []));
    expect(changed.name).toBe(name);
    expect(changed.aliases).toEqual([alias]);

    // Fields the new type doesn't have are removed and kept in a note, with the entity's markings and author
    const dropped = Object.keys(input).filter((key) => changed[key] === undefined);
    const notes = await fullEntitiesList<any>(testContext, ADMIN_USER, [ENTITY_TYPE_CONTAINER_NOTE], {
      filters: { mode: 'and', filters: [{ key: [buildRefRelationKey(RELATION_OBJECT)], values: [entity.internal_id] }], filterGroups: [] },
    } as any);
    notes.forEach((note) => track(note));
    if (dropped.length > 0) {
      expect(result.noteIds).toHaveLength(1);
      expect(notes.map((n) => n.internal_id)).toContain(result.noteIds[0]);
      const note = notes.find((n) => n.internal_id === result.noteIds[0]);
      expect(note.attribute_abstract).toBe(`Values from ${sourceType} ${name}`);
    } else {
      expect(result.noteIds).toEqual([]);
      expect(notes.length).toBe(0);
    }

    // Relations: same internal_id, converted when the new type doesn't allow them, combined when identical
    const after = await fullRelationsList<BasicStoreRelation>(testContext, ADMIN_USER, ABSTRACT_STIX_CORE_RELATIONSHIP, { fromOrToId: entity.internal_id });
    after.forEach((relation) => {
      expect(checkStixCoreRelationshipMapping(relation.fromType, relation.toType, relation.relationship_type)).toBe(true);
      expect(relation.fromId === entity.internal_id ? relation.fromType : relation.toType).toBe(targetType);
    });
    let combined = 0;
    for (const original of originals) {
      const side = original.fromId === entity.internal_id ? 'from' : 'to';
      const expected = resolveRelationConversion({
        relationshipType: original.relationship_type, fromType: original.fromType, toType: original.toType, convertedSide: side, targetType,
      });
      const relation = after.find((r) => r.internal_id === original.internal_id);
      if (relation) {
        expect(relation.relationship_type).toBe(expected.relationshipType);
        expect(relation.fromId).toBe(original.fromId);
        expect(relation.toId).toBe(original.toId);
        if (expected.relationshipType !== original.relationship_type) {
          expect(relation.x_opencti_stix_ids).toContain(original.standard_id);
          // The other end's denormalized ids follow the new relationship type
          const otherId = side === 'from' ? original.toId : original.fromId;
          const other = await internalLoadById<any>(testContext, ADMIN_USER, otherId);
          expect(other[`rel_${expected.relationshipType}.internal_id`]).toContain(entity.internal_id);
        }
      } else {
        combined += 1;
        const survivor = after.find((r) => r.relationship_type === expected.relationshipType && r.fromId === original.fromId && r.toId === original.toId);
        expect(survivor).toBeDefined();
      }
    }
    expect(result.relationsCombined).toBe(combined);
    expect(after.length).toBe(originals.length - combined);

    // The report still contains the entity
    const reloadedReport = await storeLoadByIdWithRefs<any>(testContext, ADMIN_USER, report.internal_id);
    expect(reloadedReport.objects.map((o: any) => o.internal_id)).toContain(entity.internal_id);

    // Replay: nothing left to do, no second note
    const replay = await changeEntityType(testContext, ADMIN_USER, entity.internal_id, { fromType: sourceType, toType: targetType });
    expect(replay.noteIds).toEqual([]);
    expect(replay.relationsConverted).toBe(0);
    expect(replay.relationsCombined).toBe(0);
  });

  const reportOf = async (name: string, objectIds: string[]) => {
    return track(await createEntity(testContext, ADMIN_USER, { name, published: '2024-01-01T00:00:00.000Z', objects: objectIds }, ENTITY_TYPE_CONTAINER_REPORT) as BasicStoreEntity);
  };
  const reportObjectIds = async (report: BasicStoreEntity) => {
    const reloaded = await storeLoadByIdWithRefs<any>(testContext, ADMIN_USER, report.internal_id);
    return (reloaded.objects ?? []).map((o: any) => o.internal_id);
  };

  it('combines an individual residing in and citizen of a country into one intrusion set relation', async () => {
    const entity = track(await createEntity(testContext, ADMIN_USER, { name: `CT combined ${suffix}` }, ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL) as BasicStoreEntity);
    const residesIn = await createRelation(testContext, ADMIN_USER, { fromId: entity.internal_id, toId: ends.country.internal_id, relationship_type: RELATION_RESIDES_IN });
    const citizenOf = await createRelation(testContext, ADMIN_USER, { fromId: entity.internal_id, toId: ends.country.internal_id, relationship_type: RELATION_CITIZEN_OF });
    const report = await reportOf(`CT combined report ${suffix}`, [residesIn.internal_id, citizenOf.internal_id]);
    const result = await changeEntityType(testContext, ADMIN_USER, entity.internal_id, { fromType: ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL, toType: ENTITY_TYPE_INTRUSION_SET });
    expect(result.relationsConverted).toBe(1);
    expect(result.relationsCombined).toBe(1);
    const after = await fullRelationsList<BasicStoreRelation>(testContext, ADMIN_USER, ABSTRACT_STIX_CORE_RELATIONSHIP, { fromOrToId: entity.internal_id });
    expect(after.map((r) => r.relationship_type)).toEqual([RELATION_ORIGINATES_FROM]);
    // The combined relation keeps the ids of both, and the report still contains it
    const [survivor] = after;
    expect([survivor.standard_id, ...(survivor.x_opencti_stix_ids ?? [])]).toEqual(expect.arrayContaining([residesIn.standard_id, citizenOf.standard_id]));
    expect(await reportObjectIds(report)).toContain(survivor.internal_id);
    const country = await internalLoadById<any>(testContext, ADMIN_USER, ends.country.internal_id);
    expect(country[`rel_${RELATION_ORIGINATES_FROM}.internal_id`]).toContain(entity.internal_id);
    expect(country[`rel_${RELATION_RESIDES_IN}.internal_id`] ?? []).not.toContain(entity.internal_id);
    expect(country[`rel_${RELATION_CITIZEN_OF}.internal_id`] ?? []).not.toContain(entity.internal_id);
  });

  it('combines a converted relation with an identical one it already had, and keeps converted relations in reports', async () => {
    const malware = track(await createEntity(testContext, ADMIN_USER, { name: `CT kept duplicate ${suffix}`, is_family: true }, ENTITY_TYPE_MALWARE) as BasicStoreEntity);
    const other = track(await createEntity(testContext, ADMIN_USER, { name: `CT kept duplicate other ${suffix}`, is_family: true }, ENTITY_TYPE_MALWARE) as BasicStoreEntity);
    // related-to is kept for a Tool, with a standard id computed from the Malware; variant-of becomes related-to
    const relatedTo = await createRelation(testContext, ADMIN_USER, { fromId: malware.internal_id, toId: other.internal_id, relationship_type: RELATION_RELATED_TO });
    const variantOf = await createRelation(testContext, ADMIN_USER, { fromId: malware.internal_id, toId: other.internal_id, relationship_type: RELATION_VARIANT_OF });
    const exploits = await createRelation(testContext, ADMIN_USER, { fromId: malware.internal_id, toId: ends.vulnerability.internal_id, relationship_type: RELATION_EXPLOITS });
    const report = await reportOf(`CT kept duplicate report ${suffix}`, [variantOf.internal_id, exploits.internal_id]);
    const result = await changeEntityType(testContext, ADMIN_USER, malware.internal_id, { fromType: ENTITY_TYPE_MALWARE, toType: ENTITY_TYPE_TOOL });
    // "Is family" goes to a note, deleted with the rest
    result.noteIds.forEach((id) => track({ internal_id: id, entity_type: ENTITY_TYPE_CONTAINER_NOTE }));
    expect(result.relationsCombined).toBe(1);
    const after = await fullRelationsList<BasicStoreRelation>(testContext, ADMIN_USER, ABSTRACT_STIX_CORE_RELATIONSHIP, { fromOrToId: malware.internal_id });
    expect(after.map((r) => r.internal_id).sort()).toEqual([relatedTo.internal_id, exploits.internal_id].sort());
    const survivor = after.find((r) => r.internal_id === relatedTo.internal_id) as BasicStoreRelation;
    expect(survivor.x_opencti_stix_ids).toContain(variantOf.standard_id);
    // The report contains the survivor instead of the combined relation, and still finds the converted one
    const objectIds = await reportObjectIds(report);
    expect(objectIds).toEqual(expect.arrayContaining([relatedTo.internal_id, exploits.internal_id]));
    expect(objectIds).not.toContain(variantOf.internal_id);
  });

  it('moves the files and keeps the markings and organizations of the values copied into the note, for a user without these markings', async () => {
    const editor = await getAuthUser(await getUserIdByEmail(USER_EDITOR.email));
    const redMarking = await internalLoadById<any>(testContext, ADMIN_USER, MARKING_TLP_RED);
    const sample = track(await createEntity(testContext, ADMIN_USER, {
      name: `ct-sample-${suffix}.exe`, hashes: { MD5: `${suffix}`.padStart(32, '0') }, objectMarking: [redMarking.internal_id], objectOrganization: [TEST_ORGANIZATION.id],
    }, ENTITY_HASHED_OBSERVABLE_STIX_FILE) as BasicStoreEntity);
    const malware = track(await createEntity(testContext, ADMIN_USER, {
      name: `CT files ${suffix}`, is_family: true, samples: [sample.internal_id], objectOrganization: [TEST_ORGANIZATION.id],
    }, ENTITY_TYPE_MALWARE) as BasicStoreEntity);
    const file = fileToReadStream('./tests/data/', 'file-storage-helper-test.txt', `ct-${suffix}.txt`, 'text/plain');
    await stixCoreObjectImportPush(testContext, ADMIN_USER, malware.internal_id, file, { noTriggerImport: true });
    // Exports aren't listed on the entity: they move too
    const exportFile = fileToReadStream('./tests/data/', 'file-storage-helper-test.txt', `ct-export-${suffix}.txt`, 'text/plain');
    await uploadToStorage(testContext, ADMIN_USER, `export/${ENTITY_TYPE_MALWARE}/${malware.internal_id}`, exportFile, {});
    // The user can't see the sample marked TLP:RED: the platform creates the note
    const result = await changeEntityType(testContext, editor, malware.internal_id, { fromType: ENTITY_TYPE_MALWARE, toType: ENTITY_TYPE_TOOL });
    // Files follow the type in their path
    const tool = await internalLoadById<any>(testContext, ADMIN_USER, malware.internal_id);
    const fileId = `import/${ENTITY_TYPE_TOOL}/${malware.internal_id}/ct-${suffix}.txt`;
    expect(tool.x_opencti_files.map((f: any) => f.id)).toEqual([fileId]);
    expect(await loadFile(testContext, ADMIN_USER, fileId)).toBeDefined();
    const exportFiles = await allFilesForPaths(testContext, ADMIN_USER, [`export/${ENTITY_TYPE_TOOL}/${malware.internal_id}`]);
    expect(exportFiles.map((f) => f.name)).toEqual([`ct-export-${suffix}.txt`]);
    expect(await allFilesForPaths(testContext, ADMIN_USER, [`export/${ENTITY_TYPE_MALWARE}/${malware.internal_id}`])).toEqual([]);
    // The note lists the sample (by its hash, its representative value), so it gets the sample's marking on top of the entity's
    const note = await storeLoadByIdWithRefs<any>(testContext, ADMIN_USER, result.noteIds[0]);
    track(note);
    expect(note.content).toContain(`${suffix}`.padStart(32, '0'));
    expect(note.objectMarking.map((m: any) => m.internal_id)).toContain(redMarking.internal_id);
    // And the entity's organizations, so that its users keep seeing the values
    expect(note.objectOrganization.map((o: any) => o.standard_id)).toEqual([TEST_ORGANIZATION.id]);
  });

  it('puts the values of an object not shared with the entity\'s organizations into a note restricted to their intersection', async () => {
    const restrictedSample = track(await createEntity(testContext, ADMIN_USER, {
      name: `ct-restricted-sample-${suffix}.exe`, hashes: { MD5: `${suffix}1`.padStart(32, '0') }, objectOrganization: [PLATFORM_ORGANIZATION.id],
    }, ENTITY_HASHED_OBSERVABLE_STIX_FILE) as BasicStoreEntity);
    const sharedSample = track(await createEntity(testContext, ADMIN_USER, {
      name: `ct-shared-sample-${suffix}.exe`, hashes: { MD5: `${suffix}2`.padStart(32, '0') }, objectOrganization: [TEST_ORGANIZATION.id],
    }, ENTITY_HASHED_OBSERVABLE_STIX_FILE) as BasicStoreEntity);
    const malware = track(await createEntity(testContext, ADMIN_USER, {
      name: `CT restricted sample ${suffix}`, is_family: true, samples: [restrictedSample.internal_id, sharedSample.internal_id], objectOrganization: [TEST_ORGANIZATION.id],
    }, ENTITY_TYPE_MALWARE) as BasicStoreEntity);

    await changeEntityType(testContext, ADMIN_USER, malware.internal_id, { fromType: ENTITY_TYPE_MALWARE, toType: ENTITY_TYPE_TOOL });

    const notes = await fullEntitiesList<any>(testContext, ADMIN_USER, [ENTITY_TYPE_CONTAINER_NOTE], {
      filters: { mode: FilterMode.And, filters: [{ key: ['objects'], values: [malware.internal_id] }], filterGroups: [] },
    });
    const loaded = await Promise.all(notes.map((note) => storeLoadByIdWithRefs<any>(testContext, ADMIN_USER, note.internal_id)));
    loaded.forEach((note) => track(note));
    const organizationsOf = (note: any) => (note.objectOrganization ?? []).map((o: any) => o.standard_id);
    // Readers of the tool's organization never see the hash of the sample not shared with them
    const shared = loaded.find((note) => organizationsOf(note).includes(TEST_ORGANIZATION.id));
    expect(shared.content).toContain(`${suffix}2`.padStart(32, '0'));
    expect(shared.content).not.toContain(`${suffix}1`.padStart(32, '0'));
    // Disjoint organizations intersect to none (platform organization only), so neither side leaks the other's entity
    const restricted = loaded.find((note) => organizationsOf(note).length === 0);
    expect(restricted).toBeDefined();
    expect(restricted.content).toContain(`${suffix}1`.padStart(32, '0'));
    expect(loaded).toHaveLength(2);
  });

  it('keeps a real date equal to a default one in the note, outside the dates that bound an interval', async () => {
    const individual = track(await createEntity(testContext, ADMIN_USER, {
      name: `CT date of birth ${suffix}`, date_of_birth: '1970-01-01T00:00:00.000Z',
    }, ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL) as BasicStoreEntity);

    const result = await changeEntityType(testContext, ADMIN_USER, individual.internal_id, { fromType: ENTITY_TYPE_THREAT_ACTOR_INDIVIDUAL, toType: ENTITY_TYPE_INTRUSION_SET });

    const note = await storeLoadByIdWithRefs<any>(testContext, ADMIN_USER, result.noteIds[0]);
    track(note);
    expect(note.content).toContain('1970-01-01');
  });

  it('refuses when an entity of the new type already exists', async () => {
    const malware = track(await createEntity(testContext, ADMIN_USER, { name: `CT existing ${suffix}`, is_family: true }, ENTITY_TYPE_MALWARE) as BasicStoreEntity);
    const tool = track(await createEntity(testContext, ADMIN_USER, { name: `CT existing ${suffix}` }, ENTITY_TYPE_TOOL) as BasicStoreEntity);
    await expect(changeEntityType(testContext, ADMIN_USER, malware.internal_id, { fromType: ENTITY_TYPE_MALWARE, toType: ENTITY_TYPE_TOOL }))
      .rejects.toThrowError('An entity of this type already exists, merge into it instead');
    const unchanged = await internalLoadById<any>(testContext, ADMIN_USER, malware.internal_id);
    expect(unchanged.entity_type).toBe(ENTITY_TYPE_MALWARE);
    expect(tool.entity_type).toBe(ENTITY_TYPE_TOOL);
  });

  it('refuses a type outside the group', async () => {
    const malware = track(await createEntity(testContext, ADMIN_USER, { name: `CT other group ${suffix}`, is_family: true }, ENTITY_TYPE_MALWARE) as BasicStoreEntity);
    await expect(changeEntityType(testContext, ADMIN_USER, malware.internal_id, { fromType: ENTITY_TYPE_MALWARE, toType: ENTITY_TYPE_INTRUSION_SET }))
      .rejects.toThrowError('Cannot change the type of this entity into this type');
  });

  it('changes the type in a background task created by the mutation', async () => {
    const tool = track(await createEntity(testContext, ADMIN_USER, { name: `CT mutation ${suffix}` }, ENTITY_TYPE_TOOL) as BasicStoreEntity);
    // The platform's task manager runs any unfinished task: hold its lock, so that only the call below runs
    // this one and the progress read afterwards is the one of that single run.
    const taskManagerLock = await lockResources([conf.get('task_scheduler:lock_key')]);
    onTestFinished(async () => { await taskManagerLock.unlock(); });
    const { data } = await queryAsAdminWithSuccess({
      query: gql`
        mutation ChangeType($id: ID!, $newType: String!) {
          stixDomainObjectEdit(id: $id) {
            changeType(newType: $newType) { id type task_expected_number actions { type context { values } } }
          }
        }
      `,
      variables: { id: tool.internal_id, newType: ENTITY_TYPE_MALWARE },
    });
    const task = data.stixDomainObjectEdit.changeType;
    expect(task.type).toBe('LIST');
    expect(task.actions).toEqual([{ type: 'CHANGE_TYPE', context: { values: [ENTITY_TYPE_MALWARE] } }]);
    // The task manager runs it
    const storedTask = await findTaskById(testContext, ADMIN_USER, task.id);
    await taskHandlerGenerator(testContext)(storedTask);
    const completedTask = await findTaskById(testContext, ADMIN_USER, task.id) as any;
    expect(completedTask.completed).toBe(true);
    expect(completedTask.task_processed_number).toBe(completedTask.task_expected_number);
    const changed = await internalLoadById<any>(testContext, ADMIN_USER, tool.internal_id);
    expect(changed.entity_type).toBe(ENTITY_TYPE_MALWARE);
    await deleteTask(testContext, ADMIN_USER, task.id);
  });

  it('publishes the change as a merge of the previous identity into the entity', async () => {
    const malware = await storeLoadByIdWithRefs<any>(testContext, ADMIN_USER, track(await createEntity(testContext, ADMIN_USER, {
      name: `CT event ${suffix}`, is_family: true,
    }, ENTITY_TYPE_MALWARE) as BasicStoreEntity).internal_id);
    const tool = { ...malware, entity_type: ENTITY_TYPE_TOOL, standard_id: generateStandardId(ENTITY_TYPE_TOOL, { ...malware, entity_type: ENTITY_TYPE_TOOL }) };
    const event = await buildChangeTypeEvent(ADMIN_USER, malware, tool);
    expect(event.type).toBe('merge');
    expect(event.message).toBe(`changes the type of \`CT event ${suffix}\` from Malware to Tool`);
    expect(event.data.id).toBe(tool.standard_id);
    expect(event.context.sources.map((source) => source.id)).toEqual([malware.standard_id]);
    // Same entity: only its identity changes
    expect(event.context.sources[0].extensions[STIX_EXT_OCTI].id).toBe(event.data.extensions[STIX_EXT_OCTI].id);
  });

  it('replays a change of type received as a merge into an unknown entity, without its note', async () => {
    // A platform that receives the stream knows the entity under its old identity only
    const malware = track(await createEntity(testContext, ADMIN_USER, { name: `CT replay ${suffix}`, is_family: true }, ENTITY_TYPE_MALWARE) as BasicStoreEntity);
    await createRelation(testContext, ADMIN_USER, { fromId: malware.internal_id, toId: ends.vulnerability.internal_id, relationship_type: RELATION_EXPLOITS });
    const targetId = generateStandardId(ENTITY_TYPE_TOOL, { ...malware, entity_type: ENTITY_TYPE_TOOL });
    const replayed = await stixObjectMerge(testContext, ADMIN_USER, targetId, [malware.standard_id]);
    expect(replayed.internal_id).toBe(malware.internal_id);
    const changed = await internalLoadById<any>(testContext, ADMIN_USER, malware.internal_id);
    expect(changed.entity_type).toBe(ENTITY_TYPE_TOOL);
    expect(changed.standard_id).toBe(targetId);
    const relations = await fullRelationsList<BasicStoreRelation>(testContext, ADMIN_USER, ABSTRACT_STIX_CORE_RELATIONSHIP, { fromId: malware.internal_id });
    expect(relations.map((r) => r.relationship_type)).toEqual([RELATION_TARGETS]);
    // The note comes through the stream with its own creation event
    const notes = await fullEntitiesList<any>(testContext, ADMIN_USER, [ENTITY_TYPE_CONTAINER_NOTE], {
      filters: { mode: 'and', filters: [{ key: [buildRefRelationKey(RELATION_OBJECT)], values: [malware.internal_id] }], filterGroups: [] },
    } as any);
    notes.forEach((note) => track(note));
    expect(notes).toEqual([]);
    // The same event replayed again changes nothing
    const again = await stixObjectMerge(testContext, ADMIN_USER, targetId, [malware.standard_id]);
    expect(again.internal_id).toBe(malware.internal_id);
  });

  it('resumes a replay that stopped once the entity was written', async () => {
    const malware = track(await createEntity(testContext, ADMIN_USER, { name: `CT replay resume ${suffix}`, is_family: true }, ENTITY_TYPE_MALWARE) as BasicStoreEntity);
    await createRelation(testContext, ADMIN_USER, { fromId: malware.internal_id, toId: ends.vulnerability.internal_id, relationship_type: RELATION_EXPLOITS });
    // The first replay stops once the document is written, before the relations are converted
    const types = { fromType: ENTITY_TYPE_MALWARE, toType: ENTITY_TYPE_TOOL };
    const stopAfterDocument = async ({ processed }: { processed: number }) => {
      if (processed > 0) throw new Error('Stopped');
    };
    await expect(changeEntityType(testContext, ADMIN_USER, malware.internal_id, types, stopAfterDocument, { withNote: false })).rejects.toThrowError('Stopped');
    const written = await internalLoadById<any>(testContext, ADMIN_USER, malware.internal_id);
    expect(written.entity_type).toBe(ENTITY_TYPE_TOOL);
    const before = await fullRelationsList<BasicStoreRelation>(testContext, ADMIN_USER, ABSTRACT_STIX_CORE_RELATIONSHIP, { fromId: malware.internal_id });
    expect(before.map((r) => r.relationship_type)).toEqual([RELATION_EXPLOITS]);
    // The event replayed again finds the entity changed and converts the relations left
    const replayed = await stixObjectMerge(testContext, ADMIN_USER, written.standard_id, [malware.standard_id]);
    expect(replayed.internal_id).toBe(malware.internal_id);
    const after = await fullRelationsList<BasicStoreRelation>(testContext, ADMIN_USER, ABSTRACT_STIX_CORE_RELATIONSHIP, { fromId: malware.internal_id });
    expect(after.map((r) => r.relationship_type)).toEqual([RELATION_TARGETS]);
  });

  it('publishes the event left pending by a run that stopped after writing the entity', async () => {
    const malware = await storeLoadByIdWithRefs<any>(testContext, ADMIN_USER, track(await createEntity(testContext, ADMIN_USER, {
      name: `CT pending ${suffix}`,
    }, ENTITY_TYPE_MALWARE) as BasicStoreEntity).internal_id);
    const types = { fromType: ENTITY_TYPE_MALWARE, toType: ENTITY_TYPE_TOOL };
    await changeEntityType(testContext, ADMIN_USER, malware.internal_id, types);
    expect(await redisGetChangeTypePendingEvent(malware.internal_id)).toBeNull();
    // The run stopped after the write, before the event: the resume publishes it
    const tool = await storeLoadByIdWithRefs<any>(testContext, ADMIN_USER, malware.internal_id);
    await redisSetChangeTypePendingEvent(malware.internal_id, await buildChangeTypeEvent(ADMIN_USER, malware, tool));
    await changeEntityType(testContext, ADMIN_USER, malware.internal_id, types);
    expect(await redisGetChangeTypePendingEvent(malware.internal_id)).toBeNull();
    const entries = await getClientBase().xrevrange(LIVE_STREAM_NAME, '+', '-', 'COUNT', 50);
    const messages = entries
      // Each field of a stream entry is stored as JSON
      .map(([, fields]) => {
        const event: Record<string, any> = {};
        for (let index = 0; index < fields.length; index += 2) {
          event[fields[index]] = JSON.parse(fields[index + 1]);
        }
        return event;
      })
      .filter((event) => event.type === 'merge' && event.message === `changes the type of \`CT pending ${suffix}\` from Malware to Tool`);
    expect(messages.length).toBe(2);
  });

  it('converts a relation whose other end is missing, and keeps its standard id', async () => {
    const vulnerability = track(await createEntity(testContext, ADMIN_USER, { name: `CT-dangling-${suffix}` }, ENTITY_TYPE_VULNERABILITY) as BasicStoreEntity);
    const malware = track(await createEntity(testContext, ADMIN_USER, { name: `CT dangling ${suffix}` }, ENTITY_TYPE_MALWARE) as BasicStoreEntity);
    const relation = await createRelation(testContext, ADMIN_USER, {
      fromId: malware.internal_id, toId: vulnerability.internal_id, relationship_type: RELATION_EXPLOITS,
    }) as BasicStoreRelation;
    // The other end is missing from the index while the change runs, and comes back for the cleanup
    const raw = await elRawGet({ index: vulnerability._index, id: vulnerability.internal_id });
    await elRawDelete({ index: vulnerability._index, id: vulnerability.internal_id, refresh: true });
    try {
      await changeEntityType(testContext, ADMIN_USER, malware.internal_id, { fromType: ENTITY_TYPE_MALWARE, toType: ENTITY_TYPE_TOOL });
    } finally {
      await elIndex(vulnerability._index, raw._source);
    }
    const converted = await internalLoadById<BasicStoreRelation>(testContext, ADMIN_USER, relation.internal_id);
    expect(converted.relationship_type).toBe(RELATION_TARGETS);
    expect(converted.standard_id).toBe(relation.standard_id);
  });

  it('refuses a change of type task on several entities or on a query', async () => {
    const actions = [{ type: ACTION_TYPE_CHANGE_TYPE, context: { values: [ENTITY_TYPE_TOOL] } }];
    const scope = BackgroundTaskScope.Knowledge;
    await expect(createListTask(testContext, ADMIN_USER, { actions, ids: [ends.otherMalware.internal_id, ends.campaign.internal_id], scope }))
      .rejects.toThrowError('A change of type applies to a single entity, alone in its task');
    const filters = { mode: 'and', filters: [{ key: ['entity_type'], values: [ENTITY_TYPE_MALWARE] }], filterGroups: [] };
    await expect(createQueryTask(testContext, ADMIN_USER, { actions, filters: JSON.stringify(filters), scope }))
      .rejects.toThrowError('A change of type applies to a single entity, alone in its task');
    // The generic task mutations refuse it: the changeType mutation creates it
    const { errors } = await queryAsAdmin({
      query: gql`
        mutation ListTaskAdd($input: ListTaskAddInput!) {
          listTaskAdd(input: $input) { id }
        }
      `,
      variables: { input: { ids: [ends.otherMalware.internal_id], actions: [{ type: 'CHANGE_TYPE', context: { values: [ENTITY_TYPE_TOOL] } }], scope: 'KNOWLEDGE' } },
    });
    expect(errors?.[0]?.message).toBe('A change of type is requested with the changeType mutation');
  });
});
