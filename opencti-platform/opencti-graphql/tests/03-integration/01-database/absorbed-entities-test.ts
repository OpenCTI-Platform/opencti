import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { ADMIN_USER, getAuthUser, getUserIdByEmail, testContext, USER_EDITOR } from '../../utils/testQuery';
import { createEntity, createRelation, deleteElementById, getExistingEntities, mergeEntities, storeLoadByIdWithRefs, updateAttribute } from '../../../src/database/middleware';
import { fullEntitiesList, fullRelationsList, internalFindByIds, internalLoadById } from '../../../src/database/middleware-loader';
import { changeEntityType, mergeAcrossTypes } from '../../../src/database/change-type';
import { generateAliasesId, generateStandardId, MARKING_TLP_RED } from '../../../src/schema/identifier';
import { ABSTRACT_STIX_CORE_OBJECT, ABSTRACT_STIX_CORE_RELATIONSHIP } from '../../../src/schema/general';
import { ENTITY_TYPE_CONTAINER_NOTE, ENTITY_TYPE_INTRUSION_SET, ENTITY_TYPE_MALWARE, ENTITY_TYPE_THREAT_ACTOR_GROUP, ENTITY_TYPE_TOOL } from '../../../src/schema/stixDomainObject';
import { ENTITY_TYPE_VULNERABILITY } from '../../../src/modules/vulnerability/vulnerability-types';
import { RELATION_EXPLOITS, RELATION_TARGETS } from '../../../src/schema/stixCoreRelationship';
import type { BasicStoreEntity, BasicStoreRelation, StoreEntity } from '../../../src/types/store';

const suffix = Date.now();
const createdIds = new Set<string>();
const syncContext = { ...testContext, synchronizedUpsert: true };

const importEntity = async (type: string, input: Record<string, any>, context = testContext, user = ADMIN_USER) => {
  const element = await createEntity(context, user, input, type);
  createdIds.add(element.internal_id);
  return element;
};
const load = async (id: string) => await storeLoadByIdWithRefs<StoreEntity>(testContext, ADMIN_USER, id) as unknown as BasicStoreEntity & Record<string, any>;
const standardId = (type: string, name: string) => generateStandardId(type, { name });
const aliasId = (type: string, name: string) => generateAliasesId([name], { entity_type: type })[0];
const toTool = (id: string) => changeEntityType(testContext, ADMIN_USER, id, { fromType: ENTITY_TYPE_MALWARE, toType: ENTITY_TYPE_TOOL });
const relationsOf = async (id: string) => await fullRelationsList<BasicStoreRelation>(testContext, ADMIN_USER, ABSTRACT_STIX_CORE_RELATIONSHIP, { fromId: id });

describe('RFC-OCTI-0013/TST-008 import of an absorbed entity', () => {
  let vulnerability: BasicStoreEntity;
  let survivorId: string;
  const name = `RED main ${suffix}`;
  const alias = `RED alias ${suffix}`;
  const stixId = 'malware--5b6a4a5f-9b34-4a3c-8f0e-2b9b0f6f2a11';

  beforeAll(async () => {
    vulnerability = await importEntity(ENTITY_TYPE_VULNERABILITY, { name: `RED-${suffix}` });
    const malware = await importEntity(ENTITY_TYPE_MALWARE, { name, aliases: [alias], is_family: false, stix_id: stixId, confidence: 50 });
    survivorId = malware.internal_id;
    await toTool(survivorId);
  });

  afterAll(async () => {
    const notes = await fullEntitiesList<BasicStoreEntity>(testContext, ADMIN_USER, [ENTITY_TYPE_CONTAINER_NOTE]);
    notes.filter((note) => note.attribute_abstract?.includes(`${suffix}`)).forEach((note) => createdIds.add(note.internal_id));
    for (const id of [...createdIds].reverse()) {
      await deleteElementById(testContext, ADMIN_USER, id, ABSTRACT_STIX_CORE_OBJECT, { forceDelete: true }).catch(() => {});
    }
  });

  it('records what the entity was', async () => {
    const survivor = await load(survivorId);
    expect(survivor.absorbed_entities).toEqual([{
      id: standardId(ENTITY_TYPE_MALWARE, name),
      entity_type: ENTITY_TYPE_MALWARE,
      name,
      stix_ids: [stixId],
      alias_ids: [aliasId(ENTITY_TYPE_MALWARE, alias)],
      user_id: ADMIN_USER.id,
      date: expect.any(String),
    }]);
  });

  it.each([
    ['name', { name }],
    ['STIX id', { name, stix_id: stixId }],
    ['alias', { name: alias }],
  ])('lands on the survivor when it is imported by %s', async (key, input) => {
    const description = `Imported by ${key}`;
    const imported = await importEntity(ENTITY_TYPE_MALWARE, { ...input, description, is_family: true, confidence: 60 });
    expect(imported.internal_id).toEqual(survivorId);
    const survivor = await load(survivorId);
    expect(survivor.entity_type).toEqual(ENTITY_TYPE_TOOL);
    expect(survivor.description).toEqual(description);
    // An attribute of the former type only
    expect(survivor.is_family).toBeUndefined();
    expect(survivor.absorbed_entities).toHaveLength(1);
  });

  it('keeps the STIX id of another source in the entry', async () => {
    const otherId = 'malware--0d2f3a51-6d0c-4d53-9c0c-1f5d2f0c7e22';
    const imported = await importEntity(ENTITY_TYPE_MALWARE, { name, stix_id: otherId });
    expect(imported.internal_id).toEqual(survivorId);
    const survivor = await load(survivorId);
    expect(survivor.x_opencti_stix_ids).toEqual(expect.arrayContaining([standardId(ENTITY_TYPE_MALWARE, name), stixId, otherId]));
    expect(survivor.absorbed_entities?.[0].stix_ids).toEqual([stixId, otherId]);
  });

  it('learns the aliases and the name brought by a redirected import', async () => {
    const [first, learnedAlias, learnedName] = ['learner', 'learned alias', 'learned name'].map((n) => `RED ${n} ${suffix}`);
    const learnerStixId = 'malware--7e1d6a0c-3f52-4b0e-9d57-64c1a8f0b933';
    const learner = await importEntity(ENTITY_TYPE_MALWARE, { name: first, stix_id: learnerStixId });
    await toTool(learner.internal_id);
    await importEntity(ENTITY_TYPE_MALWARE, { name: first, aliases: [learnedAlias] });
    // Another source only knows the alias
    expect((await importEntity(ENTITY_TYPE_MALWARE, { name: learnedAlias })).internal_id).toEqual(learner.internal_id);
    // Recognized by its STIX id, under a new name
    await importEntity(ENTITY_TYPE_MALWARE, { name: learnedName, stix_id: learnerStixId });
    expect((await importEntity(ENTITY_TYPE_MALWARE, { name: learnedName })).internal_id).toEqual(learner.internal_id);
    const survivor = await load(learner.internal_id);
    const learnedIds = [learnedAlias, learnedName].map((n) => aliasId(ENTITY_TYPE_MALWARE, n));
    expect(survivor.i_redirect_ids).toEqual(expect.arrayContaining(learnedIds));
    expect(survivor.absorbed_entities).toHaveLength(1);
    expect(survivor.absorbed_entities?.[0].alias_ids).toEqual(expect.arrayContaining(learnedIds));
  });

  it('does not learn an alias the survivor did not take', async () => {
    const weakName = `RED weak ${suffix}`;
    const refusedAlias = `RED refused ${suffix}`;
    const weak = await importEntity(ENTITY_TYPE_MALWARE, { name: weakName, confidence: 90 });
    await toTool(weak.internal_id);
    const other = await importEntity(ENTITY_TYPE_TOOL, { name: refusedAlias });
    // The alias is the name of another tool
    await importEntity(ENTITY_TYPE_MALWARE, { name: weakName, aliases: [refusedAlias], confidence: 90 });
    const survivor = await load(weak.internal_id);
    expect(survivor.aliases ?? []).not.toContain(refusedAlias);
    expect(survivor.i_redirect_ids ?? []).not.toContain(aliasId(ENTITY_TYPE_MALWARE, refusedAlias));
    expect((await load(other.internal_id)).i_redirect_ids ?? []).toEqual([]);
  });

  it('adapts a relation the survivor does not allow, once', async () => {
    const relation = {
      fromId: standardId(ENTITY_TYPE_MALWARE, name),
      toId: vulnerability.standard_id,
      relationship_type: RELATION_EXPLOITS,
      stix_id: 'relationship--3c1f7f0e-6b0d-4c1e-8a57-8b7c0f4b1d33',
    };
    await createRelation(testContext, ADMIN_USER, relation);
    await createRelation(testContext, ADMIN_USER, { ...relation, fromId: stixId });
    const relations = await relationsOf(survivorId);
    expect(relations.map((r) => r.entity_type)).toEqual([RELATION_TARGETS]);
    // Sent for the survivor itself, it is refused as before
    await expect(createRelation(testContext, ADMIN_USER, { ...relation, fromId: survivorId })).rejects.toThrow('is not allowed between');
  });

  it('uses the confidence override of the type of the survivor', async () => {
    const withOverride = (type: string) => ({
      ...ADMIN_USER,
      effective_confidence_level: { max_confidence: 100, overrides: [{ entity_type: type, max_confidence: 5 }] },
    }) as typeof ADMIN_USER;
    await importEntity(ENTITY_TYPE_MALWARE, { name, description: 'Trusted for tools', confidence: 90 }, testContext, withOverride(ENTITY_TYPE_MALWARE));
    expect((await load(survivorId)).description).toEqual('Trusted for tools');
    await importEntity(ENTITY_TYPE_MALWARE, { name, description: 'Not trusted for tools', confidence: 90 }, testContext, withOverride(ENTITY_TYPE_TOOL));
    expect((await load(survivorId)).description).toEqual('Trusted for tools');
  });

  it('is refused when the source cannot see the survivor', async () => {
    const hiddenName = `RED hidden ${suffix}`;
    const hidden = await importEntity(ENTITY_TYPE_MALWARE, { name: hiddenName, objectMarking: [MARKING_TLP_RED] });
    await toTool(hidden.internal_id);
    const editor = await getAuthUser(await getUserIdByEmail(USER_EDITOR.email));
    await expect(createEntity(testContext, editor, { name: hiddenName }, ENTITY_TYPE_MALWARE)).rejects.toThrow('Restricted entity already exists');
  });

  it('never merges two entities of another type', async () => {
    const second = await importEntity(ENTITY_TYPE_MALWARE, { name: `RED second ${suffix}` });
    await toTool(second.internal_id);
    const imported = await importEntity(ENTITY_TYPE_MALWARE, { name, aliases: [`RED second ${suffix}`], x_opencti_stix_ids: [second.standard_id], update: true });
    expect(imported.internal_id).toEqual(survivorId);
    expect((await load(second.internal_id)).entity_type).toEqual(ENTITY_TYPE_TOOL);
  });

  it('leaves the survivor its name when another entity of its type has the one imported', async () => {
    const takenName = `RED taken ${suffix}`;
    const other = await importEntity(ENTITY_TYPE_TOOL, { name: takenName });
    const survivor = await importEntity(ENTITY_TYPE_TOOL, { name: `RED keeper ${suffix}` });
    const absorbed = await importEntity(ENTITY_TYPE_MALWARE, { name: takenName });
    await mergeAcrossTypes(testContext, ADMIN_USER, survivor.internal_id, [absorbed.internal_id]);
    const imported = await importEntity(ENTITY_TYPE_MALWARE, { name: takenName, description: 'Imported again' });
    expect(imported.internal_id).toEqual(survivor.internal_id);
    expect(await load(survivor.internal_id)).toMatchObject({ name: `RED keeper ${suffix}`, description: 'Imported again' });
    expect((await load(other.internal_id)).description).toBeUndefined();
  });

  it('counts as an existing entity for a restoration from the trash', async () => {
    const existing = await getExistingEntities(testContext, ADMIN_USER, { name, entity_type: ENTITY_TYPE_MALWARE }, ENTITY_TYPE_MALWARE);
    expect(existing.map((e) => e.internal_id)).toEqual([survivorId]);
  });

  it('gives way to an entity of the received type', async () => {
    const renamed = await importEntity(ENTITY_TYPE_MALWARE, { name: `RED to rename ${suffix}` });
    await updateAttribute(testContext, ADMIN_USER, renamed.internal_id, ENTITY_TYPE_MALWARE, [{ key: 'name', value: [name] }]);
    const imported = await importEntity(ENTITY_TYPE_MALWARE, { name, description: 'For the malware' });
    expect(imported.internal_id).toEqual(renamed.internal_id);
    expect((await load(survivorId)).description).toEqual('Trusted for tools');
    // Loaded by this id, alone or with others: the malware, never the survivor
    const malwareId = standardId(ENTITY_TYPE_MALWARE, name);
    expect((await internalLoadById<BasicStoreEntity>(testContext, ADMIN_USER, malwareId)).internal_id).toEqual(renamed.internal_id);
    expect((await load(malwareId)).internal_id).toEqual(renamed.internal_id);
    const loaded = await internalFindByIds<BasicStoreEntity>(testContext, ADMIN_USER, [malwareId, vulnerability.internal_id]) as BasicStoreEntity[];
    expect(loaded.map((e) => e.internal_id).sort()).toEqual([renamed.internal_id, vulnerability.internal_id].sort());
    // A relation too: the id is the one of the malware
    await createRelation(testContext, ADMIN_USER, { fromId: standardId(ENTITY_TYPE_MALWARE, name), toId: vulnerability.internal_id, relationship_type: RELATION_EXPLOITS });
    expect((await relationsOf(renamed.internal_id)).map((r) => r.entity_type)).toEqual([RELATION_EXPLOITS]);
  });
});

describe('RFC-OCTI-0013/TST-009 absorbed entities of a survivor', () => {
  afterAll(async () => {
    for (const id of [...createdIds].reverse()) {
      await deleteElementById(testContext, ADMIN_USER, id, ABSTRACT_STIX_CORE_OBJECT, { forceDelete: true }).catch(() => {});
    }
  });

  it('are handed on when the survivor is merged into another entity', async () => {
    const [absorbedName, alias] = [`ABS malware ${suffix}`, `ABS alias ${suffix}`];
    const absorbed = await importEntity(ENTITY_TYPE_MALWARE, { name: absorbedName, aliases: [alias] });
    const first = await importEntity(ENTITY_TYPE_TOOL, { name: `ABS first ${suffix}` });
    const second = await importEntity(ENTITY_TYPE_TOOL, { name: `ABS second ${suffix}` });
    const third = await importEntity(ENTITY_TYPE_MALWARE, { name: `ABS third ${suffix}` });
    await mergeAcrossTypes(testContext, ADMIN_USER, first.internal_id, [absorbed.internal_id]);
    expect((await load(first.internal_id)).absorbed_entities?.map((e) => e.id)).toEqual([absorbed.standard_id]);
    // Same type
    await mergeEntities(testContext, ADMIN_USER, second.internal_id, [first.internal_id]);
    const merged = await load(second.internal_id);
    expect(merged.absorbed_entities?.map((e) => e.id)).toEqual([absorbed.standard_id]);
    expect(merged.i_redirect_ids).toEqual([aliasId(ENTITY_TYPE_MALWARE, alias)]);
    expect((await importEntity(ENTITY_TYPE_MALWARE, { name: alias })).internal_id).toEqual(second.internal_id);
    // Across types: each entity absorbed keeps its own entry
    const secondStandardId = (await load(second.internal_id)).standard_id;
    await mergeAcrossTypes(testContext, ADMIN_USER, third.internal_id, [second.internal_id]);
    const last = await load(third.internal_id);
    expect(last.absorbed_entities?.map((e) => e.id).sort()).toEqual([absorbed.standard_id, secondStandardId].sort());
    expect(last.absorbed_entities?.find((e) => e.id === secondStandardId)?.stix_ids).not.toContain(absorbed.standard_id);
  });

  it('lose the entry of a type the entity goes back to', async () => {
    const entity = await importEntity(ENTITY_TYPE_INTRUSION_SET, { name: `ABS back ${suffix}`, aliases: [`ABS back alias ${suffix}`] });
    await changeEntityType(testContext, ADMIN_USER, entity.internal_id, { fromType: ENTITY_TYPE_INTRUSION_SET, toType: ENTITY_TYPE_THREAT_ACTOR_GROUP });
    await changeEntityType(testContext, ADMIN_USER, entity.internal_id, { fromType: ENTITY_TYPE_THREAT_ACTOR_GROUP, toType: ENTITY_TYPE_INTRUSION_SET });
    const back = await load(entity.internal_id);
    expect(back.standard_id).toEqual(entity.standard_id);
    expect(back.absorbed_entities?.map((e) => e.entity_type)).toEqual([ENTITY_TYPE_THREAT_ACTOR_GROUP]);
    expect(back.i_redirect_ids).toEqual([aliasId(ENTITY_TYPE_THREAT_ACTOR_GROUP, `ABS back alias ${suffix}`)]);
  });

  it('follow the removal of their id by a perfect synchronization only', async () => {
    const [name, alias] = [`ABS sync ${suffix}`, `ABS sync alias ${suffix}`];
    const entity = await importEntity(ENTITY_TYPE_MALWARE, { name, aliases: [alias] });
    await toTool(entity.internal_id);
    const survivor = { name, aliases: [alias] };
    // Default synchronization: ids are never removed
    await importEntity(ENTITY_TYPE_TOOL, { ...survivor, x_opencti_stix_ids: [] });
    expect((await load(entity.internal_id)).absorbed_entities).toHaveLength(1);
    // The absorbed entity itself, still known upstream: its ids never replace those of the survivor
    await importEntity(ENTITY_TYPE_MALWARE, { ...survivor, x_opencti_stix_ids: [] }, syncContext);
    expect((await load(entity.internal_id)).x_opencti_stix_ids).toEqual([entity.standard_id]);
    // The survivor, without the id: the redirect was stopped upstream
    await importEntity(ENTITY_TYPE_TOOL, { ...survivor, x_opencti_stix_ids: [] }, syncContext);
    const stopped = await load(entity.internal_id);
    expect(stopped.x_opencti_stix_ids ?? []).toEqual([]);
    expect(stopped.absorbed_entities ?? []).toEqual([]);
    expect(stopped.i_redirect_ids ?? []).toEqual([]);
    // Imported again, it would be created
    expect(await getExistingEntities(testContext, ADMIN_USER, { name, aliases: [alias], entity_type: ENTITY_TYPE_MALWARE }, ENTITY_TYPE_MALWARE)).toEqual([]);
  });
});
