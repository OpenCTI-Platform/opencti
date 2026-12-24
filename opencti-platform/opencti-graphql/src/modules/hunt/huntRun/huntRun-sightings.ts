import { v5 as uuidv5 } from 'uuid';
import type { AuthContext } from '../../../types/user';
import type { BasicStoreEntity, BasicStoreRelation } from '../../../types/store';
import type { StixId } from '../../../types/stix-2-1-common';
import { BUS_TOPICS, logApp } from '../../../config/conf';
import { createRelation, updateAttribute } from '../../../database/middleware';
import { fullRelationsList, internalLoadById } from '../../../database/middleware-loader';
import { notify } from '../../../database/redis';
import { type EditInput, EditOperation } from '../../../generated/graphql';
import { lockResources } from '../../../lock/master-lock';
import { INPUT_MARKINGS } from '../../../schema/general';
import { OPENCTI_NAMESPACE } from '../../../schema/general';
import { RELATION_GRANTED_TO, RELATION_OBJECT_MARKING } from '../../../schema/stixRefRelationship';
import { STIX_SIGHTING_RELATIONSHIP } from '../../../schema/stixSightingRelationship';
import { SYSTEM_USER } from '../../../utils/access';
import { cleanMarkings } from '../../../utils/markingDefinition-utils';
import { huntDetailsOf, type HuntItemAnswer, huntItemsOf } from './huntRun-outcomes';
import { type BasicStoreEntityHuntRun, HuntVerdict } from './huntRun-types';

// What a hunt saw becomes knowledge: one sighting per OpenCTI object and security platform, shared by every hunt.
// Written by the platform: the connector's user may not read a restricted object, and its sighting would be lost.

interface HuntSightingRelation extends BasicStoreRelation {
  x_opencti_hunt_id?: string;
}

interface SeenObject {
  entityId: string;
  platformId: string;
  platformName: string;
  firstSeen: Date;
  lastSeen: Date;
  count: number;
  hosts: number;
  benign: boolean; // every value of the object seen by the run is judged benign
}

// The same object seen on the same platform always gives this ID, on every OpenCTI that hunts it.
export const huntSightingId = (objectStandardId: string, platformStandardId: string): StixId => {
  return `sighting--${uuidv5(`hunt-sighting|${objectStandardId}|${platformStandardId}`, OPENCTI_NAMESPACE)}` as StixId;
};

// What a run saw, per object and platform. An indicator that holds several values gives one sighting.
export const seenObjectsOf = (run: BasicStoreEntityHuntRun, sourceId?: string): SeenObject[] => {
  const details = huntDetailsOf(run);
  const items: HuntItemAnswer[] = huntItemsOf(run, details);
  const platformIds = new Map(details.sources.map((source) => [source.id, source.platform_id]));
  // One benign platform does not clear an object: its verdicts count over all of them.
  const notBenign = new Set(items
    .filter((item) => item.searches.some((search) => search.events_count > 0) && item.verdict !== HuntVerdict.Benign)
    .flatMap((item) => item.sources.map(({ entity_id }) => entity_id)));
  const seen = new Map<string, SeenObject & { hostNames: Set<string> }>();
  items.forEach((item) => {
    item.searches.filter((search) => search.events_count > 0 && (!sourceId || search.source_id === sourceId)).forEach((search) => {
      const firstSeen = new Date(search.first_seen ?? run.hunt_period_start);
      const lastSeen = new Date(search.last_seen ?? run.hunt_period_end);
      item.sources.forEach(({ entity_id: entityId }) => {
        const key = `${entityId}|${search.source_id}`;
        const current = seen.get(key);
        const hostNames = new Set([...(current?.hostNames ?? []), ...search.hosts]);
        seen.set(key, {
          entityId,
          platformId: platformIds.get(search.source_id) as string,
          platformName: search.source_name,
          firstSeen: current && current.firstSeen < firstSeen ? current.firstSeen : firstSeen,
          lastSeen: current && current.lastSeen > lastSeen ? current.lastSeen : lastSeen,
          count: (current?.count ?? 0) + search.events_count,
          hostNames,
          hosts: Math.max(current?.hosts ?? 0, hostNames.size, search.hosts_count),
          benign: !notBenign.has(entityId),
        });
      });
    });
  });
  return Array.from(seen.values()).map(({ hostNames: _, ...object }) => object);
};

const findHuntSighting = async (context: AuthContext, entityId: string, platformId: string, fixedId: StixId) => {
  const sightings = await fullRelationsList<HuntSightingRelation>(context, SYSTEM_USER, STIX_SIGHTING_RELATIONSHIP, { fromId: entityId, toId: platformId });
  // Found by its hunt too: its ID was built from an object that may have been merged or edited since.
  return sightings.find((sighting) => sighting.standard_id === fixedId || (sighting.x_opencti_stix_ids ?? []).includes(fixedId))
    ?? sightings.find((sighting) => !!sighting.x_opencti_hunt_id);
};

const markingIdsOf = async (context: AuthContext, ids: string[]): Promise<string[]> => {
  const markings = await cleanMarkings(context, ids);
  return markings.map((marking: BasicStoreEntity) => marking.internal_id).sort();
};

const editSighting = async (context: AuthContext, sighting: BasicStoreRelation, inputs: EditInput[]) => {
  if (inputs.length === 0) return;
  // The dates are part of a sighting's usual ID: this one is kept.
  const { element } = await updateAttribute(context, SYSTEM_USER, sighting.internal_id, STIX_SIGHTING_RELATIONSHIP, inputs, { impactStandardId: false });
  await notify(BUS_TOPICS[STIX_SIGHTING_RELATIONSHIP].EDIT_TOPIC, element, SYSTEM_USER);
};

const withSightingLock = async <T>(fixedId: StixId, action: () => Promise<T>): Promise<T> => {
  const lock = await lockResources([`hunt-${fixedId}`]);
  try {
    return await action();
  } finally {
    await lock.unlock();
  }
};

const loadObjects = async (context: AuthContext, object: SeenObject) => {
  const entity = await internalLoadById<BasicStoreEntity>(context, SYSTEM_USER, object.entityId);
  const platform = await internalLoadById<BasicStoreEntity>(context, SYSTEM_USER, object.platformId);
  return entity && platform ? { entity, platform, fixedId: huntSightingId(entity.standard_id, platform.standard_id) } : null;
};

const recordSighting = async (context: AuthContext, run: BasicStoreEntityHuntRun, huntStandardId: string, object: SeenObject): Promise<string | null> => {
  const loaded = await loadObjects(context, object);
  if (!loaded) return null; // deleted since the launch
  const { entity, platform, fixedId } = loaded;
  // Sightings are read, shared and exported more widely than runs: host names stay in the run.
  const description = `Seen in ${object.platformName} on ${object.hosts} host(s), by the hunt "${run.name}".`;
  const references = { x_opencti_hunt_id: huntStandardId, x_opencti_hunt_run_id: run.internal_id };
  return withSightingLock(fixedId, async () => {
    const existing = await findHuntSighting(context, entity.internal_id, platform.internal_id, fixedId);
    if (!existing) {
      const element = await createRelation(context, SYSTEM_USER, {
        relationship_type: STIX_SIGHTING_RELATIONSHIP,
        standard_id: fixedId,
        fromId: entity.internal_id,
        toId: platform.internal_id,
        first_seen: object.firstSeen,
        last_seen: object.lastSeen,
        attribute_count: object.count,
        x_opencti_negative: false,
        description,
        objectMarking: await markingIdsOf(context, run[RELATION_OBJECT_MARKING] ?? []),
        objectOrganization: run[RELATION_GRANTED_TO] ?? [],
        ...references,
      }, { matchByIdOnly: true }) as unknown as BasicStoreRelation;
      await notify(BUS_TOPICS[STIX_SIGHTING_RELATIONSHIP].ADDED_TOPIC, element, SYSTEM_USER);
      return element.internal_id;
    }
    // A sighting only grows. Its count is the highest of any run: two runs may read the same events.
    const inputs: EditInput[] = [
      { key: 'x_opencti_hunt_id', value: [references.x_opencti_hunt_id] },
      { key: 'x_opencti_hunt_run_id', value: [references.x_opencti_hunt_run_id] },
      { key: 'description', value: [description] },
    ];
    if (object.firstSeen < new Date(existing.first_seen)) inputs.push({ key: 'first_seen', value: [object.firstSeen] });
    if (object.lastSeen > new Date(existing.last_seen)) {
      inputs.push({ key: 'last_seen', value: [object.lastSeen] });
      // Judged a false positive before these events happened.
      if (existing.x_opencti_negative) inputs.push({ key: 'x_opencti_negative', value: [false] });
    }
    if (object.count > existing.attribute_count) inputs.push({ key: 'attribute_count', value: [object.count] });
    const current = [...(existing[RELATION_OBJECT_MARKING] ?? [])].sort();
    const markings = await markingIdsOf(context, [...current, ...(run[RELATION_OBJECT_MARKING] ?? [])]);
    if (markings.join() !== current.join()) inputs.push({ key: INPUT_MARKINGS, value: markings, operation: EditOperation.Replace });
    await editSighting(context, existing, inputs);
    return existing.internal_id;
  });
};

// Returns the sightings of everything one source saw. One that fails does not prevent the others.
export const recordHuntSightings = async (context: AuthContext, run: BasicStoreEntityHuntRun, huntStandardId: string, sourceId?: string) => {
  const sightingIds: string[] = [];
  let failed = 0;
  for (const object of seenObjectsOf(run, sourceId)) {
    try {
      const sightingId = await recordSighting(context, run, huntStandardId, object);
      if (sightingId) sightingIds.push(sightingId);
    } catch (err) {
      failed += 1;
      logApp.error('[HUNT] Sighting cannot be recorded', { hunt_run_id: run.internal_id, entity_id: object.entityId, cause: err });
    }
  }
  return { sightingIds, failed };
};

// Marks the sightings of a run as false positives, or not, from its verdicts.
// A sighting that holds newer events than this run is left alone: nobody judged them here.
export const applyHuntVerdictsToSightings = async (context: AuthContext, run: BasicStoreEntityHuntRun, entityIds?: string[]) => {
  const objects = seenObjectsOf(run).filter(({ entityId }) => !entityIds || entityIds.includes(entityId));
  for (const object of objects) {
    const loaded = await loadObjects(context, object);
    if (!loaded) continue;
    await withSightingLock(loaded.fixedId, async () => {
      const sighting = await findHuntSighting(context, loaded.entity.internal_id, loaded.platform.internal_id, loaded.fixedId);
      if (!sighting || new Date(sighting.last_seen) > object.lastSeen || !!sighting.x_opencti_negative === object.benign) return;
      await editSighting(context, sighting, [{ key: 'x_opencti_negative', value: [object.benign] }]);
    });
  }
};
