/*
Copyright (c) 2021-2025 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is
licensed under the OpenCTI Enterprise Edition License (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

https://github.com/OpenCTI-Platform/opencti/blob/master/LICENSE

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
*/

import * as jsonpatch from 'fast-json-patch';
import type { DataEvent, SseEvent, UpdateEvent } from '../../../types/event';
import type { StixObject } from '../../../types/stix-2-1-common';
import type { RelationExtension, SightingExtension } from '../../../types/stix-2-1-sro';
import { STIX_EXT_OCTI } from '../../../types/stix-2-1-extensions';
import type { ParsedPir } from '../pir-types';
import type { BatchElement, Candidate, ElementKind } from './pir-engine-types';
import { isTypeMatching } from './pir-engine-type-matching';
import { isStixSightingRelationship } from '../../../schema/stixSightingRelationship';
import { isStixCoreRelationship } from '../../../schema/stixCoreRelationship';
import { isStixDomainObjectContainer } from '../../../schema/stixDomainObject';
import { isStixCoreObject } from '../../../schema/stixCoreObject';
import { convertStixToInternalTypes } from '../../../schema/schemaUtils';
import { schemaTypesDefinition } from '../../../schema/schema-types';
import { logApp } from '../../../config/conf';

const OBJECT_REFS_PATH = '/object_refs';
const OBJECT_REFS_INFERRED_PATH = `/extensions/${STIX_EXT_OCTI}/object_refs_inferred`;

// Timestamps bumped by any change, objects included: they do not tell an attribute changed.
const TIMESTAMP_PATHS = [
  '/modified',
  `/extensions/${STIX_EXT_OCTI}/updated_at`,
  `/extensions/${STIX_EXT_OCTI}/modified_at`,
];

/**
 * Tell which kind of element the engine sees in an OpenCTI type, if any.
 * Internal relationships (in-pir among them), ref relationships, meta and internal objects are not elements.
 *
 * @param entityType The OpenCTI type of the payload.
 * @returns The element kind, or null if the engine ignores the type.
 */
const elementKindOf = (entityType: string): ElementKind | null => {
  if (isStixSightingRelationship(entityType)) {
    return 'sighting';
  }
  if (isStixCoreRelationship(entityType)) {
    return 'relationship';
  }
  if (isStixDomainObjectContainer(entityType)) {
    return 'container';
  }
  if (isStixCoreObject(entityType)) {
    return 'entity';
  }

  return null;
};

/**
 * List the objects of a container payload, inferred references included: the container holds those objects too.
 *
 * @param stix The container payload.
 * @returns The standard ids of its objects.
 */
export const listObjectRefs = (stix: StixObject): string[] => {
  const extension = stix.extensions[STIX_EXT_OCTI] as { object_refs_inferred?: string[] };

  return [
    ...(stix.object_refs ?? []),
    ...(extension.object_refs_inferred ?? []),
  ];
};

/**
 * List the objects a batch changed in a container element: all its objects when an attribute changed or on
 * create / delete, plus the objects added or removed by its updates.
 *
 * @param element The container element.
 * @returns The standard ids of the changed objects, without duplicates.
 */
export const containerChangedObjectIds = (element: BatchElement): string[] => {
  return [...new Set([
    ...(element.attributesChanged ? listObjectRefs(element.stix) : []),
    ...(element.objectIdsChanged ?? []),
  ])];
};

/**
 * List the objects whose membership a batch changed in a container element, for the second-step triggers (which read
 * membership only, not the container's attributes): all its objects on create and delete, and when an update came
 * without patches or with a reverse patch that cannot be replayed (membership unknown); otherwise only the objects
 * added or removed by its updates.
 *
 * @param element The container element.
 * @returns The standard ids of the objects whose membership changed, without duplicates.
 */
export const containerMembershipChangedObjectIds = (element: BatchElement): string[] => {
  if (element.membershipKnown) {
    return element.objectIdsChanged ?? [];
  }

  return [...new Set([
    ...listObjectRefs(element.stix),
    ...(element.objectIdsChanged ?? []),
  ])];
};

/**
 * Tell if a JSON Patch path is under a given path.
 *
 * @param path The JSON Patch path.
 * @param root The root path.
 * @returns True if the path is the root or one of its children.
 */
const isPathUnder = (path: string, root: string) => path === root || path.startsWith(`${root}/`);

/**
 * Read what an update event changed: whether anything else than the objects and the timestamps changed and, for a
 * container only, the objects added or removed (computed from the payload before the update, rebuilt from the
 * reverse patch). Without patches, every attribute is considered changed and the membership is unknown. When the
 * reverse patch cannot be replayed, every attribute and every current object of the container are considered changed,
 * and the membership is unknown, with a warning.
 *
 * @param stix The payload after the update.
 * @param event The update event.
 * @param kind The kind of the element.
 * @returns The changed objects (standard ids), whether some attribute changed, and whether the changed objects are
 * known (the reverse patch of a container was replayed).
 */
const readUpdateChanges = (stix: StixObject, event: UpdateEvent, kind: ElementKind) => {
  const {
    patch,
    reverse_patch: reversePatch,
  } = event.context ?? {};
  if (!patch || !reversePatch) {
    return {
      objectIdsChanged: [],
      attributesChanged: true,
      membershipKnown: false,
    };
  }

  const attributesChanged = patch.some(({ path }) => {
    return !isPathUnder(path, OBJECT_REFS_PATH)
      && !isPathUnder(path, OBJECT_REFS_INFERRED_PATH)
      && !TIMESTAMP_PATHS.includes(path);
  });
  if (kind !== 'container') {
    return {
      objectIdsChanged: [],
      attributesChanged,
      membershipKnown: false,
    };
  }

  const currentObjectIds = new Set(listObjectRefs(stix));
  let previousObjectIds: Set<string>;
  try {
    const previous = jsonpatch.applyPatch(structuredClone(stix), reversePatch).newDocument;
    previousObjectIds = new Set(listObjectRefs(previous));
  } catch (err) {
    logApp.warn('[PIR] Reverse patch of a container update cannot be replayed, all its objects are re-checked', {
      cause: err,
      id: stix.extensions?.[STIX_EXT_OCTI]?.id,
    });

    return {
      objectIdsChanged: [...currentObjectIds],
      attributesChanged: true,
      membershipKnown: false,
    };
  }
  const added = [...currentObjectIds].filter((id) => !previousObjectIds.has(id));
  const removed = [...previousObjectIds].filter((id) => !currentObjectIds.has(id));

  return {
    objectIdsChanged: [...added, ...removed],
    attributesChanged,
    membershipKnown: true,
  };
};

/**
 * Turn a stream event into a batch element, or null if the engine ignores it.
 * A negative sighting (false positive) is a deleted element: it never counts as evidence.
 *
 * @param event The stream event.
 * @returns The batch element of the event.
 */
const toBatchElement = (event: SseEvent<DataEvent>): BatchElement | null => {
  const stix = event.data.data as StixObject;
  const extension = stix.extensions?.[STIX_EXT_OCTI];
  if (!extension?.id || !extension.type) {
    return null;
  }
  const kind = elementKindOf(extension.type);
  if (!kind) {
    return null;
  }
  const eventType: string = event.data.type;

  const element: BatchElement = {
    id: extension.id,
    kind,
    entityType: extension.type,
    deleted: eventType === 'delete',
    created: eventType === 'create',
    stix,
    attributesChanged: true,
  };

  if (kind === 'relationship') {
    const relationExtension = extension as unknown as RelationExtension;
    element.fromId = relationExtension.source_ref;
    element.fromType = relationExtension.source_type;
    element.toId = relationExtension.target_ref;
    element.toType = relationExtension.target_type;
    element.relationshipType = extension.type;
  } else if (kind === 'sighting') {
    const sightingExtension = extension as unknown as SightingExtension;
    element.fromId = sightingExtension.sighting_of_ref;
    element.fromType = sightingExtension.sighting_of_type;
    element.toId = sightingExtension.where_sighted_refs?.[0];
    element.toType = sightingExtension.where_sighted_types?.[0];
    element.relationshipType = extension.type;
    element.deleted = element.deleted || sightingExtension.negative === true;
  }

  if (eventType === 'update') {
    const {
      objectIdsChanged,
      attributesChanged,
      membershipKnown,
    } = readUpdateChanges(stix, event.data as UpdateEvent, kind);
    element.attributesChanged = attributesChanged;
    if (kind === 'container') {
      element.objectIdsChanged = objectIdsChanged;
      element.membershipKnown = membershipKnown;
    }
  } else if (kind === 'container') {
    element.objectIdsChanged = [];
    element.membershipKnown = false;
  }

  return element;
};

/**
 * Prepare a batch of raw stream events: keep entity (containers included), STIX core relationship and sighting
 * events, drop the others (internal relationships, in-pir included), and keep the last state of each element.
 * The stream is ordered, so the last event of an element holds its latest state (a relationship created then
 * deleted in the batch is only deleted). What the events of an element changed accumulates over the batch:
 * attributesChanged is true if any event changed an attribute, objectIdsChanged unites the objects every
 * update added or removed, membershipKnown is true only if it is true for every event. created is true only when
 * the single event of the element in the batch is its create, so that its payload is its creation state (a trash
 * restore is a create event too, after the delete in the same batch).
 *
 * @param events The stream events of the batch, in stream order.
 * @returns One element per element id, with the payload of its last event.
 */
export const prepareBatch = (events: SseEvent<DataEvent>[]): BatchElement[] => {
  const elements = new Map<string, BatchElement>();
  events.forEach((event) => {
    const element = toBatchElement(event);
    if (!element) {
      return;
    }
    const previous = elements.get(element.id);
    if (previous) {
      // More than one event in the batch: never created-only, even when the last one is a create (a trash restore).
      element.created = false;
      element.attributesChanged = previous.attributesChanged || element.attributesChanged;
      if (element.objectIdsChanged) {
        element.objectIdsChanged = [...new Set([
          ...(previous.objectIdsChanged ?? []),
          ...element.objectIdsChanged,
        ])];
      }
      if (element.membershipKnown !== undefined) {
        element.membershipKnown = (previous.membershipKnown ?? false) && element.membershipKnown;
      }
    }
    elements.set(element.id, element);
  });

  return [...elements.values()];
};

/**
 * Tell if an entity identified by a STIX standard id may fit one of the entity types to flag, from its id prefix alone.
 * The prefix is only a first sort (threat-actor-- covers two OpenCTI types, identity-- several): the exact type
 * is checked once the entity is loaded. An unknown prefix is kept.
 *
 * @param standardId The STIX standard id.
 * @param entityTypesToFlag The entity types to flag of every criterion.
 * @returns False only if no entity type to flag can fit the prefix.
 */
const mayFitEntityTypesToFlag = (standardId: string, entityTypesToFlag: string[]): boolean => {
  const [prefix] = standardId.split('--');
  const converted: string | string[] = convertStixToInternalTypes(prefix);

  // An abstract type with its parents (identity, threat-actor, location...): an entity type to flag fits if it is
  // that type, one of its parents or one of its children.
  if (Array.isArray(converted)) {
    const [prefixType, ...parentTypes] = converted;

    return entityTypesToFlag.some((entityTypeToFlag) => entityTypeToFlag === prefixType
      || parentTypes.includes(entityTypeToFlag)
      || schemaTypesDefinition.isTypeIncludedIn(entityTypeToFlag, prefixType));
  }

  return !isStixCoreObject(converted)
    || isTypeMatching(converted, entityTypesToFlag);
};

/**
 * Collect the candidates of a batch: the entity of each (not deleted) entity or container element, both ends of
 * each relationship or sighting element, and, when some criterion has a container rule, the objects of each
 * container element (all its objects when an attribute changed or on create/delete, plus the added and removed
 * ones). Candidates whose type fits no criterion's entity_types_to_flag (parent types followed) are dropped.
 * Container objects are returned as standard ids, prefiltered on their STIX prefix, to be resolved by the caller.
 *
 * @param elements The batch elements.
 * @param pir The PIR.
 * @returns The direct candidates by internal id, and the standard ids of the container objects.
 */
export const collectCandidates = (elements: BatchElement[], pir: ParsedPir) => {
  const entityTypesToFlag = [...new Set(pir.pir_criteria.flatMap((criterion) => criterion.entity_types_to_flag))];
  const hasContainerRule = pir.pir_criteria.some((criterion) => criterion.rules.some((rule) => rule.kind === 'container'));
  const direct = new Map<string, Candidate>();
  const containerObjectStandardIds = new Set<string>();

  /**
   * Add a direct candidate if its type fits some entity type to flag.
   *
   * @param id The internal id of the candidate.
   * @param entityType The OpenCTI type of the candidate.
   */
  const addCandidate = (id: string | undefined, entityType: string | undefined) => {
    if (id && entityType && isTypeMatching(entityType, entityTypesToFlag)) {
      direct.set(id, { id, entityType });
    }
  };

  elements.forEach((element) => {
    if (element.kind === 'relationship' || element.kind === 'sighting') {
      addCandidate(element.fromId, element.fromType);
      addCandidate(element.toId, element.toType);

      return;
    }
    if (!element.deleted) {
      addCandidate(element.id, element.entityType);
    }

    if (element.kind === 'container' && hasContainerRule) {
      containerChangedObjectIds(element)
        .filter((standardId) => mayFitEntityTypesToFlag(standardId, entityTypesToFlag))
        .forEach((standardId) => containerObjectStandardIds.add(standardId));
    }
  });

  return {
    direct,
    containerObjectStandardIds,
  };
};
