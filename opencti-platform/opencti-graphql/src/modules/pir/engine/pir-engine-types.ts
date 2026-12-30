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

import type { StixObject } from '../../../types/stix-2-1-common';
import type { OtherEndReach, SecondStepTrigger } from './pir-engine-second-step';

export type ElementKind = 'entity' | 'relationship' | 'sighting' | 'container';

// The last state of one element (entity, relationship, sighting or container) in a batch of stream events.
export interface BatchElement {
  // Internal id, from the OpenCTI extension of the payload.
  id: string;
  kind: ElementKind;
  // OpenCTI type, from the OpenCTI extension of the payload.
  entityType: string;
  // Delete event, or negative (false positive) sighting: never evidence.
  deleted: boolean;
  // The only event of the element in the batch is its create: its payload is its creation state.
  created: boolean;
  // Payload of the last event of the element in the batch.
  stix: StixObject;
  // Relationships and sightings: internal ids and types of their ends.
  fromId?: string;
  fromType?: string;
  toId?: string;
  toType?: string;
  relationshipType?: string;
  // Containers: standard ids of the objects added or removed by the update events of the batch.
  objectIdsChanged?: string[];
  // Containers: true when every event of the batch was an update whose reverse patch was replayed, so that
  // objectIdsChanged holds every membership change. False on create, delete, or an update without patches.
  membershipKnown?: boolean;
  // False when the events of the batch only changed the objects of the element (always true on create and delete).
  attributesChanged: boolean;
}

// An entity that may now match, or no longer match, a criterion.
export interface Candidate {
  // Internal id.
  id: string;
  // OpenCTI type.
  entityType: string;
  // STIX standard id, when known without a query (container objects are collected by it).
  standardId?: string;
}

// What the engine needs to know about a rule to decide when and how to evaluate it.
export interface RuleProfile {
  // Every filter key in the rule, nested groups included.
  keys: string[];
  // All keys have a STIX tester and none is dynamicFrom, dynamicTo, regardingOf or dynamicRegardingOf.
  payloadAnswerable: boolean;
  // The rule uses a text operator (search, contains, starts_with...): it is never answered from a payload, whatever
  // its other keys.
  hasTextOperator: boolean;
  // Entity rule using only ids and entity_type: the candidate alone answers it.
  idsOnly: boolean;
  // Values of entity_type in a relationship rule.
  relationshipTypes: string[];
  // Relationship rules: every end read by a dynamic key, 'from' for dynamicFrom and 'to' for dynamicTo.
  // An end may be the relationship side: its lookup is then on the end of the entity to flag.
  dynamicEnds: Array<'from' | 'to'>;
  // Relationship types read by regardingOf / dynamicRegardingOf in an entity rule: a relationship of such a type
  // touching the candidate, created or deleted, re-checks the rule.
  regardingOfTypes: string[];
  // Relationship rules: how the rule reaches its entities to flag from the end opposite the relationship side, and the
  // relationships of that end it reads (see readOtherEndReaches).
  otherEndReaches: OtherEndReach[];
  // The relationships of the entity to flag the rule reads: through regardingOf / dynamicRegardingOf in an entity rule,
  // through the dynamic group on the relationship side in a relationship rule (see readEntityToFlagTriggers).
  entityToFlagTriggers: SecondStepTrigger[];
}

// A rule of a PIR, identified by its criterion and its position in the criterion.
export interface RuleRef {
  criterionId: string;
  ruleIndex: number;
}
