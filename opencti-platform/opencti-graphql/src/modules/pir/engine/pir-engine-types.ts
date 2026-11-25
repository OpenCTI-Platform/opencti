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

export type ElementKind = 'entity' | 'relationship' | 'sighting' | 'container';

// The last state of one element (entity, relationship, sighting or container) in a batch of stream events.
export interface BatchElement {
  // Internal id, from the OpenCTI extension of the payload.
  id: string;
  kind: ElementKind;
  // OpenCTI type, from the OpenCTI extension of the payload.
  entityType: string;
  // Delete event, or negative (false positive) sighting (D21).
  deleted: boolean;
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
  // False when the events of the batch only changed the objects of the element (always true on create and delete).
  attributesChanged: boolean;
}

// An entity that may now match, or no longer match, a criterion.
export interface Candidate {
  // Internal id.
  id: string;
  // OpenCTI type.
  entityType: string;
}

// What the engine needs to know about a rule to decide when and how to evaluate it.
export interface RuleProfile {
  // Every filter key in the rule, nested groups included.
  keys: string[];
  // All keys have a STIX tester and none is dynamicFrom, dynamicTo, regardingOf or dynamicRegardingOf.
  payloadAnswerable: boolean;
  // Entity rule using only ids and entity_type: the candidate alone answers it (D19).
  idsOnly: boolean;
  // Values of entity_type in a relationship rule.
  relationshipTypes: string[];
  // End read by dynamicFrom / dynamicTo, if the rule uses one of them (D24).
  dynamicEnd: 'from' | 'to' | null;
  // Relationship types read by regardingOf / dynamicRegardingOf in an entity rule (absence, D9).
  regardingOfTypes: string[];
}

// A rule of a PIR, identified by its criterion and its position in the criterion.
export interface RuleRef {
  criterionId: string;
  ruleIndex: number;
}
