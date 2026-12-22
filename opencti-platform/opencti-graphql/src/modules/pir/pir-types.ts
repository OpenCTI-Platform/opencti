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

import type { BasicStoreEntity, BasicStoreRelation, StoreEntity, StoreRelation } from '../../types/store';
import type { StixInternal } from '../../types/stix-2-1-common';
import { type FilterGroup, PirType } from '../../generated/graphql';
import type { AuthorizedMember } from '../../utils/access';

export const ENTITY_TYPE_PIR = 'Pir';
export const PIR_TYPES = Object.values(PirType);

/**
 * The lock of the decisions of a PIR. Every write of its decisions (in batches or one entity at a time) and every
 * deletion of the PIR take it, so a deletion never runs while decisions are written: it waits for the write, then
 * deletes what it wrote. An update of the PIR itself (its stream cursor, its name) does not take it, so it never
 * waits on the decisions.
 *
 * @param pirId The id of the PIR.
 * @returns The id to lock.
 */
export const pirDecisionsLockId = (pirId: string): string => `pir-decisions:${pirId}`;

export type PirRuleKind = 'entity' | 'relationship' | 'container';
export type PirRelationshipSide = 'from' | 'to';

// A rule as stored: its filters are saved as a JSON string.
export interface PirRule {
  kind: PirRuleKind;
  relationship_side?: PirRelationshipSide;
  filters: string;
}

// A criterion as stored.
export interface PirCriterion {
  id: string;
  name: string;
  weight: number;
  entity_types_to_flag: string[];
  mode: 'and' | 'or';
  rules: PirRule[];
}

export interface BasicStoreEntityPir extends BasicStoreEntity {
  name: string;
  pir_type: PirType;
  description: string;
  pir_rescan_days: number;
  pir_criteria: PirCriterion[];
  pir_filters: string;
  // Serialized state of the rescan of the PIR (see PirRescanState).
  pir_rescan?: string;
  lastEventId: string;
  restricted_members: Array<AuthorizedMember>;
}

export interface StoreEntityPir extends StoreEntity {
  name: string;
  pir_type: PirType;
  description: string;
  pir_rescan_days: number;
  pir_criteria: PirCriterion[];
  pir_filters: string;
  // Serialized state of the rescan of the PIR (see PirRescanState).
  pir_rescan?: string;
  lastEventId: string;
  restricted_members: Array<AuthorizedMember>;
}

export interface StixPir extends StixInternal {
  name: string;
}

export interface ParsedPirRule {
  kind: PirRuleKind;
  relationship_side?: PirRelationshipSide;
  filters: FilterGroup;
}

export interface ParsedPirCriterion {
  id: string;
  name: string;
  weight: number;
  entity_types_to_flag: string[];
  mode: 'and' | 'or';
  rules: ParsedPirRule[];
}

export interface ParsedPir {
  id: string;
  name: string;
  pir_type: PirType;
  description: string;
  pir_rescan_days: number;
  // Criteria are sets of rules with a weight,
  // they are used to compute matching score.
  pir_criteria: ParsedPirCriterion[];
  // Filters do not count when computing score, their role
  // is to exclude some data (low confidence for example).
  pir_filters: FilterGroup;
}

export interface PirDependency {
  element_id: string;
  author_id?: string | null;
}

export interface PirExplanation {
  dependencies: PirDependency[];
  criterion: { id: string };
}

export interface BasicStoreRelationPir extends BasicStoreRelation {
  pir_explanation: PirExplanation[];
  pir_score: number;
  authorized_authorities: string[];
}

export interface StoreRelationPir extends StoreRelation, BasicStoreRelationPir {
}

// What to do with the in-pir ref of a source: set it, remove it, or leave it.
export type PirSourceAction = 'set' | 'remove' | 'none';

export interface PirInformation {
  pir_id: string;
  pir_score: number;
  last_pir_score_date: string;
}
