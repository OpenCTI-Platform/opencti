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

export type PirRuleKind = 'entity' | 'relationship' | 'container';
export type PirSubjectSide = 'from' | 'to';

// A rule as stored: its filters are saved as a JSON string.
export interface PirRule {
  name?: string;
  kind: PirRuleKind;
  subject_side?: PirSubjectSide;
  filters: string;
}

// The side of the flagged entity on the relationship: from = the flagged entity is the source.
export type PirScoringDirection = 'from' | 'to' | 'either';

export interface PirScoringLinkCondition {
  kind: 'link';
  relationship_type: string;
  direction: PirScoringDirection;
  target_ids: string[];
}

// The second hop of a path always goes out of the intermediate entity.
export interface PirScoringPathCondition {
  kind: 'path';
  relationship_type: string;
  direction: PirScoringDirection;
  intermediate_type: string;
  second_relationship_type: string;
  target_ids: string[];
}

// A scoring condition as stored: the filters of a property condition are saved as a JSON string.
export type PirScoringCondition =
  | { kind: 'property'; filters: string }
  | PirScoringLinkCondition
  | PirScoringPathCondition;

export type ParsedPirScoringCondition =
  | { kind: 'property'; filters: FilterGroup }
  | PirScoringLinkCondition
  | PirScoringPathCondition;

// A scoring rule adds (or removes) points to an entity matching its criterion, applies_to_type null = every subject type.
export interface PirScoringRule {
  id: string;
  points: number;
  applies_to_type: string | null;
  condition: PirScoringCondition;
}

export interface ParsedPirScoringRule {
  id: string;
  points: number;
  applies_to_type: string | null;
  condition: ParsedPirScoringCondition;
}

// A criterion as stored. The criteria stored before names and scoring rules existed have neither.
export interface PirCriterion {
  id: string;
  name: string;
  weight: number;
  subject_types: string[];
  mode: 'and' | 'or';
  rules: PirRule[];
  scoring_rules: PirScoringRule[];
}

export interface BasicStoreEntityPir extends BasicStoreEntity {
  name: string;
  pir_type: PirType;
  description: string;
  pir_rescan_days: number;
  pir_criteria: PirCriterion[];
  pir_filters: string;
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
  pir_rescan?: string;
  lastEventId: string;
  restricted_members: Array<AuthorizedMember>;
}

export interface StixPir extends StixInternal {
  name: string;
}

export interface ParsedPirRule {
  name?: string;
  kind: PirRuleKind;
  subject_side?: PirSubjectSide;
  filters: FilterGroup;
}

export interface ParsedPirCriterion {
  id: string;
  name: string;
  weight: number;
  subject_types: string[];
  mode: 'and' | 'or';
  rules: ParsedPirRule[];
  scoring_rules: ParsedPirScoringRule[];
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

interface PirDependency {
  element_id: string;
  author_id?: string | null;
}

export interface PirExplanation {
  dependencies: PirDependency[];
  criterion: { id: string };
  // The scoring rules of the criterion the entity matches, absent on the explanations stored before scoring rules existed.
  scoring_rule_ids: string[];
}

export interface BasicStoreRelationPir extends BasicStoreRelation {
  pir_explanation: PirExplanation[];
  pir_score: number;
  authorized_authorities: string[];
}

export interface StoreRelationPir extends StoreRelation, BasicStoreRelationPir {
}

export interface PirInformation {
  pir_id: string;
  pir_score: number;
  last_pir_score_date: string;
}
