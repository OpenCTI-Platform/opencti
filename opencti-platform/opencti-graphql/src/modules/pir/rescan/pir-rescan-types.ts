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

import type { FilterGroup } from '../../../generated/graphql';
import type { Candidate } from '../engine/pir-engine-types';

// An entity listed by a scan: a candidate with its last update.
export interface ScanEntityToFlag extends Candidate {
  // Last update (ISO date) of the entity.
  updatedAt: string;
}

// A step of a scan. An entity step lists the entities an entity rule can drive,
// a sweep step lists every entity of its types, for the criteria no entity rule can drive,
// the flagged step lists the entities already flagged, to unflag those that no longer match.
export type PirScanStep =
  | {
    kind: 'entity';
    entityTypesToFlag: string[];
    filters: FilterGroup;
    criterionIds: string[];
  }
  | {
    kind: 'sweep';
    entityTypesToFlag: string[];
    criterionIds: string[];
  }
  | {
    kind: 'flagged';
    criterionIds: string[];
  };

export const PIR_RESCAN_STATUSES = ['pending', 'running', 'completed', 'failed'] as const;
export type PirRescanStatus = typeof PIR_RESCAN_STATUSES[number];

// The state of the rescan of a PIR.
export interface PirRescanState {
  status: PirRescanStatus;
  // Start of the period (ISO date): it gates the new matches only.
  period_start: string;
  requested_at: string;
  started_at: string | null;
  ended_at: string | null;
  // Resume point: the step index in planPirScan(pir) and the listing cursor.
  step: number;
  step_count: number;
  after: string | null;
  checked: number;
  flagged: number;
  unflagged: number;
  refreshed: number;
  unchanged: number;
  out_of_period: number;
  // Consecutive failed attempts, and when the next one may start.
  failures: number;
  retry_at: string | null;
  // Short message of the last failure, never a stack.
  error: string | null;
}
