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
export interface ScanSubject extends Candidate {
  // Last update (ISO date) of the entity.
  updatedAt: string;
}

// A listing a scan runs. An entity step lists the entities an entity rule can drive,
// a sweep step lists every entity of its types, for the criteria no entity rule can drive.
export type PirScanStep =
  | {
    kind: 'entity';
    subjectTypes: string[];
    filters: FilterGroup;
    criterionIds: string[];
  }
  | {
    kind: 'sweep';
    subjectTypes: string[];
    criterionIds: string[];
  };

export type PirRescanStatus = 'pending' | 'running' | 'completed' | 'cancelled' | 'failed';

// The state of the rescan of a PIR.
export interface PirRescanState {
  status: PirRescanStatus;
  start_date: string | null;
  requested_at: string;
  started_at: string | null;
  ended_at: string | null;
  // Resume point: the step index in planPirScan(pir) and the listing cursor.
  step: number;
  after: string | null;
  expected: number;
  processed: number;
  flagged: number;
  // Decisions pushed to the queue of the PIR: an entity matching k steps gets k decisions.
  decisions: number;
  // Messages pushed to the queue of the PIR: each holds up to the decisions batch size of decisions.
  published: number;
  unchanged: number;
  out_of_period: number;
  error: string | null;
}
