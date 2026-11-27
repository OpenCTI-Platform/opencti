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

import type { BasicStoreEntityPir } from '../pir-types';
import type { PirRescanState } from './pir-rescan-types';

/**
 * Build the state of a rescan that has just been requested.
 *
 * @param startDate Start of the period to rescan (ISO date), null for no period.
 * @returns A pending state with empty counters.
 */
export const newPirRescanState = (startDate: string | null): PirRescanState => ({
  status: 'pending',
  start_date: startDate,
  requested_at: new Date().toISOString(),
  started_at: null,
  ended_at: null,
  step: 0,
  after: null,
  expected: 0,
  processed: 0,
  flagged: 0,
  decisions: 0,
  published: 0,
  unchanged: 0,
  out_of_period: 0,
  error: null,
});

/**
 * Read the rescan state stored on a PIR.
 *
 * @param pir The stored PIR.
 * @returns The state (decisions and published are 0 when the stored state has none), null when the PIR has never been rescanned.
 */
export const parsePirRescanState = (pir: BasicStoreEntityPir): PirRescanState | null => {
  if (!pir.pir_rescan) {
    return null;
  }

  // A state saved before the decisions or the published counter existed has none: it counts 0.
  return {
    decisions: 0,
    published: 0,
    ...JSON.parse(pir.pir_rescan),
  } as PirRescanState;
};

/**
 * Serialize a rescan state for storage on a PIR.
 *
 * @param state The state to store.
 * @returns The serialized state.
 */
export const serializePirRescanState = (state: PirRescanState): string => JSON.stringify(state);
