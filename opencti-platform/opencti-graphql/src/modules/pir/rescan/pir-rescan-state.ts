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
import { PIR_RESCAN_STATUSES, type PirRescanState } from './pir-rescan-types';

/**
 * Build the state of a rescan that has just been requested.
 *
 * @param periodStart Start of the period to rescan (ISO date).
 * @param now The request date.
 * @returns A pending state with empty counters.
 */
export const newPirRescanState = (
  periodStart: string,
  now: Date = new Date(),
): PirRescanState => ({
  status: 'pending',
  period_start: periodStart,
  requested_at: now.toISOString(),
  started_at: null,
  ended_at: null,
  step: 0,
  step_count: 0,
  after: null,
  checked: 0,
  flagged: 0,
  unflagged: 0,
  refreshed: 0,
  unchanged: 0,
  out_of_period: 0,
  failures: 0,
  retry_at: null,
  error: null,
});

/**
 * Read the rescan state stored on a PIR.
 *
 * @param pir The stored PIR.
 * @returns The state, null when the PIR has never been rescanned or its stored state is not a JSON object with a known
 * status.
 */
export const parsePirRescanState = (pir: BasicStoreEntityPir): PirRescanState | null => {
  if (!pir.pir_rescan) {
    return null;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(pir.pir_rescan);
  } catch {
    return null;
  }

  const candidate = parsed as { status?: unknown } | null;
  const isState = typeof candidate === 'object'
    && candidate !== null
    && !Array.isArray(candidate)
    && (PIR_RESCAN_STATUSES as readonly unknown[]).includes(candidate.status);

  return isState
    ? parsed as PirRescanState
    : null;
};

/**
 * Serialize a rescan state for storage on a PIR.
 *
 * @param state The state to store.
 * @returns The serialized state.
 */
export const serializePirRescanState = (state: PirRescanState): string => JSON.stringify(state);
