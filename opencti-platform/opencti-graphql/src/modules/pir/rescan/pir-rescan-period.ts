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

import type { Evidence } from '../engine/pir-engine-evaluate';
import type { ScanEntityToFlag } from './pir-rescan-types';

const DAY_MS = 24 * 3600 * 1000;

/**
 * Compute the start of the rescan period: the creation date of the PIR minus its rescan days.
 *
 * @param pir The PIR creation date and number of days to rescan.
 * @returns The start of the period (ISO date, UTC).
 */
export const pirRescanPeriodStart = (pir: { created_at: Date | string; pir_rescan_days: number }): string => {
  return new Date(new Date(pir.created_at).getTime() - pir.pir_rescan_days * DAY_MS).toISOString();
};

/**
 * Tell if a match is in the rescan period: one of its evidence objects other than the entity itself was updated
 * at or after the start date, or the entity is its own evidence (an entity rule holds) and was updated at or after it.
 * An evidence object without a date is never a reason to drop a match, it counts as in the period.
 *
 * @param entityToFlag The matched entity.
 * @param evidence The evidence of the match, from every satisfied rule.
 * @param periodStart The start of the period (ISO date).
 * @returns True when the match is in the period.
 */
export const isMatchInPeriod = (entityToFlag: ScanEntityToFlag, evidence: Evidence[], periodStart: string): boolean => {
  const start = new Date(periodStart).getTime();

  return evidence.some((item) => {
    if (item.elementId === entityToFlag.id) {
      return new Date(entityToFlag.updatedAt).getTime() >= start;
    }

    return item.updatedAt === undefined
      || new Date(item.updatedAt).getTime() >= start;
  });
};
