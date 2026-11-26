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
import type { ScanSubject } from './pir-rescan-types';

/**
 * Tell if a match is in the rescan period (R1): one of its evidence objects other than the entity itself was updated
 * at or after the start date, or the entity is its own evidence (an entity rule holds) and was updated at or after it.
 * No start date means no period: every match is in. An evidence object without a date is never a reason to drop a
 * match, it counts as in the period.
 *
 * @param subject The matched entity.
 * @param evidence The evidence of the match, from every satisfied rule.
 * @param startDate The start of the period (ISO date), null when the PIR has no period.
 * @returns True when the match is in the period.
 */
export const isMatchInPeriod = (subject: ScanSubject, evidence: Evidence[], startDate: string | null): boolean => {
  if (startDate === null) {
    return true;
  }
  const start = new Date(startDate).getTime();

  return evidence.some((item) => {
    if (item.elementId === subject.id) {
      return new Date(subject.updatedAt).getTime() >= start;
    }

    return item.updatedAt === undefined
      || new Date(item.updatedAt).getTime() >= start;
  });
};
