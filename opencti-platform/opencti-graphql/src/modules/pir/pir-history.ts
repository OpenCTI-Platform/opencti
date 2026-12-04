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

import { v4 as uuidv4 } from 'uuid';
import type { AuthContext } from '../../types/user';
import { type AuthorizedMember, SYSTEM_USER } from '../../utils/access';
import { elIndexElements } from '../../database/engine';
import { INDEX_HISTORY } from '../../database/utils';
import { BASE_TYPE_ENTITY } from '../../schema/general';
import { generateStandardId } from '../../schema/identifier';
import { ENTITY_TYPE_HISTORY } from '../../schema/internalObject';
import { ENTITY_TYPE_PIR } from './pir-types';

// The configuration fields an edit of a PIR can change, in the order the history lists them.
export const PIR_HISTORY_FIELDS = ['name', 'description', 'pir_rescan_days', 'pir_criteria'];

// What a history entry of a PIR says, besides the PIR it is about.
interface PirHistoryEntryData {
  message: string;
  pir_changed_fields?: string[];
  pir_removed_count?: number;
  pir_removed_ids?: string[];
}

interface PirHistorySubject {
  internal_id: string;
  name: string;
  restricted_members?: AuthorizedMember[] | null;
}

/**
 * Keep the configuration fields among the edited keys of a PIR.
 *
 * @param keys The edited keys.
 * @returns The changed configuration fields, in the order of PIR_HISTORY_FIELDS.
 */
export const pirChangedFields = (keys: string[]): string[] => PIR_HISTORY_FIELDS.filter((field) => keys.includes(field));

/**
 * Build a history entry about the PIR itself, read through its logs (context_data.pir_ids).
 *
 * @param pir The PIR.
 * @param userId Who made the change.
 * @param contextData What the entry says.
 * @param date When it happened.
 * @returns The entry to index.
 */
const buildPirHistoryEntry = (pir: PirHistorySubject, userId: string, contextData: PirHistoryEntryData, date: Date) => {
  const internalId = uuidv4();
  return {
    _index: INDEX_HISTORY,
    internal_id: internalId,
    standard_id: generateStandardId(ENTITY_TYPE_HISTORY, { internal_id: internalId }),
    base_type: BASE_TYPE_ENTITY,
    created_at: date,
    updated_at: date,
    entity_type: ENTITY_TYPE_HISTORY,
    event_type: 'mutation',
    event_scope: 'update',
    user_id: userId,
    group_ids: [],
    organization_ids: [],
    timestamp: date.toISOString(),
    restricted_members: pir.restricted_members ?? [],
    context_data: {
      id: pir.internal_id,
      entity_id: pir.internal_id,
      entity_type: ENTITY_TYPE_PIR,
      entity_name: pir.name,
      pir_ids: [pir.internal_id],
      ...contextData,
    },
  };
};

/**
 * Build the history entry of an edit of a PIR, listing the fields that changed.
 *
 * @param pir The PIR, after the edit.
 * @param userId Who edited it.
 * @param changedFields The changed configuration fields.
 * @param date When it was edited.
 * @returns The entry to index.
 */
export const buildPirEditHistoryEntry = (pir: PirHistorySubject, userId: string, changedFields: string[], date: Date) => {
  return buildPirHistoryEntry(pir, userId, {
    message: `updates the PIR: ${changedFields.join(', ')}`,
    pir_changed_fields: changedFields,
  }, date);
};

/**
 * Build the history entry of the end of a re-check of the flagged entities, listing the entities it removed.
 *
 * @param pir The PIR.
 * @param userId Who ran the check.
 * @param result How many entities the check removed, and the ids of the first ones.
 * @param date When it ended.
 * @returns The entry to index.
 */
export const buildPirRecheckHistoryEntry = (
  pir: PirHistorySubject,
  userId: string,
  result: { removed: number; removed_ids: string[] },
  date: Date,
) => {
  return buildPirHistoryEntry(pir, userId, {
    message: `finished checking the look-back period, ${result.removed} ${result.removed === 1 ? 'entity' : 'entities'} removed`,
    pir_removed_count: result.removed,
    pir_removed_ids: result.removed_ids,
  }, date);
};

/**
 * Write a history entry of a PIR.
 *
 * @param context To call internal stuff.
 * @param entry The entry, from buildPirEditHistoryEntry or buildPirRecheckHistoryEntry.
 */
export const writePirHistoryEntry = async (context: AuthContext, entry: ReturnType<typeof buildPirHistoryEntry>) => {
  await elIndexElements(context, SYSTEM_USER, ENTITY_TYPE_HISTORY, [entry]);
};
