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

import { compareUnsorted } from 'js-deep-equals';
import type { AuthContext, AuthUser } from '../../types/user';
import type { EditInput } from '../../generated/graphql';
import { ConfigImportMode, type ConfigImportOptions, type ConfigImportResult } from '../configImport/configImport-types';
import { CONFIG_IMPORT_UNCHANGED_REASON, configImportReasonValue, configImportValidationReason, freeConfigImportName } from '../configImport/configImport-utils';
import { addDisseminationList, fieldPatchDisseminationList, findDisseminationListsByName } from './disseminationList-domain';
import { DISSEMINATION_LIST_NAME_MAX_LENGTH, type DisseminationListImportConfiguration, disseminationListImportSchema } from './disseminationList-import-schema';
import type { BasicStoreEntityDisseminationList } from './disseminationList-types';

// The names the earlier items of the same import (or dry run) take, written or not: the list of a name is imported once per import.
// An overwrite reserves the name it targets, a copy the name it takes
export interface DisseminationListImportOptions extends ConfigImportOptions {
  reservedNames?: Set<string>;
}

export type DisseminationListImportCode = 'invalid' | 'exists' | 'unchanged' | 'ambiguous' | 'duplicate' | 'name_conflict';

export type DisseminationListImportResult = ConfigImportResult<DisseminationListImportConfiguration, DisseminationListImportCode>;

const refused = (
  status: 'failed' | 'skipped',
  code: DisseminationListImportCode,
  reason: string,
  exists: boolean,
  configuration?: DisseminationListImportConfiguration,
): DisseminationListImportResult => {
  return { status, code, reason, exists, configuration };
};

const toAddInput = (data: DisseminationListImportConfiguration, name: string) => ({ name, emails: data.emails, description: data.description ?? undefined });

// The fields an import writes on an existing list. A description that is null or absent leaves the one of the list untouched.
// The emails are the list itself: they replace the ones of the list. Their order is not compared: the recipients of a list are its emails whatever
// their order (they are sent in bcc), and the platform does not store a new order of the same emails (the update of a multiple attribute compares
// them unsorted). An import that only reorders them is unchanged, else it would be reported as an overwrite at every import
const listChanges = (data: DisseminationListImportConfiguration, existing: BasicStoreEntityDisseminationList): EditInput[] => {
  const changes: EditInput[] = [];
  if (data.description !== undefined && data.description !== null && data.description !== (existing.description ?? '')) {
    changes.push({ key: 'description', value: [data.description] });
  }
  if (!compareUnsorted(data.emails, existing.emails ?? [])) {
    changes.push({ key: 'emails', value: data.emails });
  }
  return changes;
};

// The one place where a dissemination list is imported: validates, finds the list by its name and writes it. A refusal is a result, not an error.
// A dry run decides the same result and writes nothing.
// The standard id of a list is random, so its name is its identity: add refuses an existing name, overwrite patches the list that has it,
// else creates it. A name that several lists have is refused, the platform cannot tell which one the import means.
// Copy creates the list under a free name (`name (1)`, ...), whether the name is taken or not: it is never refused for it.
// A name that an earlier item of the same import already took is a duplicate (the platform allows several lists with a name, the export of one
// that has them is a bundle that carries it twice): refused, as the later item would overwrite the list of the earlier one.
export const importDisseminationList = async (
  context: AuthContext,
  user: AuthUser,
  configuration: unknown,
  { mode, dryRun = false, reservedNames }: DisseminationListImportOptions,
): Promise<DisseminationListImportResult> => {
  const parsed = disseminationListImportSchema.safeParse(configuration);
  if (!parsed.success) {
    return refused('failed', 'invalid', configImportValidationReason(parsed.error), false);
  }
  const { data } = parsed;
  if (mode === ConfigImportMode.Copy) {
    const sameName = await findDisseminationListsByName(context, user, data.name);
    // The name of the configuration is read once: the first candidate of a copy is that name
    const isTaken = async (candidate: string) => {
      if (reservedNames?.has(candidate)) {
        return true;
      }
      return (candidate === data.name ? sameName : await findDisseminationListsByName(context, user, candidate)).length > 0;
    };
    const name = await freeConfigImportName(data.name, isTaken, { maxLength: DISSEMINATION_LIST_NAME_MAX_LENGTH });
    if (!name) {
      return refused('failed', 'name_conflict', 'Dissemination list name already exists', sameName.length > 0, data);
    }
    if (dryRun) {
      reservedNames?.add(name);
    } else {
      await addDisseminationList(context, user, toAddInput(data, name));
    }
    // The reason is the name decided by the dry run, with the names the earlier items reserved. The real import has no reservation and reads the platform:
    // if an earlier item failed, the copy can get another name than the one announced
    const reason = name === data.name ? undefined : `Added as "${configImportReasonValue(name)}"`;
    return { status: 'created', exists: sameName.length > 0, configuration: data, reason };
  }
  if (reservedNames?.has(data.name)) {
    // exists is false: the clash is with an earlier item of the bundle, not with a list of the platform. The preview shows the choice
    // between overwrite and copy ("When it already exists") only for an item that exists, so this one is refused without a choice
    return refused('failed', 'duplicate', 'Another dissemination list of the bundle has this name', false, data);
  }
  // The name is reserved before the ambiguity check, on purpose: a later item of the same name is a duplicate of this one, whether the platform has
  // one list of this name or several. Both are refusals
  if (dryRun) {
    reservedNames?.add(data.name);
  }
  const sameName = await findDisseminationListsByName(context, user, data.name);
  if (sameName.length > 1) {
    return refused('failed', 'ambiguous', 'Several dissemination lists have this name', true, data);
  }
  const [existing] = sameName;
  if (!existing) {
    if (!dryRun) {
      await addDisseminationList(context, user, toAddInput(data, data.name));
    }
    return { status: 'created', exists: false, configuration: data };
  }
  if (mode === ConfigImportMode.Add) {
    return refused('failed', 'exists', 'Dissemination list already exists', true, data);
  }
  const changes = listChanges(data, existing);
  if (changes.length === 0) {
    return refused('skipped', 'unchanged', CONFIG_IMPORT_UNCHANGED_REASON, true, data);
  }
  if (!dryRun) {
    await fieldPatchDisseminationList(context, user, existing.id, changes);
  }
  return { status: 'overwritten', exists: true, configuration: data };
};
