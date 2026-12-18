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

import { z } from 'zod';
import { emailChecker } from '../../utils/syntax';
import { MAX_DISSEMINATION_LIST_SIZE } from './disseminationList-constants';

// At most 512 characters: the name is indexed as a keyword up to there, a longer one could not be found again and would be added at every import
export const DISSEMINATION_LIST_NAME_MAX_LENGTH = 512;

// The rules of a dissemination list to import, whatever the source (a configuration preset): the ones of the disseminationListAdd mutation
// and of its checks of the emails, strict, unknown keys are rejected. The values are trimmed, as the engine trims every string it stores:
// a value compared with the stored one must be the one that will be stored. The name is the identity of the list at import.
export const disseminationListImportSchema = z.strictObject({
  // The standard id of a dissemination list is random: it is not part of the configuration
  name: z.string().trim()
    .min(2, 'Name must have at least 2 characters')
    .max(DISSEMINATION_LIST_NAME_MAX_LENGTH, `Name must have at most ${DISSEMINATION_LIST_NAME_MAX_LENGTH} characters`),
  // Absent or null: a new list has none, an existing one keeps its own
  description: z.string().trim().nullable().optional(),
  // The recipients of the list: an overwrite replaces them as a whole. Their order is not compared, so a bundle that only reorders them is unchanged
  emails: z.array(z.string().trim().regex(emailChecker, 'Emails are not correctly formatted'))
    .max(MAX_DISSEMINATION_LIST_SIZE, `You cannot have more than ${MAX_DISSEMINATION_LIST_SIZE} e-mail addresses`),
});

export type DisseminationListImportConfiguration = z.infer<typeof disseminationListImportSchema>;
