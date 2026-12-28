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

import type { DisseminationListImportConfiguration } from './disseminationList-import-schema';
import type { BasicStoreEntityDisseminationList } from './disseminationList-types';

// A dissemination list in the import format, so the import takes the export back as is. A list without description exports an empty one:
// the import clears the description of the list it overwrites with an empty value (an absent one leaves it), so the export imports back as is
export const exportDisseminationList = (list: BasicStoreEntityDisseminationList): Required<DisseminationListImportConfiguration> => ({
  name: list.name,
  description: list.description ?? '',
  emails: [...(list.emails ?? [])],
});
