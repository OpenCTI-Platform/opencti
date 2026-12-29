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

import { PirCustomRuleFormData } from './pir-form-utils';

const RELATIONSHIP_TYPES = ['stix-core-relationship', 'stix-sighting-relationship'];

/**
 * The entity types of the elements the filters of a rule are applied to, they give the filter keys and labels.
 *
 * @param kind The kind of the rule.
 * @param entityTypesToFlag The entity types the PIR flags.
 */
export const getPirRuleEntityTypes = (kind: PirCustomRuleFormData['kind'], entityTypesToFlag: string[]) => {
  if (kind === 'relationship') {
    return RELATIONSHIP_TYPES;
  }

  return kind === 'container' ? ['Container'] : entityTypesToFlag;
};
