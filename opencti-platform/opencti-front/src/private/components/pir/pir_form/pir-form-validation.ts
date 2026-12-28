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

import * as Yup from 'yup';
import { isFilterGroupNotEmpty } from '../../../../utils/filters/filtersUtils';
import type { FilterGroup } from '../../../../utils/filters/filtersHelpers-types';
import { getPirRuleError, PirCreationFormData } from './pir-form-utils';

/** Tell if a filter group, or one of its groups, names a relationship type. */
const hasRelationshipType = (filterGroup: FilterGroup): boolean => (
  filterGroup.filters.some((filter) => filter.key === 'relationship_type' && filter.values.length > 0)
  || filterGroup.filterGroups.some(hasRelationshipType)
);

/**
 * Validation of the PIR creation form. The fields specific to a PIR type are only required for that type.
 *
 * @param t_i18n Translates the error messages.
 * @returns The yup schema of the form.
 */
const pirCreationValidation = (t_i18n: (message: string) => string) => {
  const required = t_i18n('This field is required');
  const locationOrSector = t_i18n('At least 1 location or 1 sector is required');

  return Yup.object().shape({
    pir_type: Yup.string().trim().required(required),
    name: Yup.string().trim().required(required),
    description: Yup.string().nullable(),
    pir_rescan_days: Yup.number().nullable().required(required),
    confidence: Yup.number().integer().required(required),
    entity_types_to_flag: Yup.array().when('pir_type', {
      is: 'THREAT_CUSTOM',
      then: (schema) => schema.min(1, required),
    }),
    criteria: Yup.array().when('pir_type', {
      is: 'THREAT_CUSTOM',
      then: (schema) => schema.min(1, required).of(Yup.object({
        name: Yup.string().trim().required(required),
        rules: Yup.array().min(1, required).of(Yup.object({
          kind: Yup.string(),
          filters: Yup.mixed<FilterGroup>()
            .test(
              'has-condition',
              required,
              (filters) => isFilterGroupNotEmpty(filters),
            )
            .test(
              'can-be-created',
              required,
              (filters) => !filters || getPirRuleError(filters) === null,
            )
            .test(
              'has-relationship-type',
              required,
              (filters, { parent }) => parent.kind !== 'relationship' || (!!filters && hasRelationshipType(filters)),
            ),
        })),
      })),
    }),
    locations: Yup.array().when(['pir_type', 'sectors'], {
      is: (pirType: PirCreationFormData['pir_type'], sectors: unknown[]) => pirType !== 'THREAT_CUSTOM' && sectors?.length === 0,
      then: (schema) => schema.min(1, locationOrSector),
    }),
    sectors: Yup.array().when(['pir_type', 'locations'], {
      is: (pirType: PirCreationFormData['pir_type'], locations: unknown[]) => pirType !== 'THREAT_CUSTOM' && locations?.length === 0,
      then: (schema) => schema.min(1, locationOrSector),
    }),
  }, [['sectors', 'locations']]);
};

export default pirCreationValidation;
