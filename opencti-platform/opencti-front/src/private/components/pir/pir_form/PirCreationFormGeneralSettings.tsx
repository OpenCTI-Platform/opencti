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

import { Tooltip, TooltipContent, TooltipTrigger } from '@filigran/design-system';
import { Field } from 'formik';
import { Box } from '@mui/material';
import React, { useMemo } from 'react';
import ConfidenceField from '@components/common/form/ConfidenceField';
import LocationField from '@components/common/form/LocationField';
import SectorField from '@components/common/form/SectorField';
import TextareaField from '../../../../components/TextareaField';
import ComboboxField from '../../../../components/ComboboxField';
import { useFormatter } from '../../../../components/i18n';
import { fieldSpacingContainerStyle } from '../../../../utils/field';
import useSchema from '../../../../utils/hooks/useSchema';
import TextField from '../../../../components/TextField';
import SelectFieldFds, { SelectItem } from '../../../../components/fields/SelectFieldFds';
import type { PirFormType } from './pir-form-utils';

// The look-back periods the user can pick (days).
const PIR_LOOK_BACK_OPTIONS = [
  { value: 0, label: 'No rescan' },
  { value: 1, label: '1 day' },
  { value: 30, label: '30 days' },
  { value: 182, label: '6 months' },
];

interface PirCreationFormGeneralSettingsProps {
  pirType: PirFormType;
  // Edit: the flagged types of a threat landscape PIR show, disabled, and the minimum confidence is read-only.
  mode?: 'create' | 'edit';
}

/**
 * General settings step of the PIR creation form: name and look-back period, description, then the flagged entity
 * types of a custom PIR, or the targeted locations and sectors and the minimum confidence of a threat landscape PIR
 * (a custom PIR keeps the default minimum confidence).
 *
 * In edit mode, the fixed flagged types of a threat landscape PIR show disabled, and the minimum confidence, which an
 * edit does not change, is read-only.
 *
 * @param props.pirType The type of the PIR created.
 * @param props.mode Create (default) or edit.
 */
const PirCreationFormGeneralSettings = ({ pirType, mode = 'create' }: PirCreationFormGeneralSettingsProps) => {
  const isEdit = mode === 'edit';
  const { t_i18n } = useFormatter();
  const { availableEntityTypes } = useSchema();

  // SDOs (containers included) and SCOs: the types the backend accepts as flagged types.
  const subjectTypeGroups = useMemo(() => new Map(
    availableEntityTypes
      .filter(({ type }) => type !== 'entity_Stix-Meta-Objects')
      .map(({ id, type }) => [id, type]),
  ), [availableEntityTypes]);

  return (
    <>
      <Box sx={{ display: 'grid', gridTemplateColumns: 'minmax(0, 2fr) minmax(0, 1fr)', gap: 2, alignItems: 'start' }}>
        <Field
          name="name"
          required
          component={TextField}
          variant="outlined"
          label={t_i18n('Name')}
        />
        <Field
          component={SelectFieldFds}
          variant="outlined"
          name="pir_rescan_days"
          label={t_i18n('Historic look back')}
          fullWidth={true}
          containerstyle={{ width: '100%' }}
          numeric
        >
          {PIR_LOOK_BACK_OPTIONS.map(({ value, label }) => (
            <SelectItem key={value} value={String(value)}>{t_i18n(label)}</SelectItem>
          ))}
        </Field>
      </Box>
      <Box sx={{ mt: 2 }}>
        <Field
          component={TextareaField}
          name="description"
          label={t_i18n('Description')}
          minRows={3}
          resize="vertical"
        />
      </Box>
      {pirType === 'THREAT_CUSTOM' && (
        <Box sx={{ mt: 2, width: '66.6%' }}>
          <Field
            component={ComboboxField}
            name="subject_types"
            label={t_i18n('Flagged types')}
            placeholder={t_i18n('Add a type...')}
            options={[...subjectTypeGroups.keys()]}
            getOptionLabel={(type: string) => t_i18n(`entity_${type}`)}
            groupBy={(type: string) => t_i18n(subjectTypeGroups.get(type) ?? '')}
            multiple
            required
          />
        </Box>
      )}
      {pirType === 'THREAT_LANDSCAPE' && isEdit && (
        <Tooltip>
          <TooltipTrigger asChild>
            <div style={fieldSpacingContainerStyle}>
              <Field
                component={ComboboxField}
                name="subject_types"
                label={t_i18n('Flagged entity types')}
                options={[...subjectTypeGroups.keys()]}
                getOptionLabel={(type: string) => t_i18n(`entity_${type}`)}
                multiple
                disabled
              />
            </div>
          </TooltipTrigger>
          <TooltipContent>
            {t_i18n("Flagged entity types can't be changed for this PIR type")}
          </TooltipContent>
        </Tooltip>
      )}
      {pirType === 'THREAT_LANDSCAPE' && (
        <>
          <LocationField
            name="locations"
            label={t_i18n('Targeted locations')}
            containerStyle={fieldSpacingContainerStyle}
            helperText={t_i18n('Pir targeted locations...')}
          />
          <SectorField
            name="sectors"
            label={t_i18n('Targeted industries')}
            containerStyle={fieldSpacingContainerStyle}
            helperText={t_i18n('Pir targeted sectors...')}
          />
        </>
      )}
      {pirType === 'THREAT_LANDSCAPE' && (
        <div style={{ overflow: 'hidden' }}>
          <ConfidenceField
            name="confidence"
            label={t_i18n('Minimum confidence of the relationship')}
            containerStyle={fieldSpacingContainerStyle}
            helperText={t_i18n('Pir confidence...')}
            disabled={isEdit}
          />
        </div>
      )}
    </>
  );
};

export default PirCreationFormGeneralSettings;
