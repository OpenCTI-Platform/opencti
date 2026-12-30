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

import { Field, useFormikContext } from 'formik';
import React from 'react';
import ConfidenceField from '@components/common/form/ConfidenceField';
import ComboboxField from '../../../../components/ComboboxField';
import MarkdownField from '../../../../components/fields/markdownField/MarkdownField';
import { useFormatter } from '../../../../components/i18n';
import { fieldSpacingContainerStyle } from '../../../../utils/field';
import TextField from '../../../../components/TextField';
import SelectFieldFds, { SelectItem } from '../../../../components/fields/SelectFieldFds';
import { Stack } from '@mui/material';
import useAuth from '../../../../utils/hooks/useAuth';
import { PirCreationFormData } from './pir-form-utils';
import { emptyFilterGroup } from '../../../../utils/filters/filtersUtils';

/**
 * General settings step of the PIR creation form: name, description and rescan period,
 * plus the entity types to flag and the minimum confidence of a custom PIR.
 */
const PirCreationFormGeneralSettings = () => {
  const { t_i18n } = useFormatter();
  const { values, setValues } = useFormikContext<PirCreationFormData>();
  const { schema } = useAuth();
  const entityTypes = [...schema.sdos, ...schema.scos].map((type) => type.id);

  /**
   * Sets the flagged types and empties the filters of the entity and relationship rules:
   * the ones offered, and accepted by the API, depend on those types.
   * Both are set at once, so the form is not validated against the previous types.
   */
  const changeFlaggedTypes = (_: string, types: string[]) => {
    setValues({
      ...values,
      entity_types_to_flag: types,
      criteria: values.criteria.map((criterion) => ({
        ...criterion,
        rules: criterion.rules.map((rule) => (
          rule.kind === 'container' ? rule : { ...rule, filters: emptyFilterGroup }
        )),
      })),
    });
  };

  return (
    <>
      <Stack className="mt-5" direction="row" spacing={2}>
        <Field
          name="name"
          required
          component={TextField}
          variant="outlined"
          label={t_i18n('Name')}
        />
        <div style={{marginTop: 2}}>
          <Field
            component={SelectFieldFds}
            required
            variant="outlined"
            name="pir_rescan_days"
            label={t_i18n('Historic look back')}
            fullWidth={true}
            numeric
            className="w-80"
          >
            <SelectItem value="0">{t_i18n('No rescan')}</SelectItem>
            <SelectItem value="1">{t_i18n('1 day')}</SelectItem>
            <SelectItem value="30">{t_i18n('1 month')}</SelectItem>
            <SelectItem value="182">{t_i18n('6 months')}</SelectItem>
          </Field>
        </div>
      </Stack>
      <Field
        component={MarkdownField}
        name="description"
        label={t_i18n('Description')}
        rows="4"
        style={fieldSpacingContainerStyle}
      />
      {values.pir_type === 'THREAT_CUSTOM' && (
        <>
          <Field
            component={ComboboxField}
            name="entity_types_to_flag"
            multiple
            required
            label={t_i18n('Flagged types')}
            onInternalChange={changeFlaggedTypes}
            options={entityTypes}
            getOptionLabel={(type: string) => t_i18n(`entity_${type}`)}
            isOptionEqualToValue={(option: string, value: string) => option === value}
            style={fieldSpacingContainerStyle}
          />
          <div style={{ overflow: 'hidden' }}>
            <ConfidenceField
              name="confidence"
              label={t_i18n('Minimum confidence of the relationship')}
              containerStyle={fieldSpacingContainerStyle}
              helperText={t_i18n('Pir confidence...')}
            />
          </div>
        </>
      )}
    </>
  );
};

export default PirCreationFormGeneralSettings;
