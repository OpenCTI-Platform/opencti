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

import { Field } from 'formik';
import React from 'react';
import MarkdownField from '../../../../components/fields/markdownField/MarkdownField';
import { useFormatter } from '../../../../components/i18n';
import { fieldSpacingContainerStyle } from '../../../../utils/field';
import TextField from '../../../../components/TextField';
import SelectFieldFds, { SelectItem } from '../../../../components/fields/SelectFieldFds';
import { Stack } from '@mui/material';

/**
 * First step of the PIR creation form: name, description and rescan period.
 */
const PirCreationFormGeneralSettings = () => {
  const { t_i18n } = useFormatter();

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
            label={t_i18n('Historic loop back')}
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
    </>
  );
};

export default PirCreationFormGeneralSettings;
