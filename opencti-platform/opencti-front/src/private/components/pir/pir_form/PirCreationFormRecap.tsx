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

import { useFormikContext } from 'formik';
import { PirCreationFormData } from './pir-form-utils';
import { Card, CardDescription, Text } from '@filigran/design-system';
import { useFormatter } from '../../../../components/i18n';
import { Stack } from '@mui/material';

interface PirCreationFormRecapProps {
  activeStep: number;
}

const PirCreationFormRecap = ({
  activeStep,
}: PirCreationFormRecapProps) => {
  const { t_i18n } = useFormatter();
  const { values } = useFormikContext<PirCreationFormData>();

  const data = [
    {
      label: t_i18n('PIR Type'),
      value: t_i18n(values.pir_type),
      fromStep: 0,
    },
    {
      label: t_i18n('Flagged types'),
      value: values.entity_types_to_flag.map((v) => t_i18n(`entity_${v}`)).join(', '),
      fromStep: 1,
    },
    {
      label: t_i18n('Criteria'),
      value: values.criteria.length,
      fromStep: 2,
    },
  ];

  return (
    <Card elevation={1} padding={16}>
      <CardDescription>
        {data.map((item) => {
          if (activeStep <= item.fromStep || !item.value) {
            return null;
          }
          return (
            <Stack key={item.label} direction="row" spacing={1} sx={{alignItems: 'center'}}>
              <Text variant="content-compact" className="text-default-secondary">
                {item.label}
              </Text>
              <Text variant="content-base-bold" className="flex-1">
                {item.value}
              </Text>
              <Text variant="content-compact" className="text-default-secondary">
                {t_i18n('Chosen in step {step}', { values: { step: item.fromStep + 1 } })}
              </Text>
            </Stack>
          );
        })}
      </CardDescription>
    </Card>
  );
};

export default PirCreationFormRecap;
