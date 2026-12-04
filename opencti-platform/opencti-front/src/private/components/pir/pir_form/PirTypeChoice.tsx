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

import React from 'react';
import { Box } from '@mui/material';
import { alpha } from '@mui/material/styles';
import { Radio, RadioGroup, Text } from '@filigran/design-system';
import { useFormatter } from '../../../../components/i18n';
import type { PirFormType } from './pir-form-utils';

const PIR_TYPE_OPTIONS: { value: PirFormType; label: string; description: string }[] = [
  {
    value: 'THREAT_LANDSCAPE',
    label: 'Threat landscape',
    description: 'Threats that target the locations and sectors you monitor. The same creation and data as today.',
  },
  {
    value: 'THREAT_CUSTOM',
    label: 'Custom PIR',
    description: 'Choose the entity types to flag, then set criteria with advanced search filters.',
  },
];

interface PirTypeChoiceProps {
  value: PirFormType;
  onChange: (type: PirFormType) => void;
}

/**
 * The type of PIR, one card per type: the content of the dialog opening the PIR creation.
 *
 * @param props.value The type chosen.
 * @param props.onChange Receives the type the user picks.
 */
const PirTypeChoice = ({ value, onChange }: PirTypeChoiceProps) => {
  const { t_i18n } = useFormatter();
  const setValue = onChange;

  return (
    <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.5 }}>
      <Text as="div" variant="title-sm" id="pir-type-label">
        {t_i18n('PIR type')}
      </Text>
      <RadioGroup
        aria-labelledby="pir-type-label"
        value={value}
        onValueChange={(type) => setValue(type as PirFormType)}
        style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: 12 }}
      >
        {PIR_TYPE_OPTIONS.map((option) => (
          // The whole card selects its type; the radio inside keeps the keyboard access.
          <Box
            key={option.value}
            onClick={() => setValue(option.value)}
            sx={{
              border: '1px solid',
              borderColor: value === option.value ? 'primary.main' : 'divider',
              bgcolor: value === option.value ? (theme) => alpha(theme.palette.primary.main, 0.08) : undefined,
              borderRadius: 1,
              p: 2,
              cursor: 'pointer',
            }}
          >
            <Radio
              value={option.value}
              label={t_i18n(option.label)}
              description={t_i18n(option.description)}
            />
          </Box>
        ))}
      </RadioGroup>
    </Box>
  );
};

export default PirTypeChoice;
