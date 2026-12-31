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

import { Card, Radio, RadioGroup } from '@filigran/design-system';
import { useFormikContext } from 'formik';
import { useFormatter } from '../../../../components/i18n';
import { PirCreationFormData } from './pir-form-utils';
import useHelper from '../../../../utils/hooks/useHelper';

type PirType = NonNullable<PirCreationFormData['pir_type']>;

interface PirTypeOption {
  value: PirType;
  description: string;
}

/**
 * First step of the PIR creation: the type of the PIR, one card per type,
 * which sets the form value `pir_type`.
 */
const PirCreationFormType = () => {
  const { t_i18n } = useFormatter();
  const { values, setValues } = useFormikContext<PirCreationFormData>();
  const { isFeatureEnable } = useHelper();

  /**
   * Sets the type of the PIR and empties the fields that belong to one type only,
   * so nothing chosen for the previous type is sent with the new one.
   */
  const changeType = (pirType: PirType) => {
    if (pirType === values.pir_type) return;
    setValues({
      ...values,
      pir_type: pirType,
      // Fields of a threat landscape PIR.
      locations: [],
      sectors: [],
      // Fields of a custom PIR.
      entity_types_to_flag: [],
      criteria: [],
    });
  };

  const options: PirTypeOption[] = [
    {
      value: 'THREAT_LANDSCAPE',
      description: t_i18n('Threats that target the locations and sectors you monitor. The same creation and data as today.'),
    },
  ];

  if (isFeatureEnable('CUSTOM_PIR')) {
    options.push({
      value: 'THREAT_CUSTOM',
      description: t_i18n('Choose the entity types to flag, then set criteria with advanced search filters.'),
    });
  }

  return (
    <RadioGroup
      name="pir_type"
      value={values.pir_type ?? ''}
      onValueChange={(value) => changeType(value as PirType)}
      aria-label={t_i18n('PIR type')}
      orientation="horizontal"
      className="mt-5"
    >
      {options.map((option) => (
        <Card
          key={option.value}
          elevation={2}
          selected={values.pir_type === option.value}
        >
          <Radio
            value={option.value}
            label={t_i18n(option.value)}
            description={option.description}
          />
        </Card>
      ))}
    </RadioGroup>
  );
};

export default PirCreationFormType;
