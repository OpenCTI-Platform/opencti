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

import React, { useMemo, useRef, useState } from 'react';
import { Field, FieldArray, useField, useFormikContext } from 'formik';
import { Box, FormHelperText, FormLabel } from '@mui/material';
import { AddOutlined, DeleteOutlined } from '@mui/icons-material';
import { IconButton, Radio, RadioGroup, Text } from '@filigran/design-system';
import Button from '@common/button/Button';
import ComboboxField from '../../../../components/ComboboxField';
import TextField from '../../../../components/TextField';
import { useFormatter } from '../../../../components/i18n';
import useSchema from '../../../../utils/hooks/useSchema';
import { emptyPirRuleFormData, PirCreationFormData, PirCriterionFormData } from './pir-form-utils';
import PirRuleField from './PirRuleField';

/**
 * Gives a stable React key to each item of a list the user can add to and remove from,
 * so that removing an item does not hand its local state (e.g. a rule's filters) to the next one.
 *
 * @param initialCount Number of items when the list is first rendered.
 * @returns The keys, in the order of the items, and the functions to add or remove one.
 */
export const useListKeys = (initialCount: number) => {
  const nextKey = useRef(initialCount);
  const [keys, setKeys] = useState<number[]>(() => Array.from(
    { length: initialCount },
    (_, index) => index,
  ));

  /**
   * Adds a key at the end of the list.
   */
  const addKey = () => {
    const key = nextKey.current;
    nextKey.current += 1;
    setKeys((previous) => [...previous, key]);
  };

  /**
   * Removes the key at the given position.
   *
   * @param index Position of the removed item.
   */
  const removeKey = (index: number) => {
    setKeys((previous) => previous.filter((_, position) => position !== index));
  };

  return {
    keys,
    addKey,
    removeKey,
  };
};

interface PirCriterionFieldProps {
  index: number;
  onRemove?: () => void;
}

/**
 * One criterion of a PIR: its weight, its subject types, its AND/OR mode and its rules.
 *
 * @param props.index Position of the criterion in the `criteria` of the form.
 * @param props.onRemove Removes the criterion, the remove button is hidden when not given.
 */
const PirCriterionField = ({
  index,
  onRemove,
}: PirCriterionFieldProps) => {
  const { t_i18n } = useFormatter();
  const { availableEntityTypes } = useSchema();
  const { setFieldValue } = useFormikContext<PirCreationFormData>();

  const name = `criteria.${index}`;
  const [{ value: criterion }] = useField<PirCriterionFormData>(name);
  const [, rulesMeta] = useField(`${name}.rules`);
  const {
    keys: ruleKeys,
    addKey: addRuleKey,
    removeKey: removeRuleKey,
  } = useListKeys(criterion.rules.length);

  // SDOs (containers included) and SCOs: the types the backend accepts as subjects.
  const subjectTypeGroups = useMemo(() => new Map(
    availableEntityTypes
      .filter(({ type }) => type !== 'entity_Stix-Meta-Objects')
      .map(({ id, type }) => [id, type]),
  ), [availableEntityTypes]);
  const subjectTypeOptions = [...subjectTypeGroups.keys()];

  return (
    <Box
      sx={{
        display: 'flex',
        flexDirection: 'column',
        gap: 2,
        padding: 2,
        border: '1px solid',
        borderColor: 'divider',
        borderRadius: 1,
      }}
    >
      <Box
        sx={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
        }}
      >
        <Text
          variant="title-xs"
          as="h4"
          style={{ margin: 0 }}
        >
          {`${t_i18n('Criterion')} ${index + 1}`}
        </Text>
        {onRemove && (
          <IconButton
            variant="default"
            priority="tertiary"
            aria-label={t_i18n('Remove criterion')}
            onClick={onRemove}
            icon={<DeleteOutlined fontSize="small" />}
          />
        )}
      </Box>

      <Field
        component={TextField}
        variant="outlined"
        name={`${name}.weight`}
        label={t_i18n('Weight')}
        type="number"
        required
        fullWidth
      />

      <Field
        component={ComboboxField}
        name={`${name}.subject_types`}
        label={t_i18n('Subject types')}
        options={subjectTypeOptions}
        getOptionLabel={(type: string) => t_i18n(`entity_${type}`)}
        groupBy={(type: string) => t_i18n(subjectTypeGroups.get(type) ?? '')}
        multiple
        required
      />

      <Box>
        <FormLabel
          sx={{
            fontSize: 12,
          }}
        >
          {t_i18n('Rules matching')}
        </FormLabel>
        <RadioGroup
          aria-label={t_i18n('Rules matching')}
          name={`${name}.mode`}
          orientation="horizontal"
          value={criterion.mode}
          onValueChange={(mode) => setFieldValue(`${name}.mode`, mode)}
        >
          <Radio
            value="and"
            label={t_i18n('All rules (AND)')}
          />
          <Radio
            value="or"
            label={t_i18n('Any rule (OR)')}
          />
        </RadioGroup>
      </Box>

      <FieldArray
        name={`${name}.rules`}
        render={(arrayHelpers) => (
          <>
            {criterion.rules.map((_, ruleIndex) => (
              <PirRuleField
                key={ruleKeys[ruleIndex]}
                name={`${name}.rules.${ruleIndex}`}
                subjectTypes={criterion.subject_types}
                onRemove={criterion.rules.length > 1
                  ? () => {
                      removeRuleKey(ruleIndex);
                      arrayHelpers.remove(ruleIndex);
                    }
                  : undefined}
              />
            ))}
            {typeof rulesMeta.error === 'string' && (
              <FormHelperText error>
                {rulesMeta.error}
              </FormHelperText>
            )}
            <Box>
              <Button
                variant="secondary"
                size="small"
                startIcon={<AddOutlined fontSize="small" />}
                onClick={() => {
                  addRuleKey();
                  arrayHelpers.push(emptyPirRuleFormData());
                }}
              >
                {t_i18n('Add rule')}
              </Button>
            </Box>
          </>
        )}
      />
    </Box>
  );
};

export default PirCriterionField;
