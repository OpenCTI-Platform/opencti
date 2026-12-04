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
import { useFormikContext } from 'formik';
import { Button as FdsButton, Icon, Text } from '@filigran/design-system';
import { Box } from '@mui/material';
import Button from '@common/button/Button';
import { useFormatter } from '../../../../components/i18n';
import type { PirCreationFormData, PirItemFormData } from './pir-form-utils';
import { newPirItem } from './pir-items';
import { PirItemCard, PirJoinDivider } from './PirItemCard';

interface PirCriteriaStepProps {
  showErrors: boolean;
}

/**
 * Criteria step of a custom PIR: the rules (joined with OR) and the groups of rules (joined with AND) that flag
 * entities of the flagged types. Each rule or group is a criterion of the PIR.
 *
 * @param props.showErrors The user tried to leave the step: the errors show.
 */
const PirCriteriaStep = ({ showErrors }: PirCriteriaStepProps) => {
  const { t_i18n } = useFormatter();
  const { values, errors, setFieldValue } = useFormikContext<PirCreationFormData>();
  const { items, subject_types: subjectTypes } = values;

  /**
   * Replaces the items of the form.
   *
   * @param next The new items.
   */
  const setItems = (next: PirItemFormData[]) => setFieldValue('items', next);

  /**
   * Writes the default names that changed: the name of the item, the names of the rules of a group.
   *
   * @param index The position of the item.
   * @param name The new name of the item, null when unchanged.
   * @param ruleNames The new names of the rules, null for the unchanged ones.
   */
  const setNames = (index: number, name: string | null, ruleNames: (string | null)[]) => {
    if (name !== null) {
      setFieldValue(`items.${index}.name`, name, false);
    }
    ruleNames.forEach((ruleName, ruleIndex) => {
      if (ruleName !== null) {
        setFieldValue(`items.${index}.rules.${ruleIndex}.name`, ruleName, false);
      }
    });
  };

  return (
    <Box sx={{ display: 'flex', flexDirection: 'column', mt: 3 }}>
      <Text as="div" variant="title-sm" style={{ marginBottom: 4 }}>{t_i18n('Rules')}</Text>
      <Text as="p" variant="content-caption" style={{ marginBottom: 12 }}>
        <Box component="span" sx={{ color: 'text.secondary' }}>
          {t_i18n('Entities are flagged when they match any rule or group: rules are joined with OR. To require several rules at once, put them in a group: rules in a group are joined with AND.')}
        </Box>
      </Text>
      {showErrors && typeof errors.items === 'string' && (
        <Text as="p" variant="content-caption" style={{ marginBottom: 12 }}>
          <Box component="span" sx={{ color: 'error.main' }}>{errors.items}</Box>
        </Text>
      )}
      {items.map((item, index) => (
        <React.Fragment key={item.id}>
          {index > 0 && <PirJoinDivider label={t_i18n('or')} />}
          <PirItemCard
            item={item}
            index={index}
            subjectTypes={subjectTypes}
            showErrors={showErrors}
            onChange={(next) => setItems(items.map((current) => (current.id === item.id ? next : current)))}
            onNames={(name, ruleNames) => setNames(index, name, ruleNames)}
            onRemove={() => setItems(items.filter((current) => current.id !== item.id))}
          />
        </React.Fragment>
      ))}
      <Box sx={{ display: 'flex', gap: 1, mt: 2 }}>
        <FdsButton
          type="button"
          priority="secondary"
          size="sm"
          startIcon={<Icon name="plus" size={16} />}
          onClick={() => setItems([...items, newPirItem('rule')])}
        >
          {t_i18n('Add rule')}
        </FdsButton>
        <Button
          variant="tertiary"
          size="small"
          startIcon={<Icon name="plus" size={16} />}
          onClick={() => setItems([...items, newPirItem('group')])}
        >
          {t_i18n('Add group')}
        </Button>
      </Box>
    </Box>
  );
};

export default PirCriteriaStep;
