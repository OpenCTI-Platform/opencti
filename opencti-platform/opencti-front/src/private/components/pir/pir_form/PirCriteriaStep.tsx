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

import React, { useEffect } from 'react';
import { useFormikContext } from 'formik';
import { Button, Chip, Icon, Text } from '@filigran/design-system';
import { Box } from '@mui/material';
import { useFormatter } from '../../../../components/i18n';
import type { PirCreationFormData, PirItemFormData } from './pir-form-utils';
import { newPirItem } from './pir-items';
import { PirItemCard, PirJoinDivider, pirItemElementId } from './PirItemCard';

interface PirCriteriaStepProps {
  showErrors: boolean;
  // Coming back from the review to edit this item: the step scrolls to it.
  focusItemId?: string | null;
}

/**
 * Criteria step of a custom PIR: its type and the types it flags (locked, chosen in the general settings), then the
 * rules (joined with OR) and the groups of rules (joined with AND) that flag entities of the flagged types. Each rule
 * or group is a criterion of the PIR.
 *
 * @param props.showErrors The user tried to leave the step: the errors show.
 * @param props.focusItemId The item to scroll to when the step opens.
 */
const PirCriteriaStep = ({ showErrors, focusItemId = null }: PirCriteriaStepProps) => {
  const { t_i18n } = useFormatter();
  const { values, errors, setFieldValue } = useFormikContext<PirCreationFormData>();
  const { items, subject_types: subjectTypes } = values;

  useEffect(() => {
    if (focusItemId) {
      document.getElementById(pirItemElementId(focusItemId))?.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }
  }, [focusItemId]);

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

  const typeLabels = subjectTypes.map((type) => t_i18n(`entity_${type}`));

  return (
    <Box sx={{ display: 'flex', flexDirection: 'column' }}>
      <Box
        sx={{
          display: 'flex',
          alignItems: 'center',
          gap: 1.5,
          px: 1.75,
          py: 1.25,
          mb: 2.5,
          borderRadius: 1,
          bgcolor: 'action.hover',
        }}
      >
        <Text as="span" variant="content-caption">
          <Box component="span" sx={{ color: 'text.secondary' }}>{t_i18n('PIR type')}</Box>
        </Text>
        <Text as="span" variant="content-compact-bold">{t_i18n('Custom PIR')}</Text>
        <Box sx={{ flex: 1 }} />
        <Text as="span" variant="content-caption">
          <Box component="span" sx={{ color: 'text.secondary' }}>{t_i18n('Chosen in step 1, General settings')}</Box>
        </Text>
      </Box>
      <Text as="div" variant="title-sm" style={{ marginBottom: 8 }}>{t_i18n('What this PIR flags')}</Text>
      <Text as="p" variant="content-caption" style={{ marginBottom: 8 }}>
        <Box component="span" sx={{ color: 'text.secondary' }}>
          {t_i18n('Custom PIRs flag {types}. Each rule below describes which entities to flag.', { values: { types: typeLabels.join(', ') } })}
        </Box>
      </Text>
      <Box sx={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 1, mb: 3 }}>
        <Text as="span" variant="content-compact">{t_i18n('Flag')}</Text>
        {typeLabels.map((label) => (
          <Chip key={label} label={label} startIcon={<Icon name="lock" size={16} aria-hidden />} />
        ))}
      </Box>
      <Text as="div" variant="title-sm" style={{ marginBottom: 8 }}>{t_i18n('Rules')}</Text>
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
        <Button
          type="button"
          priority="secondary"
          size="sm"
          startIcon={<Icon name="plus" size={16} />}
          onClick={() => setItems([...items, newPirItem('rule')])}
        >
          {t_i18n('Add rule')}
        </Button>
        <Button
          type="button"
          priority="tertiary"
          size="sm"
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
