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
import { Button, Icon, Text } from '@filigran/design-system';
import { Box } from '@mui/material';
import { alpha } from '@mui/material/styles';
import { useFormatter } from '../../../../components/i18n';
import { useAvailableFilterKeysForEntityTypes } from '../../../../utils/filters/filtersUtils';
import PirCriteriaDisplay from '../PirCriteriaDisplay';
import type { PirCreationFormData } from './pir-form-utils';
import { criteriaInputToDisplay, itemsToCriteria, rulesWithUnavailableKeys, sentItemName } from './pir-items';
import { ruleFilterEntityTypes } from './PirRuleField';
import { PIR_LOOK_BACK_OPTIONS } from './PirCreationFormGeneralSettings';
import { PirJoinDivider } from './PirItemCard';
import { type PirScoringRuleFormData, staleScoringRules } from './pir-scoring-rules';
import { THREAT_LANDSCAPE_SUBJECT_TYPES, threatLandscapeToCriteria } from './pir-threat-landscape';
import { usePirRelationSchema, usePirScoringRuleSentence } from './PirScoringRuleEditor';

/**
 * The scoring rules of a criterion, one sentence each (its points included).
 *
 * @param props.rules The scoring rules.
 * @param props.flaggedTypes The flagged types: a rule no longer applying to them is marked.
 */
const PirReviewScoringRules = ({ rules, flaggedTypes }: { rules: PirScoringRuleFormData[]; flaggedTypes: string[] }) => {
  const { t_i18n } = useFormatter();
  const sentence = usePirScoringRuleSentence();
  const { allTypes, mapping } = usePirRelationSchema();
  const stale = staleScoringRules([{ id: 'criterion', scoring_rules: rules }], flaggedTypes, allTypes, mapping).criterion ?? [];
  if (rules.length === 0) {
    return null;
  }
  return (
    <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.5, mt: 1.5 }}>
      <Text as="span" variant="content-caption">
        <Box component="span" sx={{ color: 'text.secondary' }}>{t_i18n('Scoring rules')}</Box>
      </Text>
      {rules.map((rule) => (
        <Box key={rule.id}>
          <Text as="div" variant="content-compact">{sentence(rule)}</Text>
          {stale.includes(rule.id) && (
            <Text as="div" variant="content-caption">
              <Box component="span" sx={{ color: 'error.main' }}>{t_i18n('This scoring rule no longer applies to the flagged entity types: edit or remove it.')}</Box>
            </Text>
          )}
        </Box>
      ))}
    </Box>
  );
};

interface PirReviewStepProps {
  values: PirCreationFormData;
  // Back to the criteria step, on this item.
  onEditItem: (itemId: string) => void;
  // Back to the general settings.
  onEditGeneral: () => void;
}

/**
 * Review step: the PIR as it will flag entities, read-only. A custom PIR shows each rule or group (its name, its
 * conditions, its weight and its scoring rules, joined with OR), a threat landscape PIR the sectors and locations it
 * flags (with their weights and scoring rules), its look-back period and minimum confidence. Each part has an Edit link back to the step that changes it.
 *
 * @param props.values The values of the form.
 * @param props.onEditItem Opens the criteria step on an item.
 * @param props.onEditGeneral Opens the general settings.
 */
const PirReviewStep = ({ values, onEditItem, onEditGeneral }: PirReviewStepProps) => {
  const { t_i18n } = useFormatter();
  // The items whose rules use filters the flagged types no longer offer (a flagged type was removed).
  const availableKeys = useAvailableFilterKeysForEntityTypes(ruleFilterEntityTypes('entity', values.subject_types), true);
  const unavailable = values.pir_type === 'THREAT_CUSTOM' ? rulesWithUnavailableKeys(values.items, availableKeys) : [];
  const hasUnavailableKeys = (index: number) => unavailable.some((path) => path.startsWith(`items.${index}.`));

  const editButton = (onClick: () => void) => (
    <Button type="button" priority="tertiary" size="sm" startIcon={<Icon name="pencil" size={16} />} onClick={onClick}>
      {t_i18n('Edit')}
    </Button>
  );

  const lookBack = PIR_LOOK_BACK_OPTIONS.find(({ value }) => value === Number(values.pir_rescan_days));

  const settings = (
    <Text as="p" variant="content-caption" style={{ marginBottom: 12 }}>
      <Box component="span" sx={{ color: 'text.secondary' }}>
        {`${t_i18n('Look-back period')}: ${t_i18n(lookBack?.label ?? `${values.pir_rescan_days} days`)} · ${t_i18n('Minimum confidence of the relationship')}: ${values.confidence}`}
      </Box>
    </Text>
  );

  if (values.pir_type === 'THREAT_LANDSCAPE') {
    const targets = [...values.sectors, ...values.locations];
    const criteria = criteriaInputToDisplay(threatLandscapeToCriteria(
      values.sectors.map(({ value }) => value),
      values.locations.map(({ value }) => value),
      {},
      values.tl_scoring,
    ));
    return (
      <Box sx={{ display: 'flex', flexDirection: 'column', mt: 3 }}>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 1 }}>
          <Text as="div" variant="title-sm">{values.name}</Text>
          <Box sx={{ flex: 1 }} />
          {editButton(onEditGeneral)}
        </Box>
        {settings}
        <Text as="p" variant="content-caption" style={{ marginBottom: 12 }}>
          <Box component="span" sx={{ color: 'text.secondary' }}>
            {t_i18n('Entities are flagged when they match any of these targets.')}
          </Box>
        </Text>
        <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.5 }}>
          {criteria.map((criterion, index) => (
            <Box key={targets[index].value}>
              <Text as="div" variant="content-compact-bold" style={{ marginBottom: 4 }}>{targets[index].label}</Text>
              <PirCriteriaDisplay criteria={[criterion]} />
              <PirReviewScoringRules rules={values.tl_scoring[targets[index].value]?.scoring_rules ?? []} flaggedTypes={THREAT_LANDSCAPE_SUBJECT_TYPES} />
            </Box>
          ))}
        </Box>
      </Box>
    );
  }

  return (
    <Box sx={{ display: 'flex', flexDirection: 'column', mt: 3 }}>
      <Text as="div" variant="title-sm" style={{ marginBottom: 4 }}>{values.name}</Text>
      {settings}
      {itemsToCriteria(values.items, values.subject_types).map((criterion, index) => {
        const item = values.items[index];
        const isGroup = item.kind === 'group';
        return (
          <React.Fragment key={item.id}>
            {index > 0 && <PirJoinDivider label={t_i18n('or')} />}
            <Box
              sx={{
                border: '1px solid',
                borderColor: isGroup ? 'primary.main' : 'divider',
                bgcolor: isGroup ? (theme) => alpha(theme.palette.primary.main, 0.05) : undefined,
                borderRadius: 1,
                p: 2,
              }}
            >
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 1, minWidth: 0 }}>
                <Text as="span" variant="content-compact-bold">{sentItemName(item, index)}</Text>
                {isGroup && (
                  <Text as="span" variant="content-caption">
                    <Box component="span" sx={{ color: 'text.secondary' }}>{`· ${t_i18n('Group: every rule in it must match')}`}</Box>
                  </Text>
                )}
                <Box sx={{ flex: 1 }} />
                {editButton(() => onEditItem(item.id))}
              </Box>
              <PirCriteriaDisplay criteria={criteriaInputToDisplay([criterion])} />
              {hasUnavailableKeys(index) && (
                <Text as="div" variant="content-caption">
                  <Box component="span" sx={{ color: 'error.main' }}>{t_i18n('This rule uses filters the flagged entity types no longer offer: edit or remove them.')}</Box>
                </Text>
              )}
              <PirReviewScoringRules rules={item.scoring_rules} flaggedTypes={values.subject_types} />
            </Box>
          </React.Fragment>
        );
      })}
    </Box>
  );
};

export default PirReviewStep;
