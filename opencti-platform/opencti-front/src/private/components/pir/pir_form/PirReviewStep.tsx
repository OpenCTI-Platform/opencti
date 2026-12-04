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
import PirCriteriaDisplay from '../PirCriteriaDisplay';
import type { PirCreationFormData } from './pir-form-utils';
import { itemToDisplayCriterion, sentItemName } from './pir-items';
import { PirJoinDivider } from './PirItemCard';
import { threatLandscapeToCriteria } from './pir-threat-landscape';

interface PirReviewStepProps {
  values: PirCreationFormData;
  // Back to the criteria step, on this item.
  onEditItem: (itemId: string) => void;
  // Back to the general settings.
  onEditGeneral: () => void;
}

/**
 * Review step: the PIR as it will flag entities, read-only. A custom PIR shows each rule or group (its name, its
 * conditions and its weight, joined with OR), a threat landscape PIR the sectors and locations it flags with its
 * look-back period and minimum confidence. Each part has an Edit link back to the step that changes it.
 *
 * @param props.values The values of the form.
 * @param props.onEditItem Opens the criteria step on an item.
 * @param props.onEditGeneral Opens the general settings.
 */
const PirReviewStep = ({ values, onEditItem, onEditGeneral }: PirReviewStepProps) => {
  const { t_i18n } = useFormatter();

  const lookBack: Record<string, string> = {
    0: t_i18n('No rescan'),
    1: t_i18n('1 day'),
    30: t_i18n('1 month'),
    182: t_i18n('6 months'),
  };

  const editButton = (onClick: () => void) => (
    <Button type="button" priority="tertiary" size="sm" startIcon={<Icon name="pencil" size={16} />} onClick={onClick}>
      {t_i18n('Edit')}
    </Button>
  );

  const settings = (
    <Text as="p" variant="content-caption" style={{ marginBottom: 12 }}>
      <Box component="span" sx={{ color: 'text.secondary' }}>
        {`${t_i18n('Look-back period (days)')}: ${lookBack[String(values.pir_rescan_days)] ?? values.pir_rescan_days} · ${t_i18n('Minimum confidence of the relationship')}: ${values.confidence}`}
      </Box>
    </Text>
  );

  if (values.pir_type === 'THREAT_LANDSCAPE') {
    const criteria = threatLandscapeToCriteria(
      values.sectors.map(({ value }) => value),
      values.locations.map(({ value }) => value),
    ).map((criterion, index) => ({
      id: String(index),
      weight: criterion.weight,
      subject_types: criterion.subject_types,
      mode: criterion.mode,
      rules: criterion.rules.map((rule) => ({
        kind: rule.kind,
        subject_side: rule.subject_side,
        filters: JSON.stringify(rule.filters),
      })),
    }));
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
        <PirCriteriaDisplay criteria={criteria} />
      </Box>
    );
  }

  return (
    <Box sx={{ display: 'flex', flexDirection: 'column', mt: 3 }}>
      <Text as="div" variant="title-sm" style={{ marginBottom: 4 }}>{values.name}</Text>
      {settings}
      {values.items.map((item, index) => {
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
              <PirCriteriaDisplay criteria={[itemToDisplayCriterion(item, values.subject_types)]} />
            </Box>
          </React.Fragment>
        );
      })}
    </Box>
  );
};

export default PirReviewStep;
