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

import React, { useState } from 'react';
import { useFormikContext } from 'formik';
import { Button, Icon, IconButton, Input, Text } from '@filigran/design-system';
import { Box } from '@mui/material';
import { useFormatter } from '../../../../components/i18n';
import type { PirCreationFormData, PirCriterionScoringFormData } from './pir-form-utils';
import { sentItemName } from './pir-items';
import { emptyScoringRule, type PirScoringRuleFormData, staleScoringRules } from './pir-scoring-rules';
import { THREAT_LANDSCAPE_SUBJECT_TYPES } from './pir-threat-landscape';
import PirScoringRuleEditor, { usePirRelationSchema, usePirScoringRuleSentence } from './PirScoringRuleEditor';

// One criterion of the scoring step: a rule or group of a custom PIR, a sector or location of a threat landscape PIR.
interface ScoringCard {
  key: string;
  name: string;
  // The Formik path of its weight, where its error is.
  weightPath: string;
  weightError?: string;
  scoring: PirCriterionScoringFormData;
  setScoring: (scoring: PirCriterionScoringFormData) => void;
}

/**
 * The criteria of the PIR as the scoring step lists them.
 *
 * @param values The values of the form.
 * @param errors The errors of the form.
 * @param setFieldValue Sets a value of the form.
 * @returns The cards.
 */
const scoringCards = (
  values: PirCreationFormData,
  errors: Record<string, unknown>,
  setFieldValue: (field: string, value: unknown) => void,
): ScoringCard[] => {
  if (values.pir_type === 'THREAT_LANDSCAPE') {
    const tlErrors = (errors.tl_scoring ?? {}) as Record<string, { weight?: string } | undefined>;
    return [...values.sectors, ...values.locations].map(({ value, label }) => ({
      key: value,
      name: label,
      weightPath: `tl_scoring.${value}.weight`,
      weightError: tlErrors[value]?.weight,
      scoring: values.tl_scoring[value] ?? { weight: 1, scoring_rules: [] },
      setScoring: (scoring) => setFieldValue(`tl_scoring.${value}`, scoring),
    }));
  }
  const itemErrors = (Array.isArray(errors.items) ? errors.items : []) as ({ weight?: string } | string | undefined)[];
  return values.items.map((item, index) => {
    const itemError = itemErrors[index];
    return {
      key: item.id,
      name: sentItemName(item, index),
      weightPath: `items.${index}.weight`,
      weightError: typeof itemError === 'object' ? itemError?.weight : undefined,
      scoring: { weight: item.weight, scoring_rules: item.scoring_rules },
      setScoring: ({ weight, scoring_rules }) => setFieldValue(`items.${index}`, { ...item, weight, scoring_rules }),
    };
  });
};

interface PirScoringStepProps {
  showErrors: boolean;
}

/**
 * Scoring step: the weight of each criterion, and the scoring rules adjusting it for the entities that also have a
 * property or a link. A rule being written is held here until Save weighting; saved rules read as sentences, with
 * Edit and Remove.
 *
 * @param props.showErrors The user tried to leave the step: the errors of the weights show.
 */
const PirScoringStep = ({ showErrors }: PirScoringStepProps) => {
  const { t_i18n } = useFormatter();
  const { values, errors, setFieldValue } = useFormikContext<PirCreationFormData>();
  const sentence = usePirScoringRuleSentence();
  // The rules being written, by rule id, with the criterion they belong to.
  const [edits, setEdits] = useState<Record<string, { cardKey: string; rule: PirScoringRuleFormData }>>({});
  const flaggedTypes = values.pir_type === 'THREAT_LANDSCAPE' ? THREAT_LANDSCAPE_SUBJECT_TYPES : values.subject_types;
  const cards = scoringCards(values, errors as Record<string, unknown>, setFieldValue);
  const { allTypes, mapping } = usePirRelationSchema();
  // Saved rules the flagged types changed since: to edit or remove before going on.
  const stale = staleScoringRules(cards.map((card) => ({ id: card.key, scoring_rules: card.scoring.scoring_rules })), flaggedTypes, allTypes, mapping);

  const edit = (cardKey: string, rule: PirScoringRuleFormData) => setEdits((previous) => ({ ...previous, [rule.id]: { cardKey, rule } }));
  const close = (ruleId: string) => setEdits(({ [ruleId]: _, ...rest }) => rest);

  return (
    <Box sx={{ display: 'flex', flexDirection: 'column', mt: 3 }}>
      <Text as="div" variant="title-sm" style={{ marginBottom: 4 }}>{t_i18n('Scoring')}</Text>
      <Text as="p" variant="content-caption" style={{ marginBottom: 12 }}>
        <Box component="span" sx={{ color: 'text.secondary' }}>
          {t_i18n('Each rule adds its weight to the score of the entities it flags. Adjust it for entities that also meet a condition.')}
        </Box>
      </Text>
      {cards.map((card) => {
        const { scoring } = card;
        const saved = scoring.scoring_rules;
        const unsaved = Object.values(edits).filter((current) => current.cardKey === card.key && !saved.some((rule) => rule.id === current.rule.id));

        const save = (rule: PirScoringRuleFormData) => {
          const exists = saved.some((current) => current.id === rule.id);
          card.setScoring({
            ...scoring,
            scoring_rules: exists ? saved.map((current) => (current.id === rule.id ? rule : current)) : [...saved, rule],
          });
          close(rule.id);
        };
        const remove = (ruleId: string) => card.setScoring({ ...scoring, scoring_rules: saved.filter((rule) => rule.id !== ruleId) });
        const renderEditor = (rule: PirScoringRuleFormData) => (
          <PirScoringRuleEditor
            key={rule.id}
            rule={rule}
            flaggedTypes={flaggedTypes}
            onChange={(next) => edit(card.key, next)}
            onSave={save}
            onCancel={() => close(rule.id)}
          />
        );

        return (
          <Box key={card.key} sx={{ border: '1px solid', borderColor: 'divider', borderRadius: 1, p: 2, mb: 1.5 }}>
            <Box sx={{ display: 'flex', alignItems: 'flex-start', gap: 2 }}>
              <Box sx={{ flex: 1, pt: 3.5, minWidth: 0 }}>
                <Text as="span" variant="content-compact-bold">{card.name}</Text>
              </Box>
              <Box sx={{ width: 160 }}>
                <Input
                  label={t_i18n('Weight')}
                  type="number"
                  value={scoring.weight ? String(scoring.weight) : ''}
                  error={showErrors ? card.weightError : undefined}
                  onChange={(event) => card.setScoring({ ...scoring, weight: Number.parseInt(event.target.value, 10) || 0 })}
                />
              </Box>
            </Box>
            {saved.map((rule) => {
              if (edits[rule.id]) return renderEditor(edits[rule.id].rule);
              return (
                <Box key={rule.id} sx={{ mt: 2, border: '1px solid', borderColor: 'divider', borderRadius: 1, px: 2, py: 1.5, display: 'flex', alignItems: 'center', gap: 2 }}>
                  <Box sx={{ flex: 1 }}>
                    <Text as="div" variant="content-compact-bold">{sentence(rule)}</Text>
                    {(stale[card.key] ?? []).includes(rule.id) && (
                      <Text as="div" variant="content-caption">
                        <Box component="span" sx={{ color: 'error.main' }}>{t_i18n('This scoring rule no longer applies to the flagged entity types: edit or remove it.')}</Box>
                      </Text>
                    )}
                  </Box>
                  <Button type="button" priority="tertiary" size="sm" onClick={() => edit(card.key, rule)}>{t_i18n('Edit')}</Button>
                  <IconButton
                    variant="default"
                    priority="tertiary"
                    aria-label={t_i18n('Remove')}
                    onClick={() => remove(rule.id)}
                    icon={<Icon name="trash-2" size={16} aria-hidden />}
                  />
                </Box>
              );
            })}
            {unsaved.map(({ rule }) => renderEditor(rule))}
            <Box sx={{ mt: 1.5 }}>
              <Button type="button" priority="tertiary" size="sm" startIcon={<Icon name="plus" size={16} />} onClick={() => edit(card.key, emptyScoringRule())}>
                {t_i18n('Adjust score weighting')}
              </Button>
            </Box>
          </Box>
        );
      })}
    </Box>
  );
};

export default PirScoringStep;
