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

import React, { Suspense, useState } from 'react';
import { useFormikContext } from 'formik';
import { Button, Icon, IconButton, Input, Paper, Text } from '@filigran/design-system';
import { Box } from '@mui/material';
import { alpha } from '@mui/material/styles';
import { useFormatter } from '../../../../components/i18n';
import { useAvailableFilterKeysForEntityTypes } from '../../../../utils/filters/filtersUtils';
import type { PirCreationFormData, PirCriterionScoringFormData, PirRuleFormData } from './pir-form-utils';
import { rulesWithUnavailableKeys, sentItemName } from './pir-items';
import { emptyScoringRule, type PirScoringRuleFormData, staleScoringRules } from './pir-scoring-rules';
import { THREAT_LANDSCAPE_SUBJECT_TYPES } from './pir-threat-landscape';
import PirRuleChips from './PirRuleChips';
import PirRuleFiltersTooltip from './PirRuleFiltersTooltip';
import { ruleFilterEntityTypes } from './PirRuleField';
import PirScoringRuleEditor, { usePirRelationSchema, usePirScoringRuleSentence } from './PirScoringRuleEditor';

// One criterion of the step: a rule or group of a custom PIR, a sector or location of a threat landscape PIR.
interface ScoringCard {
  key: string;
  name: string;
  isGroup: boolean;
  // A custom PIR: the rules read back as chips. A threat landscape PIR: the target.
  rules: PirRuleFormData[];
  target?: string;
  // The Formik path of its score, where its error is.
  weightError?: string;
  scoring: PirCriterionScoringFormData;
  setScoring: (scoring: PirCriterionScoringFormData) => void;
}

/**
 * The criteria of the PIR as the step lists them.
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
      isGroup: false,
      rules: [],
      target: label,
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
      isGroup: item.kind === 'group',
      rules: item.rules,
      weightError: typeof itemError === 'object' ? itemError?.weight : undefined,
      scoring: { weight: item.weight, scoring_rules: item.scoring_rules },
      setScoring: ({ weight, scoring_rules }) => setFieldValue(`items.${index}`, { ...item, weight, scoring_rules }),
    };
  });
};

/**
 * The heading of a section of the step: its number in a circle, its title and what it is for.
 *
 * @param props.number The number of the section.
 * @param props.title The title.
 * @param props.caption What the section is for.
 */
const PirSectionHeader = ({ number, title, caption }: { number: number; title: string; caption: string }) => (
  <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.25, mb: 2 }}>
    <Box
      sx={{
        width: 24,
        height: 24,
        flex: 'none',
        borderRadius: '50%',
        border: '1px solid',
        borderColor: 'primary.main',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
      }}
    >
      <Text as="span" variant="content-caption">{String(number)}</Text>
    </Box>
    <Text as="span" variant="title-sm">{title}</Text>
    <Text as="span" variant="content-caption">
      <Box component="span" sx={{ color: 'text.secondary' }}>{caption}</Box>
    </Text>
  </Box>
);

/**
 * The frame of a card of the step: a group is tinted, its border stressed.
 *
 * @param props.isGroup The card is a group of rules.
 * @param props.children The content.
 */
const PirCard = ({ isGroup, children }: { isGroup: boolean; children: React.ReactNode }) => (
  <Box
    sx={{
      border: '1px solid',
      borderColor: isGroup ? 'primary.main' : 'divider',
      bgcolor: isGroup ? (theme) => alpha(theme.palette.primary.main, 0.05) : undefined,
      borderRadius: 1,
      px: 2,
      py: 2,
    }}
  >
    {children}
  </Box>
);

interface PirScoringStepProps {
  showErrors: boolean;
  // Back to the step changing a rule (criteria) or a target (general settings), null for a target.
  onEditItem: (itemId: string | null) => void;
}

/**
 * Last step, scoring and review: the rules read back, each with an Edit link back to the step that changes it, then
 * the score of each rule and the scoring rules adjusting it for the entities that also have a property or a link.
 * A scoring rule being written is held here until it is saved; saved ones read as sentences, with Edit and Remove.
 *
 * @param props.showErrors The user tried to create: the errors of the scores show.
 * @param props.onEditItem Opens the step changing a rule or a target.
 */
const PirScoringStep = ({ showErrors, onEditItem }: PirScoringStepProps) => {
  const { t_i18n } = useFormatter();
  const { values, errors, setFieldValue } = useFormikContext<PirCreationFormData>();
  const sentence = usePirScoringRuleSentence();
  // The rules being written, by rule id, with the criterion they belong to.
  const [edits, setEdits] = useState<Record<string, { cardKey: string; rule: PirScoringRuleFormData }>>({});
  const isLandscape = values.pir_type === 'THREAT_LANDSCAPE';
  const flaggedTypes = isLandscape ? THREAT_LANDSCAPE_SUBJECT_TYPES : values.subject_types;
  const cards = scoringCards(values, errors as Record<string, unknown>, setFieldValue);
  const { allTypes, mapping } = usePirRelationSchema();
  // Saved rules the flagged types changed since: to edit or remove before going on.
  const stale = staleScoringRules(cards.map((card) => ({ id: card.key, scoring_rules: card.scoring.scoring_rules })), flaggedTypes, allTypes, mapping);
  // The items whose rules use filters the flagged types no longer offer (a flagged type was removed).
  const availableKeys = useAvailableFilterKeysForEntityTypes(ruleFilterEntityTypes('entity', values.subject_types), true);
  const unavailable = isLandscape ? [] : rulesWithUnavailableKeys(values.items, availableKeys);

  const edit = (cardKey: string, rule: PirScoringRuleFormData) => setEdits((previous) => ({ ...previous, [rule.id]: { cardKey, rule } }));
  const close = (ruleId: string) => setEdits(({ [ruleId]: _, ...rest }) => rest);

  const errorText = (text: string) => (
    <Text as="div" variant="content-caption">
      <Box component="span" sx={{ color: 'error.main' }}>{text}</Box>
    </Text>
  );

  return (
    <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
      <Paper padding={24}>
        <PirSectionHeader
          number={1}
          title={t_i18n('Rules')}
          caption={isLandscape
            ? t_i18n('what flags entities in this PIR: edit it on the general settings step')
            : t_i18n('what flags entities in this PIR: edit a rule to change it on the criteria step')}
        />
        <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
          {cards.map((card, index) => (
            <PirCard key={card.key} isGroup={card.isGroup}>
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 1, minWidth: 0 }}>
                <Text as="span" variant="content-compact-bold">{card.name}</Text>
                {card.isGroup && (
                  <Text as="span" variant="content-caption">
                    <Box component="span" sx={{ color: 'text.secondary' }}>{`· ${t_i18n('Group: every rule in it must match')}`}</Box>
                  </Text>
                )}
                <Box sx={{ flex: 1 }} />
                <Button
                  type="button"
                  priority="tertiary"
                  size="sm"
                  startIcon={<Icon name="pencil" size={16} />}
                  onClick={() => onEditItem(isLandscape ? null : card.key)}
                >
                  {t_i18n('Edit')}
                </Button>
              </Box>
              {card.target
                ? <Text as="div" variant="content-compact">{`${t_i18n('When it targets')} ${card.target}`}</Text>
                : (
                    <Suspense fallback={null}>
                      <PirRuleChips rules={card.rules} subjectTypes={values.subject_types} />
                    </Suspense>
                  )}
              {unavailable.some((path) => path.startsWith(`items.${index}.`))
                && errorText(t_i18n('This rule uses filters the flagged entity types no longer offer: edit or remove them.'))}
            </PirCard>
          ))}
        </Box>
      </Paper>

      <Paper padding={24}>
        <PirSectionHeader
          number={2}
          title={t_i18n('Scoring')}
          caption={t_i18n('Each rule adds its score to the entities it brings in. Adjust it for entities that also meet a condition.')}
        />
        <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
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
                score={Number(scoring.weight) || undefined}
                onChange={(next) => edit(card.key, next)}
                onSave={save}
                onCancel={() => close(rule.id)}
              />
            );

            return (
              <PirCard key={card.key} isGroup={false}>
                <Box sx={{ display: 'flex', alignItems: 'flex-end', gap: 2 }}>
                  <Box sx={{ flex: 1, minWidth: 0, pb: 1 }}>
                    <PirRuleFiltersTooltip rules={card.rules} subjectTypes={values.subject_types}>
                      <Text as="span" variant="content-compact-bold">{card.name}</Text>
                    </PirRuleFiltersTooltip>
                  </Box>
                  <Box sx={{ width: 120, flex: 'none' }}>
                    <Input
                      label={t_i18n('Score')}
                      type="number"
                      value={scoring.weight ? String(scoring.weight) : ''}
                      error={showErrors ? card.weightError : undefined}
                      onChange={(event) => {
                        // A score typed by the user stays: adding or removing a rule no longer splits 100 again.
                        setFieldValue('scores_edited', true, false);
                        card.setScoring({ ...scoring, weight: Number.parseInt(event.target.value, 10) || 0 });
                      }}
                    />
                  </Box>
                </Box>
                {saved.map((rule) => {
                  if (edits[rule.id]) return renderEditor(edits[rule.id].rule);
                  return (
                    <Box key={rule.id} sx={{ mt: 2, border: '1px solid', borderColor: 'divider', borderRadius: 1, px: 2, py: 1.5, display: 'flex', alignItems: 'center', gap: 2 }}>
                      <Box sx={{ flex: 1 }}>
                        <Text as="div" variant="content-compact-bold">{sentence(rule)}</Text>
                        {(stale[card.key] ?? []).includes(rule.id)
                          && errorText(t_i18n('This scoring rule no longer applies to the flagged entity types: edit or remove it.'))}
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
                {unsaved.length === 0 && (
                  <Box sx={{ mt: 1.5 }}>
                    <Button type="button" priority="tertiary" size="sm" startIcon={<Icon name="plus" size={16} />} onClick={() => edit(card.key, emptyScoringRule())}>
                      {t_i18n('Adjust score')}
                    </Button>
                  </Box>
                )}
              </PirCard>
            );
          })}
        </Box>
      </Paper>
    </Box>
  );
};

export default PirScoringStep;
