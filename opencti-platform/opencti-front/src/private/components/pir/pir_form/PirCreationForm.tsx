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

import Button from '@common/button/Button';
import { Alert, Paper } from '@filigran/design-system';
import { Box, Stack } from '@mui/material';
import { Form, Formik, FormikErrors, FormikHelpers, FormikProps, setIn, useFormikContext } from 'formik';
import React, { useEffect, useRef, useState } from 'react';
import { graphql } from 'react-relay';
import * as Yup from 'yup';
import { useFormatter } from '../../../../components/i18n';
import { fetchQuery } from '../../../../relay/environment';
import { pirRecheckAlertText } from '../pir-page-utils';
import useAuth from '../../../../utils/hooks/useAuth';
import type { FilterGroup } from '../../../../utils/filters/filtersHelpers-types';
import { getAvailableFilterKeysForEntityTypes, normalizeFilterGroupForBackend } from '../../../../utils/filters/filtersUtils';
import { PirCreationFormRegardingOfTypesQuery } from './__generated__/PirCreationFormRegardingOfTypesQuery.graphql';
import { findDeeperPirCondition, hasDynamicRegardingOfWithCondition, hasRecheckChanges, PirCreationFormData, PirFormType } from './pir-form-utils';
import { newPirItem, rulesWithUnavailableKeys, validateItems } from './pir-items';
import { regardingOfIds, withRelationshipRules } from './pir-regarding-of';
import { nextScores } from './pir-scores';
import PirCriteriaStep from './PirCriteriaStep';
import PirCreationFormGeneralSettings from './PirCreationFormGeneralSettings';
import PirCreationFormStepper from './PirCreationFormStepper';
import { ruleFilterEntityTypes } from './PirRuleField';
import PirScoringStep from './PirScoringStep';
import { usePirRelationSchema } from './PirScoringRuleEditor';
import { type PirRelationMapping, staleScoringRules } from './pir-scoring-rules';
import { THREAT_LANDSCAPE_SUBJECT_TYPES } from './pir-threat-landscape';
import PirTypeChoice from './PirTypeChoice';

type PirCreationStep = 'general' | 'criteria' | 'scoring';

// The steps of each type of PIR, after the type is chosen: a threat landscape PIR has its targets in its general
// settings, and no criteria step.
const PIR_STEPS: Record<PirFormType, PirCreationStep[]> = {
  THREAT_LANDSCAPE: ['general', 'scoring'],
  THREAT_CUSTOM: ['general', 'criteria', 'scoring'],
};

const STEP_LABELS: Record<PirCreationStep, string> = {
  general: 'General settings',
  criteria: 'Criteria',
  scoring: 'Scoring and review',
};

// The types of the entities the "In regards of" rules name, to save each rule as the relationship rule it maps to.
const regardingOfTypesQuery = graphql`
  query PirCreationFormRegardingOfTypesQuery($filters: FilterGroup, $count: Int) {
    stixCoreObjects(filters: $filters, first: $count) {
      edges {
        node {
          id
          entity_type
        }
      }
    }
  }
`;

/**
 * The fields a step holds, checked before leaving it.
 *
 * @param step The step.
 * @param pirType The type of the PIR created.
 * @returns The names of the fields of the step.
 */
const stepFields = (step: PirCreationStep, pirType: PirFormType): (keyof PirCreationFormData)[] => {
  if (step === 'general') {
    return pirType === 'THREAT_LANDSCAPE'
      ? ['name', 'description', 'pir_rescan_days', 'sectors', 'locations', 'confidence']
      : ['name', 'description', 'pir_rescan_days', 'subject_types'];
  }
  if (step === 'criteria') {
    return ['items'];
  }
  return pirType === 'THREAT_LANDSCAPE' ? ['tl_scoring'] : ['items'];
};

interface PirCreationFormProps {
  // Create by default; edit leaves the type choice out, starts from initialValues and saves.
  mode?: 'create' | 'edit';
  // The PIR edited, as form data.
  initialValues?: PirCreationFormData;
  onCancel: () => void;
  onSubmit: (data: PirCreationFormData, helpers: FormikHelpers<PirCreationFormData>) => void;
}

/**
 * Keeps the scores of the rules and groups (or of the sectors and locations) in step with their list: while the user
 * has not edited a score, adding or removing one splits 100 again between all; once a score was edited, the scores
 * stay and a new one gets 100 divided by the new count. Renders nothing.
 */
const PirScoreSplitter = () => {
  const { values, setFieldValue } = useFormikContext<PirCreationFormData>();
  const isLandscape = values.pir_type === 'THREAT_LANDSCAPE';
  const keys = isLandscape
    ? [...values.sectors, ...values.locations].map(({ value }) => value)
    : values.items.map(({ id }) => id);
  // The keys the scores were last given for, null before the first render.
  const previous = useRef<string[] | null>(null);

  useEffect(() => {
    const known = previous.current;
    previous.current = keys;
    // An edited PIR opens with its stored scores.
    if (known === null && values.scores_edited) {
      return;
    }
    const scoreOf = (key: string) => (isLandscape
      ? values.tl_scoring[key]?.weight
      : values.items.find(({ id }) => id === key)?.weight);
    const scores = nextScores(keys.map((key) => (known?.includes(key) ? scoreOf(key) : undefined)), !!values.scores_edited);
    if (isLandscape) {
      setFieldValue('tl_scoring', {
        ...values.tl_scoring,
        ...Object.fromEntries(keys.map((key, index) => [key, { weight: scores[index], scoring_rules: values.tl_scoring[key]?.scoring_rules ?? [] }])),
      }, false);
    } else {
      setFieldValue('items', values.items.map((item, index) => ({ ...item, weight: scores[index] })), false);
    }
  }, [values.pir_type, keys.join('\n')]);

  return null;
};

/**
 * Tells if a score is valid: an integer of at least 1.
 *
 * @param weight The score.
 * @returns True when valid.
 */
const isValidWeight = (weight: number) => Number.isInteger(weight) && weight >= 1;

/**
 * Checks the scores of the scoring step: the items of a custom PIR, the sectors and locations of a threat landscape
 * PIR.
 *
 * @param values The values of the form.
 * @returns The Formik paths of the invalid scores.
 */
const invalidWeightPaths = (values: PirCreationFormData): string[] => {
  if (values.pir_type === 'THREAT_LANDSCAPE') {
    return [...values.sectors, ...values.locations]
      .filter(({ value }) => !isValidWeight(Number(values.tl_scoring[value]?.weight ?? 1)))
      .map(({ value }) => `tl_scoring.${value}.weight`);
  }
  return values.items.flatMap((item, index) => (isValidWeight(Number(item.weight)) ? [] : [`items.${index}.weight`]));
};

/**
 * Finds the criteria holding saved scoring rules that no longer apply to the flagged types.
 *
 * @param values The values of the form.
 * @param allTypes The entity types of the platform.
 * @param mapping The relationships the platform allows between two types.
 * @returns The Formik paths of the scoring rules of these criteria.
 */
const staleScoringRulePaths = (values: PirCreationFormData, allTypes: string[], mapping: PirRelationMapping): string[] => {
  if (values.pir_type === 'THREAT_LANDSCAPE') {
    const criteria = [...values.sectors, ...values.locations]
      .map(({ value }) => ({ id: value, scoring_rules: values.tl_scoring[value]?.scoring_rules ?? [] }));
    return Object.keys(staleScoringRules(criteria, THREAT_LANDSCAPE_SUBJECT_TYPES, allTypes, mapping))
      .map((id) => `tl_scoring.${id}.scoring_rules`);
  }
  const stale = staleScoringRules(values.items, values.subject_types, allTypes, mapping);
  return values.items.flatMap((item, index) => (stale[item.id] ? [`items.${index}.scoring_rules`] : []));
};

/**
 * Tells if the items have errors of the criteria step (their rules), leaving aside the weights and scoring rules of
 * the scoring step.
 *
 * @param itemErrors The errors of the items.
 * @returns True when the criteria step has errors.
 */
const hasCriteriaErrors = (itemErrors: unknown): boolean => {
  if (typeof itemErrors === 'string') return true;
  if (!Array.isArray(itemErrors)) return false;
  return itemErrors.some((error) => typeof error === 'string' || (!!error && typeof error === 'object' && 'rules' in error));
};

/**
 * Form creating a PIR: first its type, on a screen of its own, then step by step its general settings (the targets of
 * a threat landscape PIR and the flagged types of a custom PIR included), the rules and groups of rules of a custom
 * PIR, and last the rules read back with the score and scoring rules of each, before creating. The errors of a step
 * show once the user tried to leave it.
 *
 * In edit mode, the type choice is left out, the form starts from the PIR edited, and every step warns when saving
 * re-checks the look-back period.
 *
 * @param props.mode Create (default) or edit.
 * @param props.initialValues The PIR edited, as form data (edit mode).
 * @param props.onCancel Closes the form without creating anything.
 * @param props.onSubmit Receives the plain form data, criteria and rule filters included; an "In regards of" rule
 * is already turned into the relationship rule it maps to.
 */
const PirCreationForm = ({
  mode = 'create',
  initialValues: editedValues,
  onCancel,
  onSubmit,
}: PirCreationFormProps) => {
  const { t_i18n } = useFormatter();
  const { allTypes, mapping } = usePirRelationSchema();
  const { filterKeysSchema } = useAuth().schema;
  const isEdit = mode === 'edit';

  /**
   * Finds the entity rules using filter keys the flagged types no longer offer (a flagged type was removed).
   *
   * @param values The values of the form.
   * @returns The Formik paths of their filters.
   */
  const unavailableKeyPaths = (values: PirCreationFormData): string[] => {
    if (values.pir_type !== 'THREAT_CUSTOM') return [];
    const availableKeys = getAvailableFilterKeysForEntityTypes(filterKeysSchema, ruleFilterEntityTypes('entity', values.subject_types), true);
    return rulesWithUnavailableKeys(values.items, availableKeys);
  };
  // The type is chosen on a screen of its own, before the steps; an edited PIR keeps its type.
  const [typeChosen, setTypeChosen] = useState(isEdit);
  const [step, setStep] = useState(0);
  // The user tried to leave the current step with errors: they show, and follow the changes.
  const [showErrors, setShowErrors] = useState(false);
  // The item the review sent the user back to edit.
  const [focusItemId, setFocusItemId] = useState<string | null>(null);

  const formikRef = useRef<FormikProps<PirCreationFormData>>(null);

  /**
   * Opens a step, its errors hidden until the user tries to leave it. The errors and touched fields of the
   * validation run to leave the previous step are cleared: they would show on the next step at the first blur.
   *
   * @param index The step to open.
   */
  const goToStep = (index: number) => {
    formikRef.current?.setErrors({});
    formikRef.current?.setTouched({}, false);
    setShowErrors(false);
    setFocusItemId(null);
    setStep(index);
  };

  /**
   * Turns the "In regards of" rules into the relationship rules they map to, the types of the entities they name
   * fetched first, then hands the data over.
   *
   * @param values The values of the form.
   * @param helpers The Formik helpers.
   */
  const submit = async (values: PirCreationFormData, helpers: FormikHelpers<PirCreationFormData>) => {
    if (values.pir_type !== 'THREAT_CUSTOM') {
      onSubmit(values, helpers);
      return;
    }
    const ids = regardingOfIds(values.items);
    let typesById: Record<string, string> = {};
    if (ids.length > 0) {
      try {
        const data = await fetchQuery<PirCreationFormRegardingOfTypesQuery>(regardingOfTypesQuery, {
          filters: { mode: 'and', filterGroups: [], filters: [{ key: ['ids'], values: ids }] },
          count: ids.length,
        }).toPromise();
        typesById = Object.fromEntries((data?.stixCoreObjects?.edges ?? []).map(({ node }) => [node.id, node.entity_type]));
      } catch {
        // Without the types, the rules stay "In regards of" rules, which flag the same entities.
        typesById = {};
      }
    }
    onSubmit({ ...values, items: withRelationshipRules(values.items, values.subject_types, typesById, allTypes, mapping) }, helpers);
  };

  // The rules of the items: empty filters and an empty list are checked by validateItems.
  const itemsValidation = Yup.array().of(Yup.object().shape({
    rules: Yup.array().of(Yup.object().shape({
      kind: Yup.string()
        .oneOf(['entity', 'relationship', 'container'])
        .required(t_i18n('This field is required')),
      subject_side: Yup.string().when('kind', {
        is: 'relationship',
        then: (schema) => schema.oneOf(['from', 'to']).required(t_i18n('This field is required')),
        otherwise: (schema) => schema.notRequired(),
      }),
      filters: Yup.mixed<FilterGroup>().test({
        name: 'filters-not-too-deep',
        /**
           * Refuses, like the API does and in the same order, a rule with a dynamicRegardingOf holding a condition on
           * the related entity, then a rule with a condition more than one step away from the related entity.
           *
           * @param filters The filters of the rule.
           * @returns True when allowed, the translated refusal otherwise.
           */
        test: function testFiltersDepth(filters) {
          // Same input as the one sent to the API: empty filters and groups do not count.
          const inputFilters = normalizeFilterGroupForBackend(filters);
          // Path looks like `items[1].rules[0].filters`, the criterion position is 1-based.
          const criterionPosition = Number(/items\[(\d+)\]/.exec(this.path)?.[1] ?? 0) + 1;

          if (hasDynamicRegardingOfWithCondition(inputFilters)) {
            return this.createError({
              message: t_i18n('Criterion {n} uses dynamicRegardingOf with a condition on the related entity: use a relationship rule with dynamicFrom or dynamicTo instead.', {
                values: {
                  n: criterionPosition,
                },
              }),
            });
          }

          const deeperCondition = findDeeperPirCondition(inputFilters);
          if (!deeperCondition) {
            return true;
          }

          return this.createError({
            message: t_i18n('Criterion {n} uses a condition more than one step away from the related entity ({inner} inside {outer}): the PIR cannot keep it up to date. Use a condition on the related entity or on its own relationships.', {
              values: {
                n: criterionPosition,
                inner: deeperCondition.inner,
                outer: deeperCondition.outer,
              },
            }),
          });
        },
      }),
    })),
  }));

  // The messages of validateItems, translated (literal keys, kept by the extraction of the translations).
  const itemMessages: Record<string, string> = {
    'Add at least one rule': t_i18n('Add at least one rule'),
    'Add filters': t_i18n('Add filters'),
  };

  const atLeastOneTarget = t_i18n('At least 1 location or 1 sector is required');
  const validation = Yup.object().shape({
    pir_type: Yup.string().oneOf(['THREAT_LANDSCAPE', 'THREAT_CUSTOM']).required(t_i18n('This field is required')),
    name: Yup.string().trim().required(t_i18n('This field is required')),
    description: Yup.string().nullable(),
    pir_rescan_days: Yup.number().nullable().required(t_i18n('This field is required')),
    confidence: Yup.number().integer().required(t_i18n('This field is required')),
    subject_types: Yup.array().when('pir_type', {
      is: 'THREAT_CUSTOM',
      then: (schema) => schema.of(Yup.string()).min(1, t_i18n('This field is required')),
      otherwise: (schema) => schema.notRequired(),
    }),
    // A threat landscape PIR targets at least one location or sector.
    locations: Yup.array().when(['pir_type', 'sectors'], {
      is: (pirType: PirFormType, sectors: unknown[]) => pirType === 'THREAT_LANDSCAPE' && (sectors?.length ?? 0) === 0,
      then: (schema) => schema.min(1, atLeastOneTarget),
      otherwise: (schema) => schema.notRequired(),
    }),
    sectors: Yup.array().when(['pir_type', 'locations'], {
      is: (pirType: PirFormType, locations: unknown[]) => pirType === 'THREAT_LANDSCAPE' && (locations?.length ?? 0) === 0,
      then: (schema) => schema.min(1, atLeastOneTarget),
      otherwise: (schema) => schema.notRequired(),
    }),
    items: Yup.array().when('pir_type', {
      is: 'THREAT_CUSTOM',
      then: () => itemsValidation,
      otherwise: (schema) => schema.notRequired(),
    }),
  }, [['sectors', 'locations']]);

  const initialValues: PirCreationFormData = editedValues ?? {
    pir_type: 'THREAT_CUSTOM',
    name: '',
    description: '',
    pir_rescan_days: 30,
    confidence: 60,
    subject_types: [],
    sectors: [],
    locations: [],
    // The criteria step starts with one empty rule.
    items: [newPirItem('rule')],
    tl_scoring: {},
    scores_edited: false,
  };

  return (
    <Formik<PirCreationFormData>
      innerRef={formikRef}
      validationSchema={validation}
      // The items need at least one rule, and filters in each rule; Formik merges these errors with the schema ones.
      // The scores of the scoring step are integers of at least 1, and its saved scoring rules still apply.
      validate={(values) => {
        const itemErrors = values.pir_type === 'THREAT_CUSTOM'
          ? Object.entries(validateItems(values.items))
              .reduce<FormikErrors<PirCreationFormData>>((errors, [path, message]) => setIn(errors, path, itemMessages[message] ?? message), {})
          : {};
        const weightErrors = invalidWeightPaths(values)
          .reduce<FormikErrors<PirCreationFormData>>((errors, path) => setIn(errors, path, t_i18n('Score must be at least 1')), itemErrors);
        // Saved scoring rules the flagged types changed since: the API refuses them.
        const staleErrors = staleScoringRulePaths(values, allTypes, mapping)
          .reduce<FormikErrors<PirCreationFormData>>((errors, path) => setIn(errors, path, t_i18n('This scoring rule no longer applies to the flagged entity types: edit or remove it.')), weightErrors);
        // Rules using filters of a flagged type removed since.
        return unavailableKeyPaths(values)
          .reduce<FormikErrors<PirCreationFormData>>((errors, path) => setIn(errors, path, t_i18n('This rule uses filters the flagged entity types no longer offer: edit or remove them.')), staleErrors);
      }}
      initialValues={initialValues}
      onSubmit={submit}
      // Errors show once the user tried to leave the step, then follow the changes.
      validateOnBlur={false}
      validateOnChange={showErrors}
    >
      {({ values, isSubmitting, validateForm, setTouched, submitForm }) => {
        if (!typeChosen) {
          return (
            <Form>
              <PirScoreSplitter />
              <Paper padding={24}>
                <PirTypeChoice />
              </Paper>
              <Box sx={{ display: 'flex', justifyContent: 'flex-end', mt: 3 }}>
                <Button onClick={() => setTypeChosen(true)}>{t_i18n('Next')}</Button>
              </Box>
            </Form>
          );
        }
        const steps = PIR_STEPS[values.pir_type];
        const currentStep = steps[step];
        const isLastStep = step === steps.length - 1;
        // The flagged types changed under rules or scoring rules that no longer fit them: they must be fixed first.
        const blockedByTypes = unavailableKeyPaths(values).length > 0 || staleScoringRulePaths(values, allTypes, mapping).length > 0;
        // Saving the edit re-checks the look-back period.
        const recheckAlert = isEdit && editedValues && hasRecheckChanges(editedValues, values)
          ? (
              <Box sx={{ mt: 2 }}>
                <Alert severity="warning" title={pirRecheckAlertText(Number(values.pir_rescan_days), t_i18n)} />
              </Box>
            )
          : null;

        /**
         * Shows the errors of the current step, and tells if it has any.
         *
         * @param errors The errors of the form.
         * @returns True when the step can be left.
         */
        const checkStep = (errors: FormikErrors<PirCreationFormData>) => {
          const fields = stepFields(currentStep, values.pir_type);
          // The criteria step stops on the errors of its rules only: the scores and scoring rules are the last step's.
          const blocked = currentStep === 'criteria'
            ? hasCriteriaErrors(errors.items)
            : fields.some((field) => errors[field]);
          if (blocked) {
            setShowErrors(true);
            setTouched(Object.fromEntries(fields.map((field) => [field, true])), false);
            return false;
          }
          return true;
        };

        // Back from the read-back to the criteria step, on one item; a threat landscape PIR has its targets in its
        // general settings.
        const editItem = (itemId: string | null) => {
          const criteriaStep = steps.indexOf('criteria');
          goToStep(criteriaStep >= 0 ? criteriaStep : 0);
          setFocusItemId(itemId);
        };

        const next = async () => {
          if (!checkStep(await validateForm())) {
            return;
          }
          goToStep(step + 1);
        };

        // Submitting touches every field (the nested ones of the criteria included) and submits only a valid form.
        const create = () => {
          setShowErrors(true);
          submitForm();
        };

        const back = (
          <Button variant="secondary" onClick={() => goToStep(step - 1)}>
            {t_i18n('Back')}
          </Button>
        );

        return (
          // Escape closes a select or picker of the steps, never the drawer with the steps done: their popups are
          // portals, whose key events still bubble here through React.
          <Box
            onKeyDown={(event) => {
              if (event.key === 'Escape') event.stopPropagation();
            }}
          >
            <Stack sx={{ gap: 2.5 }}>
              <PirCreationFormStepper
                steps={steps.map((key) => t_i18n(STEP_LABELS[key]))}
                step={step}
                onClickStep={goToStep}
              />

              <Form>
                <PirScoreSplitter />
                {currentStep === 'general' && (
                  <Paper padding={24}>
                    <PirCreationFormGeneralSettings pirType={values.pir_type} mode={mode} />
                  </Paper>
                )}
                {currentStep === 'criteria' && (
                  <Paper padding={24}>
                    <PirCriteriaStep showErrors={showErrors} focusItemId={focusItemId} />
                  </Paper>
                )}
                {currentStep === 'scoring' && <PirScoringStep showErrors={showErrors} onEditItem={editItem} />}
                {recheckAlert}
              </Form>
            </Stack>

            {isLastStep
              ? (
                  <>
                    <Box sx={{ display: 'flex', justifyContent: 'flex-end', gap: 1, mt: 2 }}>
                      <Button variant="secondary" onClick={onCancel}>
                        {t_i18n('Cancel')}
                      </Button>
                      <Button onClick={create} disabled={isSubmitting || blockedByTypes}>
                        {isEdit ? t_i18n('Save') : t_i18n('Create')}
                      </Button>
                    </Box>
                    {step > 0 && <Box sx={{ mt: 2 }}>{back}</Box>}
                  </>
                )
              : (
                  <Box sx={{ display: 'flex', justifyContent: 'space-between', gap: 1, mt: 3 }}>
                    {step > 0 ? back : <span />}
                    <Button onClick={next}>
                      {t_i18n('Next')}
                    </Button>
                  </Box>
                )}
          </Box>
        );
      }}
    </Formik>
  );
};

export default PirCreationForm;
