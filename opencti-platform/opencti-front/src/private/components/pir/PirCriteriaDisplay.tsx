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
import { Chip } from '@filigran/design-system';
import { useTheme } from '@mui/material/styles';
import FilterIconButton from '../../../components/FilterIconButton';
import type { FilterIconButtonVariant } from '../../../components/FilterIconButtonContainer';
import { useFormatter } from '../../../components/i18n';
import type { Theme } from '../../../components/Theme';
import Label from '../../../components/common/label/Label';
import { hasPirRules, parsePirRuleFilters } from './pir-utils';

export interface PirRuleDisplayData {
  kind: string;
  subject_side?: string | null;
  filters: string;
}

// A criterion stored before the rules model ({ filters, weight }) has no subject types, mode nor rules.
export interface PirCriterionDisplayData {
  id: string;
  weight: number;
  subject_types?: readonly string[] | null;
  mode?: string | null;
  rules?: ReadonlyArray<PirRuleDisplayData> | null;
}

interface PirCriteriaDisplayProps {
  criteria: ReadonlyArray<PirCriterionDisplayData>;
  variant?: FilterIconButtonVariant;
}

/**
 * Entity types a rule filters on, used to resolve the filter keys of its chips:
 * the subject types for an entity rule, the relationship types for a relationship rule
 * and the containers for a container rule.
 *
 * @param kind Kind of the rule.
 * @param subjectTypes Subject types of the criterion holding the rule.
 * @returns The entity types of the rule's filters.
 */
const ruleEntityTypes = (
  kind: string,
  subjectTypes: readonly string[],
): string[] => {
  if (kind === 'relationship') return ['stix-core-relationship', 'stix-sighting-relationship'];
  if (kind === 'container') return ['Container'];
  return subjectTypes.length > 0
    ? [...subjectTypes]
    : ['Stix-Core-Object'];
};

/**
 * Read-only display of the criteria of a PIR (D15): one block per criterion with its subject types
 * and weight, then one line per rule made of a kind chip (plus its subject side for a relationship rule)
 * and the rule's filters, with the mode of the criterion between two rules. A criterion without rules
 * (old shape) is shown as unsupported, and rule filters that cannot be parsed as an empty group.
 *
 * @param props.criteria Criteria to display, rule filters being JSON strings.
 * @param props.variant Variant of the filters display, e.g. `small` inside a table cell.
 */
const PirCriteriaDisplay = ({
  criteria,
  variant,
}: PirCriteriaDisplayProps) => {
  const theme = useTheme<Theme>();
  const { t_i18n } = useFormatter();

  /**
   * Translates the kind of a rule.
   *
   * @param kind Kind of the rule.
   * @returns The label of the kind.
   */
  const kindLabel = (kind: string) => {
    if (kind === 'relationship') return t_i18n('Relationship');
    if (kind === 'container') return t_i18n('Container');
    return t_i18n('Entity');
  };

  return (
    <div
      style={{
        display: 'flex',
        flexDirection: 'column',
        gap: theme.spacing(1.5),
      }}
    >
      {criteria.map((criterion, criterionIndex) => (
        <div
          key={criterion.id ?? criterionIndex}
          style={{
            display: 'flex',
            flexDirection: 'column',
            gap: theme.spacing(1),
            padding: theme.spacing(1),
            border: `1px solid ${theme.palette.divider}`,
            borderRadius: 4,
          }}
        >
          <div
            style={{
              display: 'flex',
              flexWrap: 'wrap',
              alignItems: 'center',
              gap: theme.spacing(0.5),
            }}
          >
            {(criterion.subject_types ?? []).map((type) => (
              <Chip
                key={type}
                label={t_i18n(`entity_${type}`)}
              />
            ))}
            <Chip label={`${t_i18n('Weight')}: ${criterion.weight}`} />
          </div>

          {!hasPirRules(criterion) && (
            <div>
              <Chip label={t_i18n('Unsupported (old format)')} />
            </div>
          )}

          {hasPirRules(criterion) && criterion.rules.map((rule, index) => (
            <React.Fragment key={index}>
              {index > 0 && (
                <Label>{t_i18n((criterion.mode ?? '').toUpperCase())}</Label>
              )}
              <div
                style={{
                  display: 'flex',
                  flexWrap: 'wrap',
                  alignItems: 'center',
                  gap: theme.spacing(1),
                }}
              >
                <Chip label={kindLabel(rule.kind)} />
                {rule.kind === 'relationship' && rule.subject_side && (
                  <Chip
                    label={`${t_i18n('Subject side')}: ${rule.subject_side === 'to' ? t_i18n('Target') : t_i18n('Source')}`}
                  />
                )}
                <FilterIconButton
                  filters={parsePirRuleFilters(rule.filters)}
                  entityTypes={ruleEntityTypes(rule.kind, criterion.subject_types ?? [])}
                  variant={variant}
                />
              </div>
            </React.Fragment>
          ))}
        </div>
      ))}
    </div>
  );
};

export default PirCriteriaDisplay;
