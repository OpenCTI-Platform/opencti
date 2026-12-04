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

import React, { useEffect, useRef, useState } from 'react';
import { graphql } from 'react-relay';
import {
  Button,
  Alert,
  Combobox,
  ComboboxChips,
  ComboboxClear,
  ComboboxContent,
  ComboboxControls,
  ComboboxField,
  ComboboxInput,
  ComboboxTrigger,
  Icon,
  Input,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  Switch,
  Text,
} from '@filigran/design-system';
import { Box } from '@mui/material';
import FilterIconButton from '../../../../components/FilterIconButton';
import { useFormatter } from '../../../../components/i18n';
import { fetchQuery } from '../../../../relay/environment';
import type { FilterGroup } from '../../../../utils/filters/filtersHelpers-types';
import {
  emptyFilterGroup,
  entityTypesFilters,
  getStixFiltersDisplayedKeys,
  useAvailableFilterKeysForEntityTypes,
  useBuildFilterKeysMapFromEntityType,
} from '../../../../utils/filters/filtersUtils';
import useFiltersState from '../../../../utils/filters/useFiltersState';
import useSchema from '../../../../utils/hooks/useSchema';
import Filters from '../../common/lists/Filters';
import { filterSummary } from './pir-items';
import {
  choose,
  firstHopBothWays,
  hopOptions,
  hopValue,
  intermediateTypes,
  inverseKey,
  isScoringConditionComplete,
  isSymmetric,
  parseScoringPoints,
  type PirHopOption,
  type PirRelationMapping,
  type PirScoringRuleFormData,
  type PirScoringTarget,
  scoringRulePhrase,
  scoringRuleSentence,
  secondHopOptions,
  verbKey,
} from './pir-scoring-rules';
import type { PirScoringRuleEditorEntitySearchQuery } from './__generated__/PirScoringRuleEditorEntitySearchQuery.graphql';

const ANY_FLAGGED_ENTITY = '__any__';

/**
 * The entity types of the platform and the relationships it allows between two of them.
 *
 * @returns The types and the mapping.
 */
export const usePirRelationSchema = (): { allTypes: string[]; mapping: PirRelationMapping } => {
  const { schema } = useSchema();
  return {
    allTypes: [...schema.sdos, ...schema.scos].map((type) => type.id),
    mapping: (from, to) => schema.schemaRelationsTypesMapping.get(`${from}_${to}`) ?? [],
  };
};

/**
 * Sums up the filters of a property rule with the filter labels of the platform.
 *
 * @returns The function giving the summary of filters.
 */
const usePirFilterSummary = () => {
  const { t_i18n } = useFormatter();
  const filterKeysMap = useBuildFilterKeysMapFromEntityType(['Stix-Core-Object']);
  const labels = {
    key: (key: string) => t_i18n(filterKeysMap.get(key)?.label ?? key),
    value: (key: string, value: string) => {
      if (entityTypesFilters.includes(key)) return t_i18n(`entity_${value}`);
      const type = filterKeysMap.get(key)?.type;
      if (type === 'enum' || type === 'boolean') return t_i18n(value);
      return value;
    },
  };
  return (filters: FilterGroup | null) => filterSummary(filters ?? undefined, labels);
};

/**
 * Reads scoring rules as sentences, the filters of a property summed up with the labels of the platform.
 *
 * @returns The function giving the sentence of a rule.
 */
export const usePirScoringRuleSentence = () => {
  const { t_i18n } = useFormatter();
  const summary = usePirFilterSummary();
  return (rule: PirScoringRuleFormData) => scoringRuleSentence(rule, t_i18n, (type) => t_i18n(`entity_${type}`), summary);
};

/**
 * Reads what a scoring rule matches, without its points, for the explanation of a match.
 *
 * @returns The function giving the phrase of a rule.
 */
export const usePirScoringRulePhrase = () => {
  const { t_i18n } = useFormatter();
  const summary = usePirFilterSummary();
  return (rule: PirScoringRuleFormData) => scoringRulePhrase(rule, t_i18n, (type) => t_i18n(`entity_${type}`), summary);
};

const entitySearchQuery = graphql`
  query PirScoringRuleEditorEntitySearchQuery($search: String, $types: [String]) {
    stixCoreObjects(search: $search, types: $types, first: 25) {
      edges {
        node {
          id
          entity_type
          representative {
            main
          }
        }
      }
    }
  }
`;

/**
 * Searches and picks the entities a link ends at, of the given types. The value of an entity is its internal id.
 *
 * @param props.value The chosen entities.
 * @param props.types The types offered.
 * @param props.onChange Receives the chosen entities.
 */
const PirScoringEntityPicker = ({ value, types, onChange }: {
  value: PirScoringTarget[];
  types: string[];
  onChange: (value: PirScoringTarget[]) => void;
}) => {
  const { t_i18n } = useFormatter();
  const [input, setInput] = useState('');
  const [options, setOptions] = useState<PirScoringTarget[]>([]);
  const [loading, setLoading] = useState(false);
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined);

  useEffect(() => {
    clearTimeout(timer.current);
    timer.current = setTimeout(() => {
      setLoading(true);
      fetchQuery<PirScoringRuleEditorEntitySearchQuery>(entitySearchQuery, { search: input, types: types.length > 0 ? types : null })
        .toPromise()
        .then((data) => {
          setOptions((data?.stixCoreObjects?.edges ?? []).map(({ node }) => ({
            value: node.id,
            label: node.representative.main,
            type: node.entity_type,
          })));
        })
        .finally(() => setLoading(false));
    }, 300);
    return () => clearTimeout(timer.current);
  }, [input, types.join(',')]);

  return (
    <Combobox<PirScoringTarget>
      options={options}
      value={value}
      multiple
      loading={loading}
      closeOnSelect={false}
      inputValue={input}
      onInputChange={(next) => setInput(next)}
      filterOptions={(all) => all}
      onValueChange={(next) => onChange((next as PirScoringTarget[] | null) ?? [])}
      getOptionLabel={(option) => (option.type ? `${option.label} (${t_i18n(`entity_${option.type}`)})` : option.label)}
      isOptionEqualToValue={(a, b) => a.value === b.value}
    >
      <ComboboxField>
        <ComboboxChips aria-label={t_i18n('Ending at')} />
        <ComboboxInput placeholder={t_i18n('Search entities…')} />
        <ComboboxControls>
          <ComboboxClear />
          <ComboboxTrigger />
        </ComboboxControls>
      </ComboboxField>
      <ComboboxContent listAriaLabel={t_i18n('Ending at')} />
    </Combobox>
  );
};

/**
 * The filters of a property condition, kept in a filters state and copied to the rule on every change.
 *
 * @param props.value The filters of the rule.
 * @param props.entityTypes The types the rule applies to, whose keys are offered.
 * @param props.onChange Receives the filters.
 */
const PirScoringFilters = ({ value, entityTypes, onChange }: {
  value: FilterGroup | null;
  entityTypes: string[];
  onChange: (filters: FilterGroup) => void;
}) => {
  const [filters, helpers] = useFiltersState(value ?? emptyFilterGroup);
  const availableFilterKeys = useAvailableFilterKeysForEntityTypes(entityTypes);
  const searchContext = { entityTypes };

  useEffect(() => {
    onChange(filters);
  }, [filters]);

  return (
    <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
        <Filters helpers={helpers} availableFilterKeys={availableFilterKeys} searchContext={searchContext} />
      </Box>
      <FilterIconButton
        filters={filters}
        helpers={helpers}
        availableFilterKeys={getStixFiltersDisplayedKeys(availableFilterKeys, filters)}
        entityTypes={entityTypes}
        searchContext={searchContext}
        redirection
      />
    </Box>
  );
};

/**
 * A dropdown of the rule: shows its placeholder until a choice is made.
 */
const Choice = ({ label, value, placeholder, options, onChange, width }: {
  label: string;
  value: string | null;
  placeholder: string;
  options: { value: string; label: string }[];
  onChange: (value: string) => void;
  width?: number;
}) => (
  <div style={{ width: width ?? '100%', maxWidth: width ? undefined : 420, flex: width ? 'none' : undefined }}>
    <Select value={value ?? ''} onValueChange={onChange}>
      <SelectTrigger className="w-full" aria-label={label}>
        <SelectValue placeholder={placeholder} />
      </SelectTrigger>
      <SelectContent position="popper" side="bottom" align="start" sideOffset={4} aria-label={label}>
        {options.map((option) => <SelectItem key={option.value} value={option.value}>{option.label}</SelectItem>)}
      </SelectContent>
    </Select>
  </div>
);

const Row = ({ label, children }: { label: string; children: React.ReactNode }) => (
  <>
    <Text as="span" variant="content-compact"><Box component="span" sx={{ color: 'text.secondary' }}>{label}</Box></Text>
    <Box sx={{ minWidth: 0 }}>{children}</Box>
  </>
);

type StepState = 'done' | 'current' | 'todo';
interface PreviewItem {
  kind: 'node' | 'edge';
  text: string;
  caption?: string;
  state: StepState;
  both?: boolean;
}

/**
 * The path as it is built: the choice asked for now is highlighted, the ones still to come are dashed.
 */
const PathPreview = ({ items, direct }: { items: PreviewItem[]; direct: boolean }) => {
  const { t_i18n } = useFormatter();
  const border = (state: StepState) => {
    if (state === 'current') return { border: '2px solid', borderColor: 'primary.main', bgcolor: 'action.selected' };
    if (state === 'todo') return { border: '1px dashed', borderColor: 'divider', color: 'text.disabled' };
    return { border: '1px solid', borderColor: 'divider' };
  };
  return (
    <Box sx={{ border: '1px solid', borderColor: 'divider', borderRadius: 1, p: 2 }}>
      <Text as="div" variant="content-caption"><Box component="span" sx={{ color: 'text.secondary' }}>{t_i18n('Path')}</Box></Text>
      <Box sx={{ display: 'grid', gridTemplateColumns: direct ? '3fr 2fr 3fr' : '3fr 2fr 3fr 2fr 3fr', columnGap: 1, alignItems: 'end', mt: 1.5 }}>
        {items.map((item, index) => (item.kind === 'node'
          ? (
              <Box key={index} sx={{ minWidth: 0, display: 'flex', flexDirection: 'column', gap: 0.75 }}>
                <Text as="span" variant="content-caption"><Box component="span" sx={{ color: 'text.secondary' }}>{item.caption}</Box></Text>
                <Box sx={{ ...border(item.state), borderRadius: 1, px: 1.5, py: 0.75, textAlign: 'center', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                  <Text as="span" variant="content-compact">{item.text}</Text>
                </Box>
              </Box>
            )
          : (
              <Box key={index} sx={{ minWidth: 0, display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 0.5, pb: 0.5 }}>
                <Box sx={{ ...border(item.state), borderRadius: 1, px: 1, py: 0.25, maxWidth: '100%', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                  <Text as="span" variant="content-caption">{item.text}</Text>
                </Box>
                <Box sx={{ color: item.state === 'current' ? 'primary.main' : 'text.secondary', display: 'flex' }}>
                  <Icon name={item.both ? 'arrow-right-left' : 'arrow-right'} size={16} />
                </Box>
              </Box>
            )))}
      </Box>
    </Box>
  );
};

interface PirScoringRuleEditorProps {
  rule: PirScoringRuleFormData;
  // The types the criterion flags.
  flaggedTypes: string[];
  onChange: (rule: PirScoringRuleFormData) => void;
  // Receives the rule with the points typed.
  onSave: (rule: PirScoringRuleFormData) => void;
  onCancel: () => void;
  // The score of the rule the scoring rule adjusts, read back with the adjustment.
  score?: number;
}

/**
 * Writes a scoring rule of a criterion, one choice at a time, each offering only what can follow the one before it:
 * the points, the flagged type it applies to, then a property or a link to chosen entities, directly or through one
 * entity in between. Save score stays disabled until the condition is complete; the points are checked on save.
 *
 * @param props.rule The rule being written.
 * @param props.flaggedTypes The types the criterion flags.
 * @param props.onChange Receives the rule changed.
 * @param props.onSave Saves the rule.
 * @param props.onCancel Drops the changes.
 * @param props.score The score of the rule the scoring rule adjusts.
 */
const PirScoringRuleEditor = ({ rule, flaggedTypes, onChange, onSave, onCancel, score }: PirScoringRuleEditorProps) => {
  const { t_i18n } = useFormatter();
  const { allTypes, mapping } = usePirRelationSchema();
  const sentence = usePirScoringRuleSentence();
  // The points as typed ("-" on the way to "-5"), checked on save.
  const [pointsText, setPointsText] = useState(String(rule.points));
  const [pointsError, setPointsError] = useState(false);
  const typeLabel = (type: string) => t_i18n(`entity_${type}`);
  const sources = rule.appliesTo ? [rule.appliesTo] : flaggedTypes;
  let subject = t_i18n('Any flagged entity');
  if (rule.appliesTo) subject = typeLabel(rule.appliesTo);
  else if (flaggedTypes.length === 1) subject = typeLabel(flaggedTypes[0]);
  const two = rule.hops === 'two';
  const typedPoints = parseScoringPoints(pointsText) ?? rule.points;

  // Through an entity, only the first relationships leading to a type with a relationship of its own.
  const firstOptions = hopOptions(sources, allTypes, mapping).filter((option) => !two || intermediateTypes(option, allTypes, mapping).length > 0);
  const first: PirHopOption | undefined = rule.rel1 && rule.dir1
    ? (firstOptions.find((option) => option.value === hopValue(rule.rel1 as string, rule.dir1 as PirHopOption['dir'])) ?? firstOptions.find((option) => option.rel === rule.rel1))
    : undefined;
  const interOptions = intermediateTypes(first, allTypes, mapping);
  const secondOptions = rule.inter ? secondHopOptions(rule.inter, allTypes, mapping) : [];
  const second = secondOptions.find((option) => option.rel === rule.rel2);
  const endTypes = (two ? second?.endTypes : first?.endTypes) ?? [];
  const pathReady = two ? !!(first && rule.inter && second) : !!first;
  const complete = isScoringConditionComplete(rule);

  const save = () => {
    const points = parseScoringPoints(pointsText);
    if (points === null) {
      setPointsError(true);
      return;
    }
    onSave({ ...rule, points });
  };

  let current = 'end';
  if (!rule.hops || !first) current = 'first';
  else if (two && !rule.inter) current = 'inter';
  else if (two && !second) current = 'second';
  else if (rule.ends.length > 0) current = 'none';
  const stateOf = (step: string, chosen: boolean): StepState => {
    if (step === current) return 'current';
    return chosen ? 'done' : 'todo';
  };
  const endText = rule.ends.length > 0 ? `${rule.ends[0].label}${rule.ends.length > 1 ? ` +${rule.ends.length - 1}` : ''}` : '?';
  const preview: PreviewItem[] = [
    { kind: 'node', text: subject, caption: t_i18n('Each flagged entity'), state: 'done' },
    { kind: 'edge', text: first ? t_i18n(verbKey(first.rel, first.dir)) : '?', state: stateOf('first', !!first), both: !!first && firstHopBothWays(rule) },
  ];
  if (rule.hops !== 'direct') {
    preview.push({ kind: 'node', text: rule.inter ? typeLabel(rule.inter) : '?', caption: t_i18n('Through'), state: stateOf('inter', !!rule.inter) });
    preview.push({ kind: 'edge', text: second ? t_i18n(verbKey(second.rel, 'outgoing')) : '?', state: stateOf('second', !!second) });
  }
  preview.push({ kind: 'node', text: endText, caption: t_i18n('Ending at'), state: stateOf('end', rule.ends.length > 0) });

  return (
    <Box sx={{ mt: 2, border: '1px solid', borderColor: 'divider', borderRadius: 1, p: 2.5, display: 'flex', flexDirection: 'column', gap: 2.5 }}>
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
        <Text as="span" variant="content-compact-bold">{t_i18n('Adjust score by')}</Text>
        <Box sx={{ width: 72, flex: 'none' }}>
          <Input
            aria-label={t_i18n('Score adjustment')}
            type="number"
            value={pointsText}
            onChange={(event) => {
              const points = parseScoringPoints(event.target.value);
              setPointsText(event.target.value);
              setPointsError(false);
              if (points !== null) onChange({ ...rule, points });
            }}
          />
        </Box>
        <Text as="span" variant="content-compact">{t_i18n('when the')}</Text>
        {flaggedTypes.length === 1
          ? <Text as="span" variant="content-compact">{typeLabel(flaggedTypes[0]).toLowerCase()}</Text>
          : (
              <Choice
                label={t_i18n('Applies to')}
                value={rule.appliesTo ?? ANY_FLAGGED_ENTITY}
                placeholder=""
                width={210}
                options={[
                  { value: ANY_FLAGGED_ENTITY, label: t_i18n('flagged entity (any type)') },
                  ...flaggedTypes.map((type) => ({ value: type, label: typeLabel(type).toLowerCase() })),
                ]}
                onChange={(value) => onChange(choose(rule, 'appliesTo', { appliesTo: value === ANY_FLAGGED_ENTITY ? null : value }))}
              />
            )}
        <Choice
          label={t_i18n('Condition')}
          value={rule.kind}
          placeholder={t_i18n('Choose a condition…')}
          width={190}
          options={[{ value: 'property', label: t_i18n('has a property…') }, { value: 'linked', label: t_i18n('is linked to…') }]}
          onChange={(value) => onChange(choose(rule, 'kind', { kind: value as PirScoringRuleFormData['kind'] }))}
        />
      </Box>

      {pointsError && (
        <Text as="p" variant="content-caption"><Box component="span" sx={{ color: 'error.main' }}>{t_i18n('Enter a whole number other than 0')}</Box></Text>
      )}

      {rule.kind === 'property' && (
        <PirScoringFilters
          key={rule.appliesTo ?? ANY_FLAGGED_ENTITY}
          value={rule.filters}
          entityTypes={sources}
          onChange={(filters) => onChange({ ...rule, filters })}
        />
      )}

      {rule.kind === 'linked' && (
        <>
          <PathPreview items={preview} direct={rule.hops === 'direct'} />
          <Box sx={{ display: 'grid', gridTemplateColumns: '120px minmax(0, 1fr)', columnGap: 2, rowGap: 1.75, alignItems: 'center' }}>
            <Row label={t_i18n('Linked')}>
              <Choice
                label={t_i18n('Linked')}
                value={rule.hops}
                placeholder={t_i18n('Choose…')}
                options={[{ value: 'direct', label: t_i18n('directly') }, { value: 'two', label: t_i18n('through another entity') }]}
                onChange={(value) => onChange(choose(rule, 'hops', { hops: value as PirScoringRuleFormData['hops'] }))}
              />
            </Row>
            {rule.hops && (
              <Row label={subject}>
                <Choice
                  label={t_i18n('Relationship')}
                  value={first?.value ?? null}
                  placeholder={t_i18n('Choose a relationship…')}
                  options={firstOptions.map((option) => ({ value: option.value, label: t_i18n(verbKey(option.rel, option.dir)) }))}
                  onChange={(value) => {
                    const option = firstOptions.find((candidate) => candidate.value === value);
                    if (option) onChange(choose(rule, 'first', { rel1: option.rel, dir1: option.dir }));
                  }}
                />
              </Row>
            )}
            {first && !isSymmetric(first.rel) && (
              <>
                <span />
                <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.5 }}>
                  <Switch
                    label={t_i18n('Either direction')}
                    checked={firstHopBothWays(rule)}
                    onCheckedChange={(checked) => onChange({ ...rule, bi1: checked })}
                  />
                  <Text as="span" variant="content-caption">
                    <Box component="span" sx={{ color: 'text.secondary' }}>
                      {t_i18n('Also counts "{inverse}": the relationship pointing the other way.', { values: { inverse: t_i18n(inverseKey(first.rel, first.dir)) } })}
                    </Box>
                  </Text>
                </Box>
              </>
            )}
            {two && first && (
              <Row label={t_i18n('a / an')}>
                <Choice
                  label={t_i18n('Type of the entity in between')}
                  value={rule.inter}
                  placeholder={t_i18n('Choose an entity type…')}
                  options={interOptions.map((type) => ({ value: type, label: typeLabel(type) }))}
                  onChange={(value) => onChange(choose(rule, 'inter', { inter: value }))}
                />
              </Row>
            )}
            {two && rule.inter && (
              <Row label={t_i18n('that')}>
                <Choice
                  label={t_i18n('Relationship')}
                  value={second?.rel ?? null}
                  placeholder={t_i18n('Choose a relationship…')}
                  options={secondOptions.map((option) => ({ value: option.rel, label: t_i18n(verbKey(option.rel, 'outgoing')) }))}
                  onChange={(value) => onChange(choose(rule, 'rel2', { rel2: value }))}
                />
              </Row>
            )}
            {pathReady && (
              <Row label={t_i18n('Ending at')}>
                <Box sx={{ maxWidth: 560 }}>
                  <PirScoringEntityPicker value={rule.ends} types={endTypes} onChange={(ends) => onChange({ ...rule, ends })} />
                </Box>
              </Row>
            )}
          </Box>
        </>
      )}

      {complete && (
        <Alert
          severity="info"
          title={sentence({ ...rule, points: typedPoints })}
          description={score !== undefined
            ? t_i18n('From {from} to {to} for these entities.', { values: { from: score, to: Math.max(0, score + typedPoints) } })
            : undefined}
        />
      )}
      <Box sx={{ display: 'flex', gap: 1 }}>
        <Button type="button" size="sm" disabled={!complete} onClick={save}>{t_i18n('Save score')}</Button>
        <Button type="button" priority="secondary" size="sm" onClick={onCancel}>{t_i18n('Cancel')}</Button>
      </Box>
    </Box>
  );
};

export default PirScoringRuleEditor;
