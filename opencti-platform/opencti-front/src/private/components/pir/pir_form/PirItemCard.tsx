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

import React, { Suspense, useEffect, useMemo, useRef, useState } from 'react';
import { useLazyLoadQuery } from 'react-relay';
import { Button, Icon, IconButton, Input, Separator, Text } from '@filigran/design-system';
import { Box } from '@mui/material';
import { alpha } from '@mui/material/styles';
import { useFormatter } from '../../../../components/i18n';
import { filterValuesContentQuery } from '../../../../components/FilterValuesContent';
import { FilterValuesContentQuery } from '../../../../components/__generated__/FilterValuesContentQuery.graphql';
import type { Filter } from '../../../../utils/filters/filtersHelpers-types';
import { entityTypesFilters, normalizeFilterGroupForBackend, useBuildFilterKeysMapFromEntityType } from '../../../../utils/filters/filtersUtils';
import type { PirItemFormData, PirRuleFormData } from './pir-form-utils';
import { capItemName, defaultItemName, filterSummary, newPirRule, PIR_ITEM_MAX_NAME_LENGTH } from './pir-items';
import PirRuleField, { ruleFilterEntityTypes } from './PirRuleField';

/**
 * Gives a stable React key to each item of a list the user can add to and remove from,
 * so that removing an item does not hand its local state (e.g. a rule's filters) to the next one.
 *
 * @param initialCount Number of items when the list is first rendered.
 * @returns The keys, in the order of the items, and the functions to add or remove one.
 */
const useListKeys = (initialCount: number) => {
  const nextKey = useRef(initialCount);
  const [keys, setKeys] = useState<number[]>(() => Array.from({ length: initialCount }, (_, index) => index));

  const addKey = () => {
    const key = nextKey.current;
    nextKey.current += 1;
    setKeys((previous) => [...previous, key]);
  };

  const removeKey = (index: number) => {
    setKeys((previous) => previous.filter((_, position) => position !== index));
  };

  return { keys, addKey, removeKey };
};

/**
 * A thin line with a word in its middle: "or" between the items, "and" between the rules of a group.
 *
 * @param props.label The word.
 * @param props.primary Stresses the word, inside a group.
 */
export const PirJoinDivider = ({ label, primary = false }: { label: string; primary?: boolean }) => (
  <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, my: 1 }}>
    <Box sx={{ flex: 1 }}><Separator /></Box>
    <Text as="span" variant="content-caption">
      <Box component="span" sx={{ color: primary ? 'primary.main' : 'text.secondary', fontWeight: primary ? 600 : undefined }}>{label}</Box>
    </Text>
    <Box sx={{ flex: 1 }}><Separator /></Box>
  </Box>
);

/**
 * The name of an item: a text button with a pencil, which turns it into a field. Enter or leaving the field saves,
 * Escape cancels.
 *
 * @param props.name The name.
 * @param props.onRename Receives the new name, empty to go back to the default one.
 */
const PirItemName = ({ name, onRename }: { name: string; onRename: (name: string) => void }) => {
  const { t_i18n } = useFormatter();
  const [editing, setEditing] = useState<string | null>(null);
  const field = useRef<HTMLInputElement>(null);
  const cancelled = useRef(false);
  const isEditing = editing !== null;

  // The field takes the focus when the pencil opens it.
  useEffect(() => {
    if (isEditing) {
      cancelled.current = false;
      field.current?.focus();
    }
  }, [isEditing]);

  if (editing !== null) {
    // A blur may follow Escape, when the field goes: the cancel wins.
    const save = () => {
      if (!cancelled.current && editing.trim() !== name) onRename(editing);
      setEditing(null);
    };
    return (
      <Box sx={{ flex: 1, maxWidth: 520 }}>
        <Input
          aria-label={t_i18n('Name')}
          ref={field}
          maxLength={PIR_ITEM_MAX_NAME_LENGTH}
          value={editing}
          onChange={(event) => setEditing(event.target.value)}
          onBlur={save}
          onKeyDown={(event) => {
            if (event.key === 'Enter') {
              // Enter saves the name, never submits the form.
              event.preventDefault();
              save();
            }
            if (event.key === 'Escape') {
              cancelled.current = true;
              setEditing(null);
            }
          }}
        />
      </Box>
    );
  }

  return (
    <Button
      type="button"
      priority="tertiary"
      size="sm"
      title={t_i18n('Rename')}
      endIcon={<Icon name="pencil" size={16} />}
      onClick={() => setEditing(name)}
      style={{ minWidth: 0, maxWidth: '100%' }}
    >
      <Box component="span" sx={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{name}</Box>
    </Button>
  );
};

/**
 * Finds the first filter of each rule, whose values the default names read.
 *
 * @param rules The rules.
 * @returns The first filters.
 */
const firstFilters = (rules: PirRuleFormData[]): Filter[] => rules
  .map((rule) => rule.filters?.filters?.[0])
  .filter((filter): filter is Filter => !!filter);

interface PirItemDefaultNameProps {
  item: PirItemFormData;
  subjectTypes: string[];
  onNames: (name: string | null, ruleNames: (string | null)[]) => void;
}

/**
 * Keeps the default names of an item in step with its rules: the name of an item the user did not rename, and the
 * names of the rules of a group that are empty or still the default this component gave them (a stored or renamed
 * rule name stays). The values of the filters read as their labels, the entities fetched by their ids.
 * Renders nothing.
 *
 * @param props.item The item.
 * @param props.subjectTypes The flagged entity types of the PIR.
 * @param props.onNames Receives the names that changed, null for the ones that did not.
 */
const PirItemDefaultName = ({ item, subjectTypes, onNames }: PirItemDefaultNameProps) => {
  const { t_i18n } = useFormatter();
  const entityTypes = useMemo(() => [...new Set(item.rules.flatMap((rule) => ruleFilterEntityTypes(rule.kind, subjectTypes)))], [item.rules, subjectTypes]);
  const filterKeysMap = useBuildFilterKeysMapFromEntityType(entityTypes);
  const filters = firstFilters(item.rules);
  const { filtersRepresentatives } = useLazyLoadQuery<FilterValuesContentQuery>(
    filterValuesContentQuery,
    { filters: normalizeFilterGroupForBackend({ mode: 'and', filters, filterGroups: [] }) },
    { fetchPolicy: filters.length > 0 ? 'store-or-network' : 'store-only' },
  );
  const representatives = new Map((filtersRepresentatives ?? []).map((representative) => [representative.representativeId, representative.value]));

  const labels = {
    key: (key: string) => t_i18n(filterKeysMap.get(key)?.label ?? key),
    value: (key: string, value: string) => {
      if (key === 'relationship_type' || key === 'type') return t_i18n(`relationship_${value}`);
      if (entityTypesFilters.includes(key)) return t_i18n(`entity_${value}`);
      const type = filterKeysMap.get(key)?.type;
      if (type === 'enum' || type === 'boolean') return t_i18n(value);
      return representatives.get(value) ?? value;
    },
  };
  const summarize = (rule: PirRuleFormData) => filterSummary(rule.filters, labels);
  const name = item.renamed ? item.name : defaultItemName(item, t_i18n, summarize);
  // The default name each rule of the group was last given, by rule position.
  const lastRuleDefaults = useRef<string[]>([]);
  const ruleDefaults = item.kind === 'group' ? item.rules.map((rule) => capItemName(summarize(rule))) : [];
  const nameChange = name !== item.name ? name : null;
  const ruleNameChanges = ruleDefaults.map((ruleDefault, index) => {
    const current = item.rules[index].name ?? '';
    const followsDefault = current === '' || current === lastRuleDefaults.current[index];
    return followsDefault && current !== ruleDefault ? ruleDefault : null;
  });

  useEffect(() => {
    if (nameChange !== null || ruleNameChanges.some((ruleName) => ruleName !== null)) {
      onNames(nameChange, ruleNameChanges);
    }
  }, [nameChange, ruleNameChanges.join('\n')]);

  // After every render: the defaults just computed are the ones the next render compares with.
  useEffect(() => {
    lastRuleDefaults.current = ruleDefaults;
  });

  return null;
};

/**
 * The DOM id of an item card, so the review step can scroll to it.
 *
 * @param itemId The id of the item.
 * @returns The element id.
 */
export const pirItemElementId = (itemId: string) => `pir-item-${itemId}`;

interface PirItemCardProps {
  item: PirItemFormData;
  index: number;
  subjectTypes: string[];
  showErrors: boolean;
  onChange: (item: PirItemFormData) => void;
  onNames: (name: string | null, ruleNames: (string | null)[]) => void;
  onRemove: () => void;
}

/**
 * Renames a rule of a group; an emptied name goes back to the default one.
 *
 * @param rule The rule.
 * @param name The new name.
 * @returns The renamed rule.
 */
const renameRule = (rule: PirRuleFormData, name: string): PirRuleFormData => ({ ...rule, name: name.trim() });

/**
 * One item of the criteria step: a rule, or a group of rules all needed (AND). Its name can be changed with the
 * pencil; until then it follows the rules.
 *
 * @param props.item The item.
 * @param props.index The position of the item in the `items` of the form.
 * @param props.subjectTypes The flagged entity types of the PIR, which the filters of an entity rule read.
 * @param props.showErrors The user tried to leave the step: the errors of the rules show.
 * @param props.onChange Receives the item changed by the user (rules added or removed, renamed).
 * @param props.onNames Receives the default names that changed.
 * @param props.onRemove Removes the item.
 */
export const PirItemCard = ({ item, index, subjectTypes, showErrors, onChange, onNames, onRemove }: PirItemCardProps) => {
  const { t_i18n } = useFormatter();
  const { keys: ruleKeys, addKey: addRuleKey, removeKey: removeRuleKey } = useListKeys(item.rules.length);
  const isGroup = item.kind === 'group';

  /**
   * Renames the item; an emptied name goes back to the default one.
   *
   * @param name The new name.
   */
  const rename = (name: string) => {
    const trimmed = name.trim();
    onChange({ ...item, name: trimmed, renamed: trimmed.length > 0 });
  };

  /**
   * Removes a rule of the group; the group goes with its last rule.
   *
   * @param ruleIndex The position of the rule.
   */
  const removeGroupRule = (ruleIndex: number) => {
    if (item.rules.length === 1) {
      onRemove();
      return;
    }
    removeRuleKey(ruleIndex);
    onChange({ ...item, rules: item.rules.filter((_, position) => position !== ruleIndex) });
  };

  const addGroupRule = () => {
    addRuleKey();
    onChange({ ...item, rules: [...item.rules, newPirRule()] });
  };

  return (
    <Box
      id={pirItemElementId(item.id)}
      sx={{
        border: '1px solid',
        borderColor: isGroup ? 'primary.main' : 'divider',
        bgcolor: isGroup ? (theme) => alpha(theme.palette.primary.main, 0.05) : undefined,
        borderRadius: 1,
        p: 2,
      }}
    >
      <Suspense fallback={null}>
        <PirItemDefaultName item={item} subjectTypes={subjectTypes} onNames={onNames} />
      </Suspense>
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 1, minWidth: 0 }}>
        <PirItemName name={item.name} onRename={rename} />
        {isGroup && (
          <Text as="span" variant="content-caption">
            <Box component="span" sx={{ color: 'text.secondary' }}>{`· ${t_i18n('Group: every rule in it must match')}`}</Box>
          </Text>
        )}
        <Box sx={{ flex: 1 }} />
        <IconButton
          variant="default"
          priority="tertiary"
          aria-label={isGroup ? t_i18n('Remove group') : t_i18n('Remove rule')}
          onClick={onRemove}
          icon={<Icon name="x" size={16} aria-hidden />}
        />
      </Box>
      {!isGroup && item.rules[0] && (
        <PirRuleField
          key={ruleKeys[0]}
          name={`items.${index}.rules.0`}
          subjectTypes={subjectTypes}
          showErrors={showErrors}
        />
      )}
      {isGroup && (
        <>
          {item.rules.map((rule, ruleIndex) => (
            <React.Fragment key={ruleKeys[ruleIndex]}>
              {ruleIndex > 0 && <PirJoinDivider label={t_i18n('and').toUpperCase()} primary />}
              <Box sx={{ border: '1px solid', borderColor: 'divider', borderRadius: 1, p: 2, bgcolor: 'background.paper' }}>
                <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 1, minWidth: 0 }}>
                  <PirItemName
                    name={rule.name || t_i18n('Rule without filters')}
                    onRename={(name) => onChange({
                      ...item,
                      rules: item.rules.map((current, position) => (position === ruleIndex ? renameRule(current, name) : current)),
                    })}
                  />
                  <Box sx={{ flex: 1 }} />
                  <IconButton
                    variant="default"
                    priority="tertiary"
                    aria-label={t_i18n('Remove rule')}
                    onClick={() => removeGroupRule(ruleIndex)}
                    icon={<Icon name="x" size={16} aria-hidden />}
                  />
                </Box>
                <PirRuleField
                  name={`items.${index}.rules.${ruleIndex}`}
                  subjectTypes={subjectTypes}
                  showErrors={showErrors}
                />
              </Box>
            </React.Fragment>
          ))}
          <Box sx={{ mt: 1 }}>
            <Button type="button" priority="tertiary" size="sm" startIcon={<Icon name="plus" size={16} />} onClick={addGroupRule}>
              {t_i18n('Add rule to group')}
            </Button>
          </Box>
        </>
      )}
    </Box>
  );
};
