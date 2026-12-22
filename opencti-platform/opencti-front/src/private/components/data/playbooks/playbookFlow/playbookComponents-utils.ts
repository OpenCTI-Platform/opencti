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

import { removeAccentsAndLowerCase } from '../../../../../utils/String';
import type { PlaybookCategory } from './__generated__/PlaybookFlow_playbookComponents.graphql';
import { PlaybookBundleElementsToApply, type PlaybookComponent, type PlaybookComponentConfigSchema, type PlaybookComponents, type PlaybookConfig } from '../types/playbook-types';
import type { PlaybookFlowFormData } from './PlaybookFlowForm';
import type { PlaybookUpdateAction } from './playbookFlowFields/playbookFlowFieldsActions/playbookAction-types';

export const PLAYBOOK_CATEGORY_ORDER = [
  'start_playbook',
  'transform_and_enrich',
  'share_and_access',
  'end_playbook',
] as const;

export interface PlaybookComponentGroup {
  category: PlaybookCategory;
  items: PlaybookComponent[];
}

export function groupAndSortPlaybookComponents(
  components: PlaybookComponents,
  isEntryPoint: boolean,
): PlaybookComponentGroup[] {
  const filtered = components.flatMap((component) => {
    if (!component || component.is_entry_point !== isEntryPoint) return [];
    return component;
  });

  return PLAYBOOK_CATEGORY_ORDER
    .map((category) => ({
      category,
      items: filtered
        .filter((c) => c.category === category)
        .sort((a, b) => a.name.localeCompare(b.name)),
    }))
    .filter((g) => g.items.length > 0);
}

// Keyboard-first palette: keep the components whose translated name or description holds every word
// of the search, case and accent insensitive. An empty search keeps every group as it is.
export function filterPlaybookComponentGroups(
  groups: PlaybookComponentGroup[],
  search: string,
  translate: (value: string) => string = (value) => value,
): PlaybookComponentGroup[] {
  const words = removeAccentsAndLowerCase(search).split(/\s+/).filter((word) => word.length > 0);
  if (words.length === 0) return groups;
  return groups
    .map(({ category, items }) => ({
      category,
      items: items.filter((component) => {
        const haystack = removeAccentsAndLowerCase(`${translate(component.name)} ${translate(component.description ?? '')} ${component.name}`);
        return words.every((word) => haystack.includes(word));
      }),
    }))
    .filter((group) => group.items.length > 0);
}

const isEmptyChoice = (value: unknown): boolean => {
  if (value === undefined || value === null) return true;
  if (typeof value === 'string') return value.trim().length === 0;
  if (Array.isArray(value)) return value.length === 0;
  return false;
};

/**
 * Required fields of a step the user must pick a value for (issue #8353): a required string with
 * options or a required list. The server refuses a step that leaves one empty, with the same rule.
 */
export const requiredChoiceFields = (schema: PlaybookComponentConfigSchema | null | undefined): string[] => {
  if (!schema?.required || !schema.properties) return [];
  const properties = schema.properties as Record<string, { type?: string; oneOf?: unknown[] } | undefined>;
  return schema.required.filter((field) => {
    const property = properties[field];
    if (!property) return false;
    return property.type === 'array' || (property.type === 'string' && Array.isArray(property.oneOf));
  });
};

/**
 * Whether a field of a step form depends on another value and must be hidden.
 * "Apply predefined rule": include_tested_entities applies only to the security coverage rule,
 * and inferences does not apply to it.
 */
export const isConfigurationFieldHidden = (propName: string, values: Pick<PlaybookFlowFormData, 'rule'>): boolean => {
  const isSecurityCoverageRule = values.rule === 'resolve_security_coverage';
  if (propName === 'include_tested_entities') return !isSecurityCoverageRule;
  if (propName === 'inferences') return isSecurityCoverageRule;
  return false;
};

/** The required choices a form's values leave empty. */
export const missingRequiredChoices = (
  schema: PlaybookComponentConfigSchema | null | undefined,
  values: Record<string, unknown>,
): string[] => requiredChoiceFields(schema).filter((field) => isEmptyChoice(values[field]));

/** Whether one field is a required choice left empty; the per-field form validation reads only that field's value. */
export const isRequiredChoiceMissing = (
  schema: PlaybookComponentConfigSchema | null | undefined,
  field: string,
  value: unknown,
): boolean => requiredChoiceFields(schema).includes(field) && isEmptyChoice(value);

export interface NodeData {
  name?: string;
  description?: string;
  configuration?: PlaybookConfig;
  component?: PlaybookComponent;
}
interface ComputeInitialComponentConfigValuesParams {
  action: string | null;
  currentConfig: PlaybookConfig | null;
  configurationSchema: PlaybookComponentConfigSchema | null;
  nodeData?: NodeData;
  selectedComponent?: PlaybookComponent | null;
}

export const computeInitialComponentConfigValues = ({
  action,
  currentConfig,
  nodeData,
  configurationSchema,
  selectedComponent,
}: ComputeInitialComponentConfigValuesParams): PlaybookFlowFormData => {
  const initialValues: PlaybookFlowFormData = {
    name: '',
    description: '',
  };

  const componentIsReplaced = action === 'replace';

  if (!currentConfig || componentIsReplaced) {
    // Get default values from schema.
    initialValues.name = selectedComponent?.name ?? '';
    initialValues.description = '';
    Object.entries(configurationSchema?.properties ?? {})
      .forEach(([propName, property]) => {
        Object.assign(initialValues, { [propName]: property.default });
        if (propName === 'actions') initialValues.actionsFormValues = [];
      });
  } else {
    // Get values from saved config.
    initialValues.name = nodeData?.component?.id === selectedComponent?.id
      ? nodeData?.name ?? ''
      : selectedComponent?.name ?? '';
    initialValues.description = nodeData?.component?.id === selectedComponent?.id
      ? nodeData?.description ?? ''
      : '';
    const actionsFormValues: PlaybookUpdateAction['value'][] = [];
    Object.entries(currentConfig)
      .sort(([keyA], [keyB]) => keyA.localeCompare(keyB))
      .forEach(([key, value]) => {
        if (/actions-\d-value/.test(key)) actionsFormValues.push(value);
        else {
          Object.assign(initialValues, { [key]: value });
        }
        initialValues.actionsFormValues = actionsFormValues;
      });
    // Ensure applyToElements defaults to 'only-main' for existing configs missing it
    if (!initialValues.applyToElements && configurationSchema?.properties?.applyToElements) {
      initialValues.applyToElements = PlaybookBundleElementsToApply.ONLY_MAIN;
    }
  }

  return initialValues;
};
