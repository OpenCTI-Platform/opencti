import React, { FunctionComponent, ReactNode, useId, useState } from 'react';
import { Checkbox } from '@filigran/design-system';
import { ChevronRightOutlined, ExpandLessOutlined, ExpandMoreOutlined } from '@mui/icons-material';
import { useTheme } from '@mui/material/styles';
import Button from '@common/button/Button';
import IconButton from '@common/button/IconButton';
import { useFormatter } from '../../../../components/i18n';
import useEnterpriseEdition from '../../../../utils/hooks/useEnterpriseEdition';
import EEChip from '../../common/entreprise_edition/EEChip';
import EETooltip from '../../common/entreprise_edition/EETooltip';
import type { Theme } from '../../../../components/Theme';
import {
  ConfigPresetForcedItems,
  ConfigPresetRequiredBy,
  ConfigPresetSelection,
  countConfigPresetCheckedItems,
  countConfigPresetItems,
  getConfigPresetCheckboxState,
  groupConfigPresetTypes,
  isSingletonConfigPresetType,
  toggleConfigPresetTypes,
} from './configPresetSelection';
import ConfigPresetProgressiveList from './ConfigPresetProgressiveList';
import { isConfigPresetRowToggleClick } from './configPresetRowToggle';
import { ConfigPresetTypeRequiredDescription } from './ConfigPresetDescription';
import { ConfigPresetItemRow } from './ConfigPresetItemRow';

interface ConfigPresetExpandableRowProps {
  label: string;
  description?: ReactNode;
  checked: boolean | 'indeterminate';
  disabled?: boolean;
  // Next to the chevron: a choice that applies to the rows below
  actions?: ReactNode;
  onCheckedChange: (checked: boolean) => void;
  expanded: boolean;
  onToggleExpanded: () => void;
  children: ReactNode;
}

// A checkbox with a chevron that shows or hides the rows below it (a group, or a type with several items)
const ConfigPresetExpandableRow: FunctionComponent<ConfigPresetExpandableRowProps> = ({
  label,
  description,
  checked,
  disabled,
  actions,
  onCheckedChange,
  expanded,
  onToggleExpanded,
  children,
}) => {
  const { t_i18n } = useFormatter();
  const theme = useTheme<Theme>();
  const contentId = useId();
  return (
    <div>
      <div
        data-testid="config-preset-expandable-row"
        role="presentation"
        style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: theme.spacing(1, 0), cursor: 'pointer' }}
        onClick={(event) => {
          if (isConfigPresetRowToggleClick(event)) {
            onToggleExpanded();
          }
        }}
      >
        <Checkbox label={label} description={description} checked={checked} disabled={disabled} onCheckedChange={(value) => onCheckedChange(value === true)} />
        <div style={{ display: 'flex', alignItems: 'center', gap: theme.spacing(1) }}>
          {actions}
          <IconButton
            aria-label={expanded ? t_i18n('Collapse {name}', { values: { name: label } }) : t_i18n('Expand {name}', { values: { name: label } })}
            aria-expanded={expanded}
            aria-controls={contentId}
            onClick={onToggleExpanded}
          >
            {expanded ? <ExpandLessOutlined /> : <ExpandMoreOutlined />}
          </IconButton>
        </div>
      </div>
      {expanded && (
        <div id={contentId} style={{ display: 'flex', flexDirection: 'column', gap: theme.spacing(1.5), padding: theme.spacing(0, 0, 2, 3.5) }}>
          {children}
        </div>
      )}
    </div>
  );
};

interface AccordionItem {
  readonly key: string;
  readonly label: string;
  readonly translatable: boolean;
  readonly isDefault: boolean;
  // A setting that is on or off: whether it is on
  readonly isEnabled?: boolean | null;
  readonly dependsOn: ReadonlyArray<{ readonly type: string; readonly key: string }>;
}

export interface ConfigPresetAccordionType {
  readonly key: string;
  readonly label: string;
  readonly description: string;
  readonly group: { readonly key: string; readonly label: string };
  readonly items: ReadonlyArray<AccordionItem>;
  readonly itemsPageInfo: { readonly globalCount: number; readonly hasNextPage?: boolean };
  // The type is part of the Enterprise Edition and the platform has not got it: it has no item, and its row opens the license dialog
  readonly lockedByEnterpriseEdition?: boolean;
}

// A type may have no description: the translation of an empty text is an error
export const describeType = (t_i18n: (text: string) => string, type: { readonly description: string }) => (type.description ? t_i18n(type.description) : undefined);

// Under the label of a setting that is on or off: its value
export const describeEnabled = (t_i18n: (text: string) => string, isEnabled: boolean) => t_i18n(isEnabled ? 'Enabled' : 'Disabled');

// A type the platform cannot use: one row that stays unchecked, with the chip, and opens the license dialog.
// Also the row of a locked type in the partial import, which shows one type only
export const ConfigPresetLockedTypeRow: FunctionComponent<{ type: Pick<ConfigPresetAccordionType, 'label' | 'description'>; title?: string }> = ({ type, title }) => {
  const { t_i18n } = useFormatter();
  const theme = useTheme<Theme>();
  const isEnterpriseEdition = useEnterpriseEdition();
  // The whole row opens the license dialog: its disabled checkbox and chip let the row's pointer cursor through instead of showing their own
  return (
    <EETooltip title={title}>
      <div style={{ cursor: isEnterpriseEdition ? undefined : 'pointer' }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: theme.spacing(1), pointerEvents: 'none' }}>
          <Checkbox label={t_i18n(type.label)} description={describeType(t_i18n, type)} checked={false} disabled />
          <EEChip feature={t_i18n(type.label)} size="sm" clickable={false} />
        </div>
      </div>
    </EETooltip>
  );
};

interface ConfigPresetSelectionAccordionProps<T extends ConfigPresetAccordionType> {
  types: ReadonlyArray<T>;
  selection: ConfigPresetSelection;
  forced: ConfigPresetForcedItems;
  requiredBy: ConfigPresetRequiredBy;
  onSelectionChange: (selection: ConfigPresetSelection) => void;
  disabled?: boolean;
  // A type with more items than its first page is managed in a sub-view (the export)
  onManageType?: (typeKey: string) => void;
  // The row of an item, the checkbox row of the export by default; also the only row of a type with a single item that has the key of the type
  renderItem?: (type: T, item: T['items'][number]) => ReactNode;
  // What is shown on the row of a type, next to its chevron (the choice for all its items)
  renderTypeActions?: (type: T) => ReactNode;
  // The types that start expanded, and the groups that hold one; without it, types start collapsed. Groups start collapsed, but for the ones that hold a type that starts expanded
  isExpandedByDefault?: (type: T) => boolean;
  // The groups the user opened or closed, when the parent keeps them (the export drawer unmounts the accordion for its sub-view); the accordion keeps its own otherwise
  expandedGroups?: Record<string, boolean>;
  onExpandedGroupsChange?: (expandedGroups: Record<string, boolean>) => void;
  // The tooltip of a type that needs the Enterprise Edition the platform does not have yet, which opens the license dialog
  lockedTitle?: string;
  // The items that cannot be checked yet (a configuration to enter), by type key: a checkbox whose other items are all checked unchecks them
  uncheckableItems?: ConfigPresetForcedItems;
}

// The groups, types and items of a bundle with their checkboxes, counts and chevrons: shared by the export drawer and the import preview
const ConfigPresetSelectionAccordion = <T extends ConfigPresetAccordionType>({
  types,
  selection,
  forced,
  requiredBy,
  onSelectionChange,
  disabled = false,
  onManageType,
  renderItem,
  renderTypeActions,
  isExpandedByDefault,
  expandedGroups: controlledGroups,
  onExpandedGroupsChange,
  lockedTitle,
  uncheckableItems,
}: ConfigPresetSelectionAccordionProps<T>) => {
  const { t_i18n } = useFormatter();
  const isLocked = (type: T) => !!type.lockedByEnterpriseEdition;
  const [ownGroups, setOwnGroups] = useState<Record<string, boolean>>({});
  const expandedGroups = controlledGroups ?? ownGroups;
  const setExpandedGroups = onExpandedGroupsChange ?? setOwnGroups;
  const [expandedTypes, setExpandedTypes] = useState<Record<string, boolean>>({});
  const isGroupExpanded = (key: string, groupTypes: ReadonlyArray<T>) => expandedGroups[key] ?? (isExpandedByDefault ? groupTypes.some(isExpandedByDefault) : false);
  const isExpanded = (type: T) => expandedTypes[type.key] ?? (isExpandedByDefault?.(type) ?? false);
  const typeLabel = (type: T) => `${t_i18n(type.label)} (${countConfigPresetCheckedItems([type], selection, forced)}/${type.itemsPageInfo.globalCount})`;
  const typeState = (type: T) => getConfigPresetCheckboxState([type], selection, forced);
  const typeDescription = (type: T) => {
    const description = describeType(t_i18n, type);
    const requiredCount = Object.keys(requiredBy[type.key] ?? {}).length;
    return requiredCount > 0 ? <ConfigPresetTypeRequiredDescription description={description} count={requiredCount} /> : description;
  };
  const isEmpty = (type: T) => type.itemsPageInfo.globalCount === 0;
  // An indeterminate checkbox checks its items on a click: when the ones left are the items that cannot be checked, it unchecks them instead
  const isEveryCheckableChecked = (toggled: ReadonlyArray<T>) => {
    const uncheckableCount = toggled.reduce((count, type) => count + (uncheckableItems?.[type.key]?.length ?? 0), 0);
    return countConfigPresetCheckedItems(toggled, selection, forced) >= countConfigPresetItems(toggled) - uncheckableCount;
  };
  const toggleTypes = (toggled: ReadonlyArray<T>, checked: boolean) => {
    onSelectionChange(toggleConfigPresetTypes(selection, toggled, checked && !isEveryCheckableChecked(toggled)));
  };
  const toggleType = (type: T, checked: boolean) => toggleTypes([type], checked);
  const theme = useTheme<Theme>();
  return (
    <div>
      {groupConfigPresetTypes(types).map((group) => (
        <div key={group.key} style={{ borderBottom: `1px solid ${theme.palette.divider}` }}>
          <ConfigPresetExpandableRow
            label={`${t_i18n(group.label)} (${countConfigPresetCheckedItems(group.types, selection, forced)}/${group.types.reduce((count, type) => count + type.itemsPageInfo.globalCount, 0)})`}
            checked={getConfigPresetCheckboxState(group.types, selection, forced)}
            disabled={disabled || group.types.every((type) => isLocked(type) || isEmpty(type))}
            onCheckedChange={(checked) => toggleTypes(group.types, checked)}
            expanded={isGroupExpanded(group.key, group.types)}
            onToggleExpanded={() => setExpandedGroups({ ...expandedGroups, [group.key]: !isGroupExpanded(group.key, group.types) })}
          >
            {group.types.map((type) => {
              // Nothing of the type is listed, checked or counted until the platform has the license
              if (isLocked(type)) {
                return <ConfigPresetLockedTypeRow key={type.key} type={type} title={lockedTitle} />;
              }
              // A type without item has nothing to check or to expand: one disabled row, with its description
              if (isEmpty(type)) {
                return <Checkbox key={type.key} label={typeLabel(type)} description={describeType(t_i18n, type)} checked={false} disabled />;
              }
              // A type whose only item has the key of the type is one row, not a type with an item of the same name below it
              if (isSingletonConfigPresetType(type)) {
                if (renderItem) {
                  return <React.Fragment key={type.key}>{renderItem(type, type.items[0])}</React.Fragment>;
                }
                return (
                  <Checkbox
                    key={type.key}
                    label={t_i18n(type.label)}
                    description={typeof type.items[0].isEnabled === 'boolean' ? describeEnabled(t_i18n, type.items[0].isEnabled) : describeType(t_i18n, type)}
                    checked={typeState(type)}
                    disabled={disabled}
                    onCheckedChange={(checked) => toggleType(type, checked === true)}
                  />
                );
              }
              if (onManageType && type.itemsPageInfo.hasNextPage) {
                return (
                  <div key={type.key} style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                    <Checkbox
                      label={typeLabel(type)}
                      description={typeDescription(type)}
                      checked={typeState(type)}
                      onCheckedChange={(checked) => toggleType(type, checked === true)}
                    />
                    <Button variant="tertiary" endIcon={<ChevronRightOutlined />} onClick={() => onManageType(type.key)}>
                      {t_i18n('Manage')}
                    </Button>
                  </div>
                );
              }
              return (
                <ConfigPresetExpandableRow
                  key={type.key}
                  label={typeLabel(type)}
                  description={typeDescription(type)}
                  checked={typeState(type)}
                  disabled={disabled}
                  actions={renderTypeActions?.(type)}
                  onCheckedChange={(checked) => toggleType(type, checked)}
                  expanded={isExpanded(type)}
                  onToggleExpanded={() => setExpandedTypes((current) => ({ ...current, [type.key]: !isExpanded(type) }))}
                >
                  <ConfigPresetProgressiveList
                    items={type.items}
                    getKey={(item) => item.key}
                    renderItem={(item) => (renderItem
                      ? renderItem(type, item)
                      : <ConfigPresetItemRow typeKey={type.key} item={item} selection={selection} forced={forced} requiredBy={requiredBy} onSelectionChange={onSelectionChange} />)}
                  />
                </ConfigPresetExpandableRow>
              );
            })}
          </ConfigPresetExpandableRow>
        </div>
      ))}
    </div>
  );
};

export default ConfigPresetSelectionAccordion;
