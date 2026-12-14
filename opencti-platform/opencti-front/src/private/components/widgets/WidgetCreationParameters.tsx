import TextField from '@mui/material/TextField';
import ReactMde from 'react-mde';
import FormControl from '@mui/material/FormControl';
import InputLabel from '@mui/material/InputLabel';
import {
  Checkbox,
  Input,
  Select,
  SelectContent,
  SelectItem,
  SelectLabel,
  SelectTrigger,
  SelectValue,
  Tooltip as FdsTooltip,
  TooltipContent,
  TooltipTrigger,
} from '@filigran/design-system';
import { stixCyberObservablesLinesAttributesQuery } from '@components/observations/stix_cyber_observables/StixCyberObservablesLines';
import * as R from 'ramda';
import FormControlLabel from '@mui/material/FormControlLabel';
import Switch from '@mui/material/Switch';
import Tooltip from '@mui/material/Tooltip';
import InputAdornment from '@mui/material/InputAdornment';
import { InformationOutline } from 'mdi-material-ui';
import React, { useState } from 'react';
import { StixCyberObservablesLinesAttributesQuery$data } from '@components/observations/stix_cyber_observables/__generated__/StixCyberObservablesLinesAttributesQuery.graphql';
import WidgetColumnsCustomizationInput from '@components/widgets/WidgetColumnsCustomizationInput';
import {
  fintelEntityLinkColumn,
  getCustomAttributesColumns,
  getDefaultCustomAttributesColumns,
  getDefaultWidgetColumns,
  getWidgetColumns,
} from '@components/widgets/WidgetListsDefaultColumns';
import { useWidgetBreakdownState, useWidgetConfigContext } from '@components/widgets/WidgetConfigContext';
import useWidgetConfigValidateForm from '@components/widgets/useWidgetConfigValidateForm';
import WidgetAttributesInputContainer, { widgetAttributesInputInstanceQuery } from '@components/widgets/WidgetAttributesInputContainer';
import { WidgetAttributesInputContainerInstanceQuery$data } from '@components/widgets/__generated__/WidgetAttributesInputContainerInstanceQuery.graphql';
import { QueryRenderer } from 'src/relay/environment';
import { isNotEmptyField } from 'src/utils/utils';
import { capitalizeFirstLetter } from 'src/utils/String';
import MarkdownDisplay from '../../../components/markdownDisplay/MarkdownDisplay';
import { useFormatter } from 'src/components/i18n';
import { findFiltersFromKeys, getEntityTypeThreeFirstLevelsFilterValues, isDraftWorkspaceFilterGroup, SELF_ID, SELF_ID_VALUE } from 'src/utils/filters/filtersUtils';
import useAttributes from '../../../utils/hooks/useAttributes';
import type { WidgetColumn, WidgetParameters, WidgetPerspective } from 'src/utils/widget/widget';
import { getCurrentAvailableParameters, getCurrentCategory, getMaxResultCount, getWidgetInterval } from 'src/utils/widget/widgetUtils';
import EntitySelectWithTypes from '../../../components/fields/EntitySelectWithTypes';
import useAuth from '../../../utils/hooks/useAuth';
import type { WidgetVisualizationTypes } from 'src/utils/widget/widgetUtils';
import Grid from '@mui/material/Grid';
import { Box, Typography } from '@mui/material';
import WidgetCustomAttributesColumnsInput, { WidgetColumnsLayout } from '@components/widgets/WidgetCustomAttributesColumnsInput';
import { getEntityTypeFromFilters, getWidgetColumnsEntityType, mergeAvailableAndSelectedColumns } from './WidgetCreationParameters.utils';
import { WIDE_TABLE_COLUMN_THRESHOLD } from 'src/utils/htmlToPdf/utils/pdfTableWidth';
import useCustomFieldWidgetColumns from '@components/widgets/useCustomFieldWidgetColumns';
import { getCustomFieldLabelFromFilterKeysSchema, isCustomFieldAttribute } from 'src/utils/customFields';
import { FilterGroup } from 'src/utils/filters/filtersHelpers-types';
import WidgetBreakdownSelection from './WidgetBreakdownSelection';
import WidgetColorPaletteField, { WIDGET_TYPES_WITH_PALETTE } from './WidgetColorPaletteField';
import WidgetColorGradientField, { WIDGET_TYPES_WITH_GRADIENT } from './WidgetColorGradientField';
import { useDashboardColors, useDashboardColorsEnabled, useThemeChartColors } from '../../../utils/hooks/useWidgetValueColors';

const WidgetCreationParameters = () => {
  const { metricsDefinition } = useAttributes();

  const { t_i18n } = useFormatter();
  const {
    platformModuleHelpers: { isRuntimeFieldEnable },
    schema: { filterKeysSchema },
  } = useAuth();
  const { ignoredAttributesInDashboards } = useAttributes();
  const [selectedTab, setSelectedTab] = useState<'write' | 'preview' | undefined>('write');

  const isRuntimeSort = isRuntimeFieldEnable() ?? false;
  const runtimeSortByValues = isRuntimeSort ? [ // values sortable only if runtime mapping is enabled
    'createdBy',
    'creator',
    'objectMarking',
    'observable_value',
  ] : [];
  const sortByValues = [
    'created',
    'created_at',
    'modified',
    'updated_at',
    'name',
    'valid_from',
    'valid_until',
    'entity_type',
    ...runtimeSortByValues,
    'value',
    'x_opencti_workflow_id',
    'opinions_metrics_mean',
    'opinions_metrics_max',
    'opinions_metrics_min',
    'opinions_metrics_total',
  ];

  const draftWorkspaceSortByValues: { value: string; label: string }[] = [
    { value: 'name', label: 'Name' },
    { value: 'created_at', label: 'Creation date' },
    { value: 'draft_status', label: 'Processing status' },
    { value: 'objectAssignee', label: 'Assignee' },
    { value: 'objectParticipant', label: 'Participant' },
    { value: 'creator', label: 'Creator' },
    { value: 'createdBy', label: 'Author' },
    { value: 'workflowInstance', label: 'Workflow status' },
  ];

  const AUDIT_WIDGET_ATTRIBUTES = [
    'entity_type',
    'context_data.id',
    'context_data.created_by_ref_id',
    'context_data.labels_ids',
    'context_data.marking_definitions',
    'context_data.creator_ids',
    'context_data.search',
    'event_type',
    'event_scope',
    'user_id',
    'group_ids',
    'organization_ids',
  ];

  const ENTITIES_WIDGET_COMMON_ATTRIBUTES = [
    'created-by.internal_id',
    'object-label.internal_id',
    'object-assignee.internal_id',
    'object-marking.internal_id',
    'kill-chain-phase.internal_id',
    'x_opencti_workflow_id',
  ];

  const RELATIONSHIPS_WIDGET_ATTRIBUTES = [
    { value: 'internal_id', label: 'Entity' },
    { value: 'entity_type', label: 'Entity type' },
    { value: 'relationship_type', label: 'Relationship type' },
    { value: 'created-by.internal_id', label: 'Author' },
    { value: 'object-marking.internal_id', label: 'Marking definition' },
    { value: 'kill-chain-phase.internal_id', label: 'Kill chain phase' },
    { value: 'creator_id', label: 'Creator' },
    { value: 'x_opencti_workflow_id', label: 'Processing status' },
  ];

  const {
    config,
    setConfigWidget,
    host,
    setConfigVariableName,
    setDataSelectionWithIndex,
  } = useWidgetConfigContext();
  const { type, dataSelection, parameters } = config.widget;
  const breakdown = useWidgetBreakdownState();
  const { isWidgetVarNameAlreadyUsed, isVariableNameValid, isDateAttributeValid } = useWidgetConfigValidateForm();
  const widgetCategory = getCurrentCategory(type);

  const alreadyUsedInstances = (host.kind === 'fintelTemplate' ? host.fintelWidgets : []).flatMap(({ widget }) => {
    if (widget.type !== 'attribute') return [];
    return widget.dataSelection[0].instance_id ?? [];
  });

  const handleChangeDataValidationParameter = (
    i: number,
    key: string,
    value: string | boolean | null,
    isNumber = false,
  ) => {
    if (value === null) {
      throw Error(t_i18n('This value cannot be null'));
    }
    const newDataSelection = dataSelection.map((data, n) => {
      if (n === i) {
        return {
          ...data,
          [key]: isNumber && typeof value !== 'boolean' ? parseInt(value, 10) : value,
        };
      }
      return data;
    });
    setConfigWidget({ ...config.widget, dataSelection: newDataSelection });
  };

  const handleChangeDataValidationColumns = (
    i: number,
    value: WidgetColumn[],
  ) => {
    if (value === null) {
      throw Error(t_i18n('This value cannot be null'));
    }
    const newDataSelection = dataSelection.map((data, n) => {
      if (n === i) {
        return {
          ...data,
          columns: value.map((v) => ({ ...v, variableName: v.variableName ?? v.attribute })),
        };
      }
      return data;
    });
    setConfigWidget({ ...config.widget, dataSelection: newDataSelection });
  };

  const handleToggleDataValidationIsTo = (i: number) => {
    const newDataSelection = dataSelection.map((data, n) => {
      if (n === i) {
        return { ...data, isTo: !data.isTo };
      }
      return data;
    });
    setConfigWidget({ ...config.widget, dataSelection: newDataSelection });
  };

  const handleToggleParameter = (parameter: keyof WidgetParameters) => {
    setConfigWidget({
      ...config.widget,
      parameters: {
        ...config.widget.parameters,
        [parameter]: !parameters[parameter],
      },
    });
  };

  const handleChangeParameter = (parameter: string, value: string) => {
    setConfigWidget({
      ...config.widget,
      parameters: {
        ...config.widget.parameters,
        [parameter]: value,
      },
    });
  };

  // TAS-1466 US.3: what the "Dashboard palette" option resolves to: the dashboard's, else the viewer's theme's
  const dashboardColors = useDashboardColors();
  const isDashboardColors = useDashboardColorsEnabled();
  const themeChartColors = useThemeChartColors();

  // TAS-1466: null = follow the dashboard palette
  const handleChangeColorPalette = (colorPalette: WidgetParameters['colorPalette']) => {
    setConfigWidget({
      ...config.widget,
      parameters: { ...config.widget.parameters, colorPalette },
    });
  };

  // TAS-1466 US.5: null = follow the dashboard gradient
  const handleChangeColorGradient = (colorGradient: WidgetParameters['colorGradient']) => {
    setConfigWidget({
      ...config.widget,
      parameters: { ...config.widget.parameters, colorGradient },
    });
  };

  const getCurrentSelectedEntityTypes = (index: number) => {
    return R.uniq(
      findFiltersFromKeys(dataSelection[index]?.filters?.filters ?? [], [
        'fromTypes',
        'toTypes',
        'entity_type',
      ])
        .map((f) => f.values)
        .flat(),
    );
  };

  const setColumns = (index: number, newColumns: WidgetColumn[]) => {
    const prevSelection = dataSelection[index];
    const newSelection = { ...prevSelection, columns: newColumns };
    setDataSelectionWithIndex(newSelection, index);
  };

  // Resolves the single entity type targeted by a filter group (same heuristic as used
  // below to enable per-entity-type list columns), used to fetch the applicable custom
  // field columns. Hooks are called with a fixed, entityType-independent call count here
  // (once for the "list" columns picker, once for the "custom-attributes" columns picker)
  // to respect the rules of hooks regardless of how many data selections a widget has.
  const getSingleEntityTypeFromFilters = (filterGroup?: FilterGroup | null): string | undefined => {
    if (!filterGroup) return undefined;
    const entityTypeFilters = getEntityTypeThreeFirstLevelsFilterValues(filterGroup);
    const hasSingleEntityType = entityTypeFilters.length === 1;
    const otherFiltersLength = filterGroup?.filters?.filter((filter) => filter.key !== 'entity_type')?.length;
    if (filterGroup.mode === 'and' && hasSingleEntityType && otherFiltersLength >= 0) {
      return entityTypeFilters[0];
    }
    if (filterGroup.mode === 'or' && hasSingleEntityType && otherFiltersLength === 0) {
      return entityTypeFilters[0];
    }
    return undefined;
  };
  const listEntityType = getSingleEntityTypeFromFilters(dataSelection[0]?.filters);
  const { columns: listCustomFieldColumns, loading: listCustomFieldColumnsLoading } = useCustomFieldWidgetColumns(listEntityType);
  const customAttributesEntityType = host.kind === 'custom-view' ? host.customViewTargetEntityType : undefined;
  const { columns: customAttributesCustomFieldColumns, loading: customAttributesCustomFieldColumnsLoading } = useCustomFieldWidgetColumns(customAttributesEntityType);

  const setLayout = (index: number, newLayout: WidgetColumnsLayout) => {
    const prevSelection = dataSelection[index];
    const entityType = host.kind === 'custom-view'
      ? host.customViewTargetEntityType
      : undefined;

    const newSelection = {
      ...prevSelection,
      layout: newLayout,
      columns: prevSelection.columns?.length
        ? prevSelection.columns
        : getDefaultCustomAttributesColumns(entityType),
    };
    setDataSelectionWithIndex(newSelection, index);
  };

  let varNameError = '';
  if (isWidgetVarNameAlreadyUsed) {
    varNameError = t_i18n('This name is already used for an other widget');
  } else if (!isVariableNameValid) {
    varNameError = t_i18n('Only letters, numbers and special chars _ and - are allowed');
  }

  const uniqueParameterEnabled = (
    perspective: WidgetPerspective | null | undefined,
    visualizationType: WidgetVisualizationTypes | '',
  ): boolean => {
    return perspective === 'audits'
      && (['number', 'line', 'area'].includes(visualizationType))
      && !getCurrentAvailableParameters(type).includes('attribute');
  };
  const maxResultCount = getMaxResultCount(type);

  const distinctLabel = (
    <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
      <Typography>{t_i18n('Distinct')}</Typography>
      <Tooltip
        title={t_i18n('Count the number of distinct values in a specified field')}
      >
        <InformationOutline
          fontSize="small"
          color="primary"
        />
      </Tooltip>
    </Box>
  );

  /**
   * Renders the attribute selection section for audit perspective widgets.
   * Includes a "Distinct" checkbox when unique counting is enabled, and a dropdown to select the audit attribute.
   */
  const auditAttributeSelectionSection = (uniqueParameterEnabled: boolean, dataSelectionIndex: number) => {
    const isAttributeSelectionDisabled = uniqueParameterEnabled && !dataSelection[dataSelectionIndex].unique;
    const attributeSize = uniqueParameterEnabled ? 10 : 12;
    // A breakdown counts every event: distinct values can only be counted without the field the widget keeps
    const isDistinctLockedByBreakdown = !!breakdown.field;

    const uniqueDataCheckbox = () => {
      const inline = dataSelection.length === 1;
      // The library box carries its own label, so the inline case no longer
      // needs a FormControlLabel around it -- only the label text differs.
      const checkbox = (
        <Checkbox
          style={{ marginLeft: inline ? 0 : -24 }}
          label={inline ? distinctLabel : undefined}
          aria-label={inline ? undefined : t_i18n('Distinct')}
          disabled={isDistinctLockedByBreakdown}
          onCheckedChange={(checked) => handleChangeDataValidationParameter(
            dataSelectionIndex,
            'unique',
            checked === true,
          )}
          checked={dataSelection[dataSelectionIndex].unique ?? undefined}
        />
      );
      return (
        <Grid size={inline ? 2 : 1.5} style={{ display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
          {isDistinctLockedByBreakdown ? (
            <FdsTooltip>
              <TooltipTrigger asChild>
                {/* FDS-WORKAROUND #68: a disabled library Checkbox cannot trigger its own tooltip,
                    so this span takes the hover and focus — see fds-migration/LIBRARY-FEEDBACK.md #68 */}
                {/* eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex */}
                <span tabIndex={0}>{checkbox}</span>
              </TooltipTrigger>
              <TooltipContent>{t_i18n('A breakdown counts every event: it cannot count distinct values.')}</TooltipContent>
            </FdsTooltip>
          ) : checkbox}
        </Grid>
      );
    };

    return (
      <Grid container spacing={4} sx={{ width: '100%' }}>
        {uniqueParameterEnabled && uniqueDataCheckbox()}
        <Grid size={attributeSize}>
          <FormControl
            fullWidth={true}
          >
            <Select
              value={dataSelection[dataSelectionIndex].attribute ?? 'entity_type'}
              disabled={isAttributeSelectionDisabled}
              onValueChange={(value) => handleChangeDataValidationParameter(
                dataSelectionIndex,
                'attribute',
                value,
              )
              }
            >
              <SelectLabel>{t_i18n('Attribute')}</SelectLabel>
              <SelectTrigger className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent aria-label={t_i18n('Attribute')}>
                {AUDIT_WIDGET_ATTRIBUTES.map((value) => (
                  <SelectItem
                    key={value}
                    value={value}
                  >
                    {t_i18n(capitalizeFirstLetter(value))}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </FormControl>
        </Grid>
      </Grid>
    );
  };

  return (
    <div style={{ marginTop: 20 }}>
      <TextField
        label={t_i18n('Title')}
        required={host.kind === 'fintelTemplate'}
        fullWidth={true}
        value={parameters.title}
        disabled={dataSelection[0]?.instance_id === SELF_ID}
        onChange={(event) => handleChangeParameter('title', event.target.value)}
      />

      {(host.kind === 'fintelTemplate' && type !== 'attribute') && (
        <div style={{ marginTop: 20 }}>
          <TextField
            label={t_i18n('Variable name')}
            required
            fullWidth={true}
            value={config.fintelVariableName}
            onChange={(event) => setConfigVariableName(event.target.value)}
            error={isWidgetVarNameAlreadyUsed || !isVariableNameValid}
            helperText={varNameError}
            slotProps={{
              input: {
                startAdornment: <InputAdornment position="start">$</InputAdornment>,
              },
            }}
          />
        </div>
      )}

      {widgetCategory === 'text' && (
        <div style={{ marginTop: 20 }}>
          <InputLabel shrink={true}>{t_i18n('Content')}</InputLabel>
          <ReactMde
            value={parameters.content ?? undefined}
            onChange={(value) => handleChangeParameter('content', value)}
            selectedTab={selectedTab}
            onTabChange={(tab) => setSelectedTab(tab)}
            generateMarkdownPreview={(markdown) => Promise.resolve(
              <MarkdownDisplay
                content={markdown}
                remarkGfmPlugin={true}
                commonmark={true}
              />,
            )}
            l18n={{
              write: t_i18n('Write'),
              preview: t_i18n('Preview'),
              uploadingImage: t_i18n('Uploading image'),
              pasteDropSelect: t_i18n('Paste'),
            }}
            minEditorHeight={100}
            maxEditorHeight={100}
          />
        </div>
      )}

      {widgetCategory === 'timeseries' && (
        <Select
          value={getWidgetInterval(parameters)}
          onValueChange={(value) => handleChangeParameter('interval', value)
          }
        >
          <SelectLabel>{t_i18n('Interval')}</SelectLabel>
          <SelectTrigger className="w-full">
            <SelectValue />
          </SelectTrigger>
          <SelectContent aria-label={t_i18n('Interval')}>
            <SelectItem value="day">{t_i18n('Day')}</SelectItem>
            <SelectItem value="week">{t_i18n('Week')}</SelectItem>
            <SelectItem value="month">{t_i18n('Month')}</SelectItem>
            <SelectItem value="quarter">{t_i18n('Quarter')}</SelectItem>
            <SelectItem value="year">{t_i18n('Year')}</SelectItem>
          </SelectContent>
        </Select>
      )}
      <WidgetBreakdownSelection />
      {uniqueParameterEnabled(dataSelection[0].perspective, type) && dataSelection.length > 1 && (
        <Grid container sx={{ pt: 4 }} spacing={4}>
          <Grid size={1.5}>
            {distinctLabel}
          </Grid>
          <Grid size={10.5}>
            <Typography>{t_i18n('Attributes')}</Typography>
          </Grid>
        </Grid>
      )}
      <>
        {Array(dataSelection.length)
          .fill(0)
          .map((_, i) => {
            const selection = dataSelection[i];
            const currentInstanceId = selection.instance_id;
            const isNumberError = (selection.number ?? 10) > maxResultCount;
            const limitHelper = `${t_i18n('The number of results should be lower than')} ${maxResultCount}`;
            const perspective = selection.perspective;
            const selectedEntityType = getEntityTypeFromFilters(selection.filters);

            return (
              <div key={i} data-testid={`widget-params-selection-${i}`}>
                {type === 'attribute' && (
                  <div style={{ marginTop: 20 }}>
                    <FormControl fullWidth={true}>
                      {(currentInstanceId && currentInstanceId !== SELF_ID) ? (
                        <QueryRenderer
                          query={widgetAttributesInputInstanceQuery}
                          variables={{ id: currentInstanceId }}
                          render={({ props: instanceProps }: { props: WidgetAttributesInputContainerInstanceQuery$data }) => {
                            const selectedInstance = instanceProps?.stixCoreObject;
                            return (
                              <EntitySelectWithTypes
                                key="id"
                                label={t_i18n('Instance')}
                                value={selectedInstance ? {
                                  value: selectedInstance.id,
                                  label: selectedInstance.representative.main,
                                  type: selectedInstance.entity_type,
                                } : null}
                                entitiesToExclude={alreadyUsedInstances}
                                handleChange={(value) => handleChangeDataValidationParameter(
                                  i,
                                  'instance_id',
                                  value.value,
                                )}
                              />
                            );
                          }}
                        />
                      ) : (
                        <EntitySelectWithTypes
                          key="id"
                          label={t_i18n('Instance')}
                          disabled={currentInstanceId === SELF_ID}
                          entitiesToExclude={alreadyUsedInstances}
                          value={currentInstanceId === SELF_ID ? {
                            value: SELF_ID,
                            type: 'undefined',
                            label: SELF_ID_VALUE,
                          } : null}
                          handleChange={(value) => handleChangeDataValidationParameter(
                            i,
                            'instance_id',
                            value.value,
                          )}
                        />
                      )}
                    </FormControl>
                  </div>
                )}

                {(widgetCategory === 'distribution'
                  || widgetCategory === 'list') && (
                  <Input
                    label={t_i18n('Number of results')}
                    type="number"
                    isTypeNumber
                    // The library swaps helper for error, so one sentence serves both.
                    error={isNumberError ? limitHelper : undefined}
                    helperText={limitHelper}
                    value={String(selection.number ?? 10)}
                    onChange={(event) => handleChangeDataValidationParameter(
                      i,
                      'number',
                      event.target.value,
                      true,
                    )
                    }
                    className="mt-5"
                  />
                )}

                {widgetCategory === 'list' && perspective === 'entities' && (
                  <div
                    style={{
                      display: 'flex',
                      width: '100%',
                      marginTop: 20,
                    }}
                  >
                    <FormControl fullWidth={true} style={{ flex: 1 }}>
                      <Select
                        value={selection.sort_by ?? 'created_at'}
                        onValueChange={(value) => handleChangeDataValidationParameter(
                          i,
                          'sort_by',
                          value,
                        )
                        }
                      >
                        <SelectLabel>{t_i18n('Sort by')}</SelectLabel>
                        <SelectTrigger className="w-full">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent aria-label={t_i18n('Sort by')}>
                          {(isDraftWorkspaceFilterGroup(selection.filters)
                            ? draftWorkspaceSortByValues
                            : sortByValues.map((v) => ({ value: v, label: capitalizeFirstLetter(v) }))
                          ).map(({ value, label }) => (
                            <SelectItem
                              key={value}
                              value={value}
                            >
                              {t_i18n(label)}
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    </FormControl>
                  </div>
                )}

                {widgetCategory === 'list' && (
                  <div
                    style={{
                      display: 'flex',
                      width: '100%',
                      marginTop: 20,
                    }}
                  >
                    <FormControl fullWidth={true} style={{ flex: 1 }}>
                      <Select
                        value={selection.sort_mode ?? 'desc'}
                        onValueChange={(value) => handleChangeDataValidationParameter(i, 'sort_mode', value)}
                      >
                        <SelectLabel>{t_i18n('Sort mode')}</SelectLabel>
                        <SelectTrigger className="w-full">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent aria-label={t_i18n('Sort mode')}>
                          <SelectItem value="asc">
                            {t_i18n('Asc')}
                          </SelectItem>
                          <SelectItem value="desc">
                            {t_i18n('Desc')}
                          </SelectItem>
                        </SelectContent>
                      </Select>
                    </FormControl>
                  </div>
                )}

                {perspective !== 'audits'
                  && !['text', 'attribute', 'custom-attributes', 'bookmark'].includes(type)
                  && (
                    <div
                      style={{
                        display: 'flex',
                        width: '100%',
                        marginTop: 20,
                      }}
                    >
                      <FormControl fullWidth={true} style={{ flex: 1 }}>
                        <Select
                          error={!isDateAttributeValid}
                          value={dataSelection[i].date_attribute ?? 'created_at'}
                          onValueChange={(value) => handleChangeDataValidationParameter(i, 'date_attribute', value)}
                        >
                          <SelectLabel>{isNotEmptyField(selection.label)
                            ? selection.label
                            : t_i18n('Date attribute')}
                          </SelectLabel>
                          <SelectTrigger className="w-full">
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent aria-label={isNotEmptyField(selection.label)
                            ? selection.label
                            : t_i18n('Date attribute')}
                          >
                            <SelectItem value="created_at">
                              created_at ({t_i18n('Technical date')})
                            </SelectItem>
                            <SelectItem value="updated_at">
                              updated_at ({t_i18n('Technical date')})
                            </SelectItem>
                            <SelectItem value="created">
                              created ({t_i18n('Functional date')})
                            </SelectItem>
                            <SelectItem value="modified">
                              modified ({t_i18n('Functional date')})
                            </SelectItem>
                            {(perspective === 'relationships' && selectedEntityType !== 'stix-sighting-relationship') && (
                              <>
                                <SelectItem value="start_time">
                                  start_time ({t_i18n('Functional date')})
                                </SelectItem>
                                <SelectItem value="stop_time">
                                  stop_time ({t_i18n('Functional date')})
                                </SelectItem>
                              </>
                            )}
                            {(perspective === 'entities' || selectedEntityType === 'stix-sighting-relationship') && (
                              <>
                                <SelectItem value="first_seen">
                                  first_seen ({t_i18n('Functional date')})
                                </SelectItem>
                                <SelectItem value="last_seen">
                                  last_seen ({t_i18n('Functional date')})
                                </SelectItem>
                              </>
                            )}
                          </SelectContent>
                        </Select>
                      </FormControl>
                    </div>
                  )}

                {perspective === 'relationships'
                  && type === 'map' && (
                  <TextField
                    label={t_i18n('Zoom')}
                    fullWidth={true}
                    value={selection.zoom ?? 2}
                    placeholder={t_i18n('Zoom')}
                    onChange={(event) => handleChangeDataValidationParameter(
                      i,
                      'zoom',
                      event.target.value,
                    )
                    }
                    className="mt-5"
                  />
                )}

                {perspective === 'relationships'
                  && type === 'map' && (
                  <TextField
                    label={t_i18n('Center latitude')}
                    fullWidth={true}
                    value={selection.centerLat ?? 48.8566969}
                    placeholder={t_i18n('Center latitude')}
                    onChange={(event) => handleChangeDataValidationParameter(
                      i,
                      'centerLat',
                      event.target.value,
                    )
                    }
                    className="mt-5"
                  />
                )}

                {perspective === 'relationships'
                  && type === 'map' && (
                  <TextField
                    label={t_i18n('Center longitude')}
                    fullWidth={true}
                    value={selection.centerLng ?? 2.3514616}
                    placeholder={t_i18n('Center longitude')}
                    onChange={(event) => handleChangeDataValidationParameter(
                      i,
                      'centerLng',
                      event.target.value,
                    )
                    }
                    className="mt-5"
                  />
                )}

                {type === 'attribute' && (
                  <WidgetAttributesInputContainer
                    value={selection?.columns ?? []}
                    onChange={(value) => handleChangeDataValidationColumns(i, value)}
                    instanceId={selection.instance_id ?? undefined}
                  />
                )}

                {(getCurrentAvailableParameters(type).includes('attribute')
                  || (uniqueParameterEnabled(dataSelection[0].perspective, type)))
                && (
                  <div
                    style={{ display: 'flex', width: '100%', marginTop: 20 }}
                  >
                    {perspective === 'relationships' && (
                      <FormControl
                        fullWidth={true}
                        style={{
                          flex: 1,
                          marginRight: 20,
                          width: '100%',
                        }}
                      >
                        <Select
                          value={selection.attribute ?? ''}
                          onValueChange={(value) => handleChangeDataValidationParameter(
                            i,
                            'attribute',
                            value,
                          )
                          }
                        >
                          <SelectLabel>{t_i18n('Attribute')}</SelectLabel>
                          <SelectTrigger className="w-full">
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent aria-label={t_i18n('Attribute')}>
                            {RELATIONSHIPS_WIDGET_ATTRIBUTES.map((n) => (
                              <SelectItem key={n.value} value={n.value}>
                                {t_i18n(n.label)}
                              </SelectItem>
                            ))}
                          </SelectContent>
                        </Select>
                      </FormControl>
                    )}

                    {perspective === 'entities'
                      && getCurrentSelectedEntityTypes(i).length > 0
                      && (
                        <FormControl
                          fullWidth={true}
                          style={{
                            flex: 1,
                            width: '100%',
                          }}
                        >
                          {isDraftWorkspaceFilterGroup(selection.filters) ? (
                            <Select
                              value={selection.attribute ?? ''}
                              onValueChange={(value) => handleChangeDataValidationParameter(i, 'attribute', value)}
                            >
                              <SelectLabel>{t_i18n('Attribute')}</SelectLabel>
                              <SelectTrigger className="w-full">
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent aria-label={t_i18n('Attribute')}>
                                {[
                                  { value: 'draft_status', label: 'Processing status' },
                                  { value: 'object-assignee.internal_id', label: 'Assignee' },
                                  { value: 'object-participant.internal_id', label: 'Participant' },
                                  { value: 'creator_id', label: 'Creator' },
                                  { value: 'created-by.internal_id', label: 'Author' },
                                  { value: 'workflowInstance', label: 'Workflow status' },
                                ].map(({ value, label }) => (
                                  <SelectItem key={value} value={value}>
                                    {t_i18n(label)}
                                  </SelectItem>
                                ))}
                              </SelectContent>
                            </Select>
                          ) : (
                            <QueryRenderer
                              query={stixCyberObservablesLinesAttributesQuery}
                              variables={{
                                elementType: getCurrentSelectedEntityTypes(i),
                              }}
                              render={({ props: resultProps }: { props: StixCyberObservablesLinesAttributesQuery$data }) => {
                                if (resultProps
                                  && resultProps.schemaAttributeNames
                                ) {
                                  let attributesValues = (resultProps.schemaAttributeNames.edges)
                                    .map((n) => n.node.value)
                                    .filter(
                                      (n) => !R.includes(
                                        n,
                                        ignoredAttributesInDashboards,
                                      ) && !n.startsWith('i_'),
                                    );
                                  if (
                                    attributesValues.filter((n) => n === 'hashes').length > 0
                                  ) {
                                    attributesValues = [
                                      ...attributesValues,
                                      'hashes.MD5',
                                      'hashes.SHA-1',
                                      'hashes.SHA-256',
                                      'hashes.SHA-512',
                                    ].filter((n) => n !== 'hashes').sort();
                                  }
                                  return (
                                    <Select
                                      value={selection.attribute ?? ''}
                                      onValueChange={(value) => handleChangeDataValidationParameter(
                                        i,
                                        'attribute',
                                        value,
                                      )
                                      }
                                    >
                                      <SelectLabel>{t_i18n('Attribute')}</SelectLabel>
                                      <SelectTrigger className="w-full">
                                        <SelectValue />
                                      </SelectTrigger>
                                      <SelectContent aria-label={t_i18n('Attribute')}>
                                        {[
                                          ...attributesValues,
                                          ...ENTITIES_WIDGET_COMMON_ATTRIBUTES,
                                        ].map((value) => (
                                          <SelectItem
                                            key={value}
                                            value={value}
                                          >
                                            {isCustomFieldAttribute(value)
                                              ? getCustomFieldLabelFromFilterKeysSchema(filterKeysSchema, getCurrentSelectedEntityTypes(i), value)
                                              : t_i18n(capitalizeFirstLetter(value))}
                                          </SelectItem>
                                        ))}
                                      </SelectContent>
                                    </Select>
                                  );
                                }
                                return <div />;
                              }}
                            />
                          )}
                        </FormControl>
                      )}

                    {perspective === 'entities'
                      && getCurrentSelectedEntityTypes(i).length === 0
                      && (
                        <FormControl
                          fullWidth={true}
                          style={{
                            flex: 1,
                            width: '100%',
                          }}
                        >
                          <Select
                            value={selection.attribute ?? 'entity_type'}
                            onValueChange={(value) => handleChangeDataValidationParameter(
                              i,
                              'attribute',
                              value,
                            )
                            }
                          >
                            <SelectLabel>{t_i18n('Attribute')}</SelectLabel>
                            <SelectTrigger className="w-full">
                              <SelectValue />
                            </SelectTrigger>
                            <SelectContent aria-label={t_i18n('Attribute')}>
                              {[
                                'entity_type',
                                ...ENTITIES_WIDGET_COMMON_ATTRIBUTES,
                              ].map((value) => (
                                <SelectItem
                                  key={value}
                                  value={value}
                                >
                                  {t_i18n(capitalizeFirstLetter(value))}
                                </SelectItem>
                              ))}
                            </SelectContent>
                          </Select>
                        </FormControl>
                      )}

                    {((perspective === 'audits' && getCurrentAvailableParameters(type).includes('attribute'))
                      || uniqueParameterEnabled(dataSelection[0].perspective, type)) && (
                      auditAttributeSelectionSection(uniqueParameterEnabled(dataSelection[0].perspective, type), i)
                    )
                    }

                    {perspective === 'relationships' && !['number', 'area', 'line'].includes(type) && (
                      <>
                        <FormControlLabel
                          sx={{ marginTop: 3 }}
                          control={(
                            <Switch
                              onChange={() => handleToggleDataValidationIsTo(i)}
                              checked={!selection.isTo}
                            />
                          )}
                          label={t_i18n('Display the source')}
                        />
                        <Tooltip
                          title={t_i18n(
                            'Enable if the displayed data is the source of the relationships.',
                          )}
                        >
                          <InformationOutline
                            fontSize="small"
                            color="primary"
                            sx={{
                              marginTop: 3,
                              height: 38,
                            }}
                          />
                        </Tooltip>
                      </>
                    )}
                  </div>
                )}
              </div>
            );
          })}
      </>

      {isDashboardColors && WIDGET_TYPES_WITH_PALETTE.includes(type) && (
        <WidgetColorPaletteField
          value={parameters.colorPalette}
          onChange={handleChangeColorPalette}
          inherited={dashboardColors.palette ?? themeChartColors.palette}
        />
      )}
      {isDashboardColors && WIDGET_TYPES_WITH_GRADIENT.includes(type) && (
        <WidgetColorGradientField
          value={parameters.colorGradient}
          onChange={handleChangeColorGradient}
          inherited={dashboardColors.gradient ?? themeChartColors.gradient}
        />
      )}

      <div style={{ display: 'flex', width: '100%', marginTop: 20 }}>
        {getCurrentAvailableParameters(type).includes('stacked') && (
          <FormControlLabel
            control={(
              <Switch
                onChange={() => handleToggleParameter('stacked')}
                checked={parameters.stacked ?? undefined}
              />
            )}
            label={t_i18n('Stacked')}
          />
        )}
        {getCurrentAvailableParameters(type).includes('distributed') && (
          <FormControlLabel
            control={(
              <Switch
                onChange={() => handleToggleParameter('distributed')}
                checked={parameters.distributed ?? undefined}
              />
            )}
            label={t_i18n('Distributed')}
          />
        )}
        {getCurrentAvailableParameters(type).includes('legend') && (
          <FormControlLabel
            control={(
              <Switch
                onChange={() => handleToggleParameter('legend')}
                checked={parameters.legend ?? undefined}
              />
            )}
            label={t_i18n('Display legend')}
          />
        )}
        {type === 'list' && dataSelection.map(({ perspective, columns, filters }, index) => {
          if (perspective !== 'relationships' && perspective !== 'entities') {
            return null;
          }

          const entityType = getWidgetColumnsEntityType(filters, perspective, host);
          const isFintelEntityList = host.kind === 'fintelTemplate' && perspective === 'entities';
          const defaultWidgetColumnsByType = getDefaultWidgetColumns(perspective, host);
          const selectedColumns = [...(columns ?? defaultWidgetColumnsByType)];
          const baseAvailableColumns = isFintelEntityList
            ? [...getCustomAttributesColumns(entityType || undefined), fintelEntityLinkColumn]
            : getWidgetColumns(perspective, entityType || undefined, metricsDefinition || undefined);
          const availableColumnsRaw = host.kind === 'fintelTemplate'
            ? mergeAvailableAndSelectedColumns(baseAvailableColumns, selectedColumns)
            : baseAvailableColumns;
          const availableColumns = isFintelEntityList
            ? availableColumnsRaw.filter((column) => column.attribute !== 'representative.main')
            : availableColumnsRaw;
          const availableColumnsWithEntityType = isFintelEntityList
            && !availableColumns.some((column) => column.attribute === 'entity_type')
            ? [{ attribute: 'entity_type', label: 'Entity type' }, ...availableColumns]
            : availableColumns;
          const fullAvailableColumns = [...availableColumnsWithEntityType, ...listCustomFieldColumns];

          if (host.kind === 'fintelTemplate') {
            return (
              <WidgetCustomAttributesColumnsInput
                key={index}
                availableColumns={fullAvailableColumns}
                defaultColumns={defaultWidgetColumnsByType}
                value={selectedColumns}
                onChange={(newColumns) => setColumns(index, newColumns)}
                selectedPanelFlex={1}
                landscapeWarningThreshold={WIDE_TABLE_COLUMN_THRESHOLD}
                landscapeWarningMessage={t_i18n('More than {threshold} columns selected — when applied the export will switch to landscape format.', {
                  values: { threshold: WIDE_TABLE_COLUMN_THRESHOLD },
                })}
                labels={{
                  title: t_i18n('Customize columns'),
                  available: t_i18n('Available columns'),
                  selected: t_i18n('Selected columns'),
                }}
              />
            );
          }

          return (
            <WidgetColumnsCustomizationInput
              key={index}
              availableColumns={fullAvailableColumns}
              defaultColumns={defaultWidgetColumnsByType}
              value={selectedColumns}
              onChange={(newColumns) => setColumns(index, newColumns)}
              isAvailableColumnsLoading={listCustomFieldColumnsLoading}
            />
          );
        })}
        {widgetCategory === 'custom-attributes' && (() => {
          const entityType = customAttributesEntityType;
          const allColumns = [...getCustomAttributesColumns(entityType), ...customAttributesCustomFieldColumns];
          return (
            <WidgetCustomAttributesColumnsInput
              layout={dataSelection[0]?.layout ?? '1'}
              onLayoutChange={(newLayout) => setLayout(0, newLayout)}
              availableColumns={allColumns}
              defaultColumns={getDefaultCustomAttributesColumns(entityType)}
              value={[...(dataSelection[0]?.columns ?? allColumns)]}
              onChange={(newColumns) => setColumns(0, newColumns)}
              isAvailableColumnsLoading={customAttributesCustomFieldColumnsLoading}
            />
          );
        })()}
      </div>
    </div>
  );
};

export default WidgetCreationParameters;
