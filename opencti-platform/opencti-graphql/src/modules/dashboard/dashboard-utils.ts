import { v4 as uuidv4 } from 'uuid';
import type { FileHandle } from 'fs/promises';
import pjson from '../../../package.json';
import type { AuthContext, AuthUser } from '../../types/user';
import { fromB64, toB64 } from '../../utils/base64';
import { isNotEmptyField } from '../../database/utils';
import { FunctionalError } from '../../config/errors';
import { checkApiFilterGroup, checkApiFilterGroupString } from '../../utils/filtering/filtering-utils';
import { extractContentFrom } from '../../utils/fileToContent';
import { convertDashboardIds, convertWidgetsIds } from '../workspace/workspace-utils';
import { isCompatibleVersionWithMinimal } from '../../utils/version';
import type { ConfigImportData, WidgetConfigImportData, WidgetConfiguration } from './dashboard-types';
import { findSavedFilter } from '../savedFilter/savedFilter-domain';
import type { FilterGroup, Widget, WidgetDataSelection } from '../../generated/graphql';

const MINIMAL_COMPATIBLE_VERSION = '5.12.16';

const configurationImportTypeValidation = {
  dashboard: 'Invalid type. Please import OpenCTI dashboard-type only',
  widget: 'Invalid type. Please import OpenCTI widget-type only',
} as const;

export const checkDashboardConfigurationImport = (type: string, parsedData: ConfigImportData) => {
  if (type in configurationImportTypeValidation && parsedData.type !== type) {
    throw FunctionalError(configurationImportTypeValidation[type as keyof typeof configurationImportTypeValidation], {
      reason: parsedData.type,
    });
  }

  if (!isCompatibleVersionWithMinimal(parsedData.openCTI_version, MINIMAL_COMPATIBLE_VERSION)) {
    throw FunctionalError(
      `Invalid version of the platform. Please upgrade your OpenCTI. Minimal version required: ${MINIMAL_COMPATIBLE_VERSION}`,
      { reason: parsedData.openCTI_version },
    );
  }

  // A dashboard stored without a name breaks the dashboards list (name is mandatory in the GraphQL schema)
  if (type === 'dashboard') {
    const { configuration } = parsedData as ConfigImportData & { configuration?: { name?: unknown } };
    const name = configuration?.name;
    if (typeof name !== 'string' || name.trim().length === 0) {
      throw FunctionalError('Invalid dashboard file. The dashboard configuration must have a name', {
        reason: name === undefined ? 'missing name' : 'empty name',
      });
    }
  }
};

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);

/**
 * Decodes the manifest of a dashboard or of a custom view that comes from a file, when what the platform reads of it without checking holds:
 * the manifest and its widgets are objects, and the data selection of a widget is a list of objects. Undefined otherwise (not base64 json included),
 * so that an import can refuse the item with a reason instead of failing on it. What else the manifest holds (the variables) is for the caller to check.
 */
export const readManifestWithValidWidgets = (encoded: string): Record<string, unknown> | undefined => {
  try {
    const manifest = fromB64(encoded);
    if (!isRecord(manifest)) {
      return undefined;
    }
    const { widgets } = manifest;
    const isValidWidget = (widget: unknown) => isRecord(widget) && Array.isArray(widget.dataSelection) && widget.dataSelection.every(isRecord);
    return widgets === undefined || (isRecord(widgets) && Object.values(widgets).every(isValidWidget)) ? manifest : undefined;
  } catch {
    return undefined;
  }
};

/**
 * Checks the filter keys of the widgets of a manifest with the user who writes it: the filters of a widget are
 * run by the server for a public dashboard. A manifest that cannot be read is left to the other validations.
 */
export const checkManifestFilters = (user: AuthUser, encoded: string | null | undefined) => {
  if (!encoded) {
    return;
  }
  let manifest: unknown;
  try {
    manifest = fromB64(encoded);
  } catch {
    return;
  }
  const widgets = isRecord(manifest) && isRecord(manifest.widgets) ? Object.values(manifest.widgets) : [];
  widgets.forEach((widget) => {
    const dataSelection = isRecord(widget) && Array.isArray(widget.dataSelection) ? widget.dataSelection : [];
    dataSelection.filter(isRecord).forEach((selection) => {
      [selection.filters, selection.dynamicFrom, selection.dynamicTo].forEach((filters) => {
        if (typeof filters === 'string') {
          checkApiFilterGroupString(user, filters);
        } else if (isRecord(filters)) {
          checkApiFilterGroup(user, filters as unknown as FilterGroup);
        }
      });
    });
  });
};

/**
 * Resolves a single saved filter reference within a data selection:
 * Replaces the saved filter id with the actual inline filters and removes the saved filter reference.
 * A saved filter that does not exist is an error, or with keepMissing the reference stays (the widget shows it as missing, as on the platform it comes from).
 */
const resolveSavedFilterReference = async (
  context: AuthContext,
  user: AuthUser,
  widgetDefinitionId: string,
  selection: WidgetDataSelection,
  savedFiltersIdKey: 'filters_id' | 'dynamicFrom_id' | 'dynamicTo_id',
  filtersKey: 'filters' | 'dynamicFrom' | 'dynamicTo',
  keepMissing: boolean,
) => {
  const savedFiltersId = selection[savedFiltersIdKey];
  if (savedFiltersId && isNotEmptyField(savedFiltersId)) {
    const savedFilter = await findSavedFilter(context, user, savedFiltersId);
    if (!savedFilter) {
      if (keepMissing) {
        return;
      }
      throw FunctionalError('Saved filter not found', { widget: widgetDefinitionId, savedFiltersId });
    }
    try {
      selection[filtersKey] = JSON.parse(savedFilter.filters);
      selection[savedFiltersIdKey] = undefined;
    } catch (error) {
      throw FunctionalError('Failed to parse saved filter', { error, widget: widgetDefinitionId, savedFiltersId, savedFiltersContent: savedFilter.filters });
    }
  }
};

/**
 * Resolves saved filter references in widget data selections:
 * Replaces saved filters ids with the actual inline filters and removes the saved filters references.
 */
export const resolveSavedFiltersInDataSelection = async (
  context: AuthContext,
  user: AuthUser,
  widgetDefinition: Widget,
  keepMissing = false,
) => {
  const dataSelection = widgetDefinition.dataSelection;
  if (dataSelection) {
    await Promise.all(dataSelection.map(async (selection: any) => {
      await Promise.all([
        resolveSavedFilterReference(context, user, widgetDefinition.id, selection, 'filters_id', 'filters', keepMissing),
        resolveSavedFilterReference(context, user, widgetDefinition.id, selection, 'dynamicFrom_id', 'dynamicFrom', keepMissing),
        resolveSavedFilterReference(context, user, widgetDefinition.id, selection, 'dynamicTo_id', 'dynamicTo', keepMissing),
      ]);
    }));
  }
};

export const exportDashboardWidget = async (
  context: AuthContext,
  user: AuthUser,
  manifest: string,
  widgetId: string,
) => {
  const parsedManifest = fromB64(manifest ?? '{}');
  if (parsedManifest && isNotEmptyField(parsedManifest.widgets) && parsedManifest.widgets[widgetId]) {
    const widgetDefinition = parsedManifest.widgets[widgetId];
    await resolveSavedFiltersInDataSelection(context, user, widgetDefinition);
    await convertWidgetsIds(context, user, [widgetDefinition], 'internal');
    delete widgetDefinition.id; // Remove current widget id
    const exportConfigration = {
      openCTI_version: pjson.version,
      type: 'widget',
      configuration: toB64(widgetDefinition) as string,
    };
    return { success: true, data: JSON.stringify(exportConfigration) } as const;
  }
  return { success: false } as const;
};

export const importDashboardWidgetConfiguration = async (
  context: AuthContext,
  user: AuthUser,
  file: Promise<FileHandle>,
  manifest: string | null | undefined,
  options: { validateWidget?: (widget: WidgetConfiguration) => void } = {},
) => {
  const parsedData = await extractContentFrom<WidgetConfigImportData>(file);
  checkDashboardConfigurationImport('widget', parsedData);
  const widgetDefinition = fromB64(parsedData.configuration);
  // Before the ids are resolved: a refused widget costs no lookup.
  options.validateWidget?.(widgetDefinition);
  await convertWidgetsIds(context, user, [widgetDefinition], 'stix');
  const importedWidgetId = uuidv4();
  const dashboardManifestObjects = fromB64(manifest ?? undefined);

  // When importing a widget, change its position to not break
  // the current layout of the dashboard.
  // It is moved on a new line.
  const widgetsArray = Object.values(dashboardManifestObjects.widgets ?? [])
    .map((widget) => widget) as WidgetConfiguration[];
  const nextRow = widgetsArray.reduce((max, { layout }) => {
    const widgetEndRow = layout.y + layout.h;
    return widgetEndRow > max ? widgetEndRow : max;
  }, 0);

  const updatedObjects = {
    ...dashboardManifestObjects,
    widgets: {
      ...dashboardManifestObjects.widgets,
      [importedWidgetId]: {
        id: importedWidgetId,
        ...widgetDefinition,
        layout: {
          ...widgetDefinition.layout,
          x: 0,
          y: nextRow,
        },
      },
    },
  };
  const updatedManifest = toB64(updatedObjects);
  checkManifestFilters(user, updatedManifest);
  return {
    updatedManifest,
    importedWidgetId,
  };
};

/**
 * Convert dashboard widget and variable ids between internal and STIX 2_1 formats.
 *
 * - Export (`from = 'internal'`): filter ids are converted to STIX ids and
 *   saved filter references are resolved to inline filter content.
 * - Import (`from = 'stix'`): filter ids are converted back to internal ids.
 * keepMissingSavedFilters: on export, a saved filter that does not exist keeps its reference instead of failing the export.
 *
 * The variables are converted even without widget. A manifest with neither is returned untouched.
 */
export const convertDashboardManifestIds = async <M extends string | null | undefined>(
  context: AuthContext,
  user: AuthUser,
  manifest: M,
  from: 'internal' | 'stix',
  { keepMissingSavedFilters = false }: { keepMissingSavedFilters?: boolean } = {},
): Promise<M | string> => {
  const parsedManifest = fromB64(manifest ?? '{}');
  const hasWidgets = parsedManifest && isNotEmptyField(parsedManifest.widgets);
  const hasVariables = parsedManifest && Array.isArray(parsedManifest.variables) && parsedManifest.variables.length > 0;
  const presets = parsedManifest && Array.isArray(parsedManifest.presets) ? parsedManifest.presets : [];
  if (!hasWidgets && !hasVariables) {
    return manifest;
  }
  // Regeneration for dashboards
  const widgetDefinitions: Widget[] = hasWidgets ? Object.values(parsedManifest.widgets) : [];
  if (from === 'internal') { // for exports: replace saved filters ids with the associated filters content
    await Promise.all(widgetDefinitions.map((widgetDefinition) => resolveSavedFiltersInDataSelection(context, user, widgetDefinition, keepMissingSavedFilters)));
  }
  // Widgets and variables share one lookup
  await convertDashboardIds(context, user, widgetDefinitions, hasVariables ? parsedManifest.variables : [], from, presets);
  return toB64(parsedManifest) as string;
};
