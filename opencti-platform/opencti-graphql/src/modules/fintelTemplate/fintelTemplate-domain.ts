import { v4 as uuidv4 } from 'uuid';
import type { FileHandle } from 'fs/promises';
import type { AuthContext, AuthUser } from '../../types/user';
import {
  type EditInput,
  FilterMode,
  FilterOperator,
  type FilterGroup,
  type FintelTemplateAddInput,
  type FintelTemplateWidget,
  type FintelTemplateWidgetAddInput,
  type Widget,
  type WidgetDataSelection,
} from '../../generated/graphql';
import { createEntity, deleteElementById, updateAttribute } from '../../database/middleware';
import { type BasicStoreEntityFintelTemplate, ENTITY_TYPE_FINTEL_TEMPLATE, type StoreEntityFintelTemplate } from './fintelTemplate-types';
import { publishUserAction } from '../../listener/UserActionListener';
import { notify } from '../../database/redis';
import { BUS_TOPICS } from '../../config/conf';
import { ForbiddenAccess, FunctionalError } from '../../config/errors';
import { fullEntitiesList, internalFindByIdsMapped, storeLoadById } from '../../database/middleware-loader';
import { generateFintelTemplateExecutiveSummary } from '../../utils/fintelTemplate/__executiveSummary.template';
import { fintelTemplateIncidentResponse } from '../../utils/fintelTemplate/__incidentCase.template';
import { builtInFintelTemplateStandardId } from './fintelTemplate-constants';
import { isEnterpriseEdition } from '../../enterprise-edition/ee';
import { extractContentFrom } from '../../utils/fileToContent';
import { isCompatibleVersionWithMinimal } from '../../utils/version';
import pjson from '../../../package.json';
import { convertWidgetsIds } from '../workspace/workspace-utils';
import {
  SELF_ID,
  widgetContainerAttackPatterns,
  widgetContainerIndicators,
  widgetContainerObservables,
  widgetEntityAttackPatterns,
  widgetEntityIndicators,
  widgetEntityObservables,
} from '../../utils/fintelTemplate/__fintelTemplateWidgets';
import { fintelTemplateVariableNameChecker } from '../../utils/syntax';
import { isStixDomainObjectContainer } from '../../schema/stixDomainObject';
import { lockResources } from '../../lock/master-lock';

// to customize a template we need : EE, FF enabled
// but also to have the SETTINGS_SETCUSTOMIZATION capability !!
// (don't forget to check the capa if it's not done via a @auth in graphql of your function)
export const canCustomizeTemplate = async (context: AuthContext) => {
  const isEE = await isEnterpriseEdition(context);
  if (!isEE) {
    throw ForbiddenAccess();
  }
};

// The entity types that have FINTEL templates: the ones whose page shows them. A template of another type is shown nowhere.
// The front lists the same types (typesWithFintelTemplates in utils/hooks/useAttributes.ts): change both together
export const FINTEL_TEMPLATE_ENTITY_TYPES = [
  // Containers
  'Report',
  'Grouping',
  'Case-Incident',
  'Case-Rfi',
  'Case-Rft',
  // Stix Domain Objects
  'Threat-Actor',
  'Threat-Actor-Individual',
  'Threat-Actor-Group',
  'Intrusion-Set',
  'Campaign',
  'Malware',
  'Vulnerability',
  'Incident',
];

export const isFintelTemplateAvailableForEntityType = (entityType: string) => FINTEL_TEMPLATE_ENTITY_TYPES.includes(entityType);

export const canViewTemplates = async (context: AuthContext) => {
  const isEE = await isEnterpriseEdition(context);
  return isEE;
};

export const findById = async (context: AuthContext, user: AuthUser, id: string): Promise<BasicStoreEntityFintelTemplate> => {
  await canViewTemplates(context);
  return storeLoadById(context, user, id, ENTITY_TYPE_FINTEL_TEMPLATE);
};

// check validity of variable_name of fintel template widgets
export const checkFintelTemplateWidgetsValidity = (fintelTemplateWidgets: FintelTemplateWidget[]) => {
  const invalidVariableNames: string[] = [];
  (fintelTemplateWidgets ?? [])
    .forEach(({ variable_name, widget }) => {
      if (!fintelTemplateVariableNameChecker.test(variable_name)) {
        invalidVariableNames.push(variable_name);
      }
      if (widget.type === 'attribute') {
        widget.dataSelection.forEach((selection: WidgetDataSelection) => {
          (selection.columns ?? [])
            .forEach((c) => {
              if (!c.variableName) {
                throw FunctionalError('Attributes should all have a variable name', { variableNameOfTheWidget: variable_name });
              } else if (!fintelTemplateVariableNameChecker.test(c.variableName)) {
                invalidVariableNames.push(c.variableName);
              }
            });
        });
      }
    });
  if (invalidVariableNames.length > 0) {
    throw FunctionalError('Variable names should not contain spaces or special chars (except - and _)', { invalidVariableNames });
  }
};

const applyUniqueDefaultTemplateConstraint = async (
  context: AuthContext,
  user: AuthUser,
  settingsType: string,
  newDefaultTemplateId: string,
): Promise<StoreEntityFintelTemplate[]> => {
  const previousDefaultTemplates = await fullEntitiesList<BasicStoreEntityFintelTemplate>(
    context,
    user,
    [ENTITY_TYPE_FINTEL_TEMPLATE],
    {
      baseData: true,
      filters: {
        filters: [{
          key: ['settings_types'],
          values: [settingsType],
        }, {
          key: ['default'],
          values: ['true'],
        }, {
          key: ['id'],
          values: [newDefaultTemplateId],
          operator: FilterOperator.NotEq,
        }],
        filterGroups: [],
        mode: FilterMode.And,
      },
    },
  );
  if (previousDefaultTemplates.length === 0) {
    return [];
  }
  // There should be only one but we never know as the constraint is not
  // enforced at the DB level.
  const results = await Promise.all(
    previousDefaultTemplates.map((entity: BasicStoreEntityFintelTemplate) => updateAttribute<StoreEntityFintelTemplate>(
      context,
      user,
      entity.id,
      ENTITY_TYPE_FINTEL_TEMPLATE,
      [{
        key: 'default',
        value: ['false'],
      }],
    )),
  );
  return results.map(({ element }) => element);
};

// standard_id is not part of FintelTemplateAddInput: only internal callers (the import of a configuration preset) set it
export const addFintelTemplate = async (
  context: AuthContext,
  user: AuthUser,
  input: FintelTemplateAddInput & { standard_id?: string },
  preventDefaultWidgets = false,
) => {
  // check rights
  await canCustomizeTemplate(context);
  // check input validity
  checkFintelTemplateWidgetsValidity(input.fintel_template_widgets ?? []);
  // get settings type
  const { settings_types: [settings_type] } = input;
  const isContainer = isStixDomainObjectContainer(settings_type);
  // add id to fintel template widgets
  const widgetsWithIds = (input.fintel_template_widgets ?? []).map((templateWidget) => ({
    ...templateWidget,
    widget: { ...templateWidget.widget, id: uuidv4() },
  }));
  // add built-in widgets (except if preventDefaultWidgets = true)
  if (!preventDefaultWidgets) {
    // - attributes widget for self instance with representative attribute
    widgetsWithIds.push({
      variable_name: 'widgetSelfAttributes',
      widget: {
        id: uuidv4(),
        type: 'attribute',
        perspective: null,
        dataSelection: [{
          columns: [{
            label: 'Representative',
            attribute: 'representative.main',
            variableName: isContainer ? 'containerRepresentative' : 'entityRepresentative',
          }],
          instance_id: SELF_ID,
        }],
        parameters: {
          title: 'Attributes of the instance',
          description: 'Multi attributes widget for the instance which the template is applied to.',
        },
      },
    });

    const relatedDataWidgets = isContainer
      ? [widgetContainerObservables, widgetContainerAttackPatterns, widgetContainerIndicators]
      : [widgetEntityObservables, widgetEntityAttackPatterns, widgetEntityIndicators];

    // Add related data widgets depending on the settings type (container or entity)
    relatedDataWidgets.forEach(({ variable_name, widget }) => {
      widgetsWithIds.push({
        variable_name: variable_name,
        widget: {
          id: uuidv4(),
          ...widget,
        },
      });
    });
  }

  const finalInput: FintelTemplateAddInput = {
    ...input,
    default: input.default ?? false,
    include_cover_page_by_default: input.include_cover_page_by_default ?? true,
    include_back_page_by_default: input.include_back_page_by_default ?? true,
    template_content: input.template_content ?? '',
    fintel_template_widgets: widgetsWithIds,
  };

  // The default status is stored on the object itself (fintelTemplate) rather than on its parent entity.
  // While this simplifies certain aspects of the design, it makes it hard to guarantee that only one default exists at a time.
  // Without a lock, two concurrent operations (e.g. one setting a new default while another is promoting an existing template)
  // could leave us with multiple defaults or none at all.
  // Locking the object list on the entity prevents this race condition.
  // Note: a cleaner long-term approach would be to store the default reference directly on the entity
  // (e.g. a defaultFintelTemplateId field), which would make this unicity constraint trivial to enforce.
  const lock = input.default ? await lockResources([`fintel-template-default:${settings_type}`]) : null;
  try {
    // create the fintel template
    const created = await createEntity(
      context,
      user,
      finalInput,
      ENTITY_TYPE_FINTEL_TEMPLATE,
    );
    if (input.default) {
      await applyUniqueDefaultTemplateConstraint(context, user, settings_type, created.id);
    }

    await publishUserAction({
      user,
      event_type: 'mutation',
      event_scope: 'create',
      event_access: 'administration',
      message: `creates fintel template \`${finalInput.name}\``,
      context_data: {
        id: created.id,
        entity_type: ENTITY_TYPE_FINTEL_TEMPLATE,
        input: finalInput,
      },
    });
    return notify(BUS_TOPICS[ENTITY_TYPE_FINTEL_TEMPLATE].ADDED_TOPIC, created, user);
  } finally {
    if (lock) await lock.unlock();
  }
};

export const fintelTemplateEditField = async (
  context: AuthContext,
  user: AuthUser,
  templateId: string,
  input: EditInput[],
) => {
  // check rights
  await canCustomizeTemplate(context);
  // for add and replace operations on widgets, check fintel template widgets variables names and add widget ids
  const formattedInput = input.map((i) => {
    if (i.operation !== 'remove'
      && i.key === 'fintel_template_widgets'
      && (!i.object_path || i.object_path.split('/').length <= 2)
    ) {
      const values = i.value as FintelTemplateWidgetAddInput[];
      checkFintelTemplateWidgetsValidity(values);
      const formattedValues = values.map((v) => ({
        ...v,
        widget: { ...v.widget, id: v.widget.id ?? uuidv4() }, // ensure widget has an id
      }));
      return { ...i, value: formattedValues };
    }
    return i;
  });
  const defaultFieldValue = input.find((i) => i.key === 'default')?.value?.[0];

  const existing = await storeLoadById<BasicStoreEntityFintelTemplate>(context, user, templateId, ENTITY_TYPE_FINTEL_TEMPLATE);
  const settingsType = existing.settings_types[0];

  // The default status is stored on the object itself (fintelTemplate) rather than on its parent entity.
  // While this simplifies certain aspects of the design, it makes it hard to guarantee that only one default exists at a time.
  // Without a lock, two concurrent operations (e.g. one setting a new default while another is promoting an existing template)
  // could leave us with multiple defaults or none at all.
  // Locking the object list on the entity prevents this race condition.
  // Note: a cleaner long-term approach would be to store the default reference directly on the entity
  // (e.g. a defaultFintelTemplateId field), which would make this unicity constraint trivial to enforce.
  const lock = defaultFieldValue ? await lockResources([`fintel-template-default:${settingsType}`]) : null;
  try {
    // edit the fintel template
    const { element } = await updateAttribute<StoreEntityFintelTemplate>(
      context,
      user,
      templateId,
      ENTITY_TYPE_FINTEL_TEMPLATE,
      formattedInput,
    );

    if (defaultFieldValue) {
    // Unset the `default` fields for other CustomViews of the same
    // target_entity_type to enforce uniqueness constraint
      await applyUniqueDefaultTemplateConstraint(
        context,
        user,
        settingsType,
        element.id,
      );
    }

    await publishUserAction({
      user,
      event_type: 'mutation',
      event_scope: 'update',
      event_access: 'administration',
      message: `updates \`${input.map((i) => i.key).join(', ')}\` for fintel template ${element.name}`,
      context_data: { id: element.id, entity_type: ENTITY_TYPE_FINTEL_TEMPLATE, input: formattedInput },
    });

    return notify(BUS_TOPICS[ENTITY_TYPE_FINTEL_TEMPLATE].EDIT_TOPIC, element, user);
  } finally {
    if (lock) await lock.unlock();
  }
};

export const fintelTemplateDelete = async (context: AuthContext, user: AuthUser, templateId: string) => {
  await canCustomizeTemplate(context);
  const deleted = await deleteElementById<StoreEntityFintelTemplate>(
    context,
    user,
    templateId,
    ENTITY_TYPE_FINTEL_TEMPLATE,
  );

  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'delete',
    event_access: 'administration',
    message: `deletes fintel template \`${deleted.name}\``,
    context_data: {
      id: deleted.id,
      entity_type: ENTITY_TYPE_FINTEL_TEMPLATE,
      input: deleted,
    },
  });

  return notify(BUS_TOPICS[ENTITY_TYPE_FINTEL_TEMPLATE].DELETE_TOPIC, deleted, user).then(() => templateId);
};

export const initFintelTemplates = async (context: AuthContext, user: AuthUser) => {
  const builtInTemplatesInputs = [
    generateFintelTemplateExecutiveSummary('Report'),
    generateFintelTemplateExecutiveSummary('Grouping'),
    fintelTemplateIncidentResponse,
    generateFintelTemplateExecutiveSummary('Case-Incident'),
    generateFintelTemplateExecutiveSummary('Case-Rfi'),
    generateFintelTemplateExecutiveSummary('Case-Rft'),
  ];
  // add id to fintel template widgets
  const finalInputs: (FintelTemplateAddInput & { standard_id?: string })[] = builtInTemplatesInputs.map((input) => ({
    ...input,
    standard_id: builtInFintelTemplateStandardId(input.name, input.settings_types[0]),
    template_content: input.template_content ?? '',
    fintel_template_widgets: (input.fintel_template_widgets ?? []).map((templateWidget) => ({
      ...templateWidget,
      widget: { ...templateWidget.widget, id: uuidv4() },
    })),
  }));
  await Promise.all(finalInputs
    .map((input) => createEntity(context, user, input, ENTITY_TYPE_FINTEL_TEMPLATE)));
};

const MINIMAL_VERSION_FOR_IMPORT = '6.5.0';

// The instance an attribute widget shows when it is a given entity, and not the one the template is applied to (SELF_ID): its id converted as the
// ids of the filters are, to its standard id for an export and to the id of this platform for an import. A reference the platform does not have
// is kept as it is. The ids are replaced in place
const convertWidgetsInstanceIds = async (context: AuthContext, user: AuthUser, widgets: { dataSelection?: { instance_id?: string | null }[] }[], from: 'internal' | 'stix') => {
  const selections = widgets.flatMap(({ dataSelection }) => dataSelection ?? [])
    .filter(({ instance_id }) => typeof instance_id === 'string' && instance_id !== '' && instance_id !== SELF_ID);
  if (selections.length === 0) {
    return;
  }
  const ids = [...new Set(selections.map(({ instance_id }) => instance_id as string))];
  const instances = await internalFindByIdsMapped(context, user, ids, { baseData: true, mapWithAllIds: true });
  selections.forEach((selection) => {
    const instance = instances[selection.instance_id as string];
    if (instance) {
      // eslint-disable-next-line no-param-reassign
      selection.instance_id = from === 'internal' ? instance.standard_id : instance.internal_id;
    }
  });
};

// The widgets of a template in the export format: the filters as objects, with the standard ids of what they and the instance they show point to
export const toExportedFintelTemplateWidgets = async (context: AuthContext, user: AuthUser, templateWidgets: FintelTemplateWidget[]) => {
  const widgets = templateWidgets.map(({ widget }) => ({
    ...widget,
    dataSelection: widget.dataSelection.map((selection) => ({
      ...selection,
      filters: JSON.parse(selection.filters ?? '{}'),
      dynamicFrom: JSON.parse(selection.dynamicFrom ?? '{}'),
      dynamicTo: JSON.parse(selection.dynamicTo ?? '{}'),
    })),
  }));
  await convertWidgetsIds(context, user, widgets, 'internal');
  await convertWidgetsInstanceIds(context, user, widgets, 'internal');
  return templateWidgets.map(({ variable_name }, i) => ({
    variable_name,
    widget: widgets[i],
  }));
};

export const fintelTemplateExport = async (context: AuthContext, user: AuthUser, template: BasicStoreEntityFintelTemplate) => {
  const {
    name,
    description,
    settings_types,
    instance_filters,
    template_content,
    start_date,
    fintel_template_widgets,
    default: isDefault,
    include_cover_page_by_default,
    include_back_page_by_default,
  } = template;

  const exportWidgets = await toExportedFintelTemplateWidgets(context, user, fintel_template_widgets);

  return JSON.stringify({
    openCTI_version: pjson.version,
    type: 'fintelTemplate',
    configuration: {
      name,
      description,
      settings_types,
      instance_filters,
      template_content,
      start_date,
      fintel_template_widgets: exportWidgets,
      default: isDefault ?? false,
      include_cover_page_by_default: include_cover_page_by_default ?? true,
      include_back_page_by_default: include_back_page_by_default ?? true,
    },
  });
};

export type FintelTemplateWidgetFromImport = {
  variable_name: string;
  widget: Widget & {
    dataSelection: WidgetDataSelection & {
      filters: FilterGroup;
      dynamicFrom: FilterGroup;
      dynamicTo: FilterGroup;
    };
  };
};

// The filters as the platform stores them: a filter group as JSON text, or none
const toStoredFilters = (filters: unknown) => (filters === null || filters === undefined ? undefined : JSON.stringify(filters));

// The widgets of an exported template with the ids of this platform, in their filters and for the instance they show, the filters as the
// platform stores them. A reference this platform does not have is kept as it is
export const toImportedFintelTemplateWidgets = async (context: AuthContext, user: AuthUser, templateWidgets: FintelTemplateWidgetFromImport[]) => {
  const widgets = templateWidgets.map(({ widget }) => widget);
  await convertWidgetsIds(context, user, widgets, 'stix');
  await convertWidgetsInstanceIds(context, user, widgets, 'stix');
  return templateWidgets.map(({ variable_name }, i) => ({
    variable_name,
    widget: {
      ...widgets[i],
      dataSelection: widgets[i].dataSelection.map((selection) => ({
        ...selection,
        filters: toStoredFilters(selection.filters),
        dynamicFrom: toStoredFilters(selection.dynamicFrom),
        dynamicTo: toStoredFilters(selection.dynamicTo),
      })),
    },
  }));
};

export const fintelTemplateConfigurationImport = async (context: AuthContext, user: AuthUser, file: Promise<FileHandle>) => {
  const parsedData = await extractContentFrom(file);
  const fintel_template_widgets = parsedData.configuration.fintel_template_widgets as FintelTemplateWidgetFromImport[];

  if (!isCompatibleVersionWithMinimal(parsedData.openCTI_version, MINIMAL_VERSION_FOR_IMPORT)) {
    throw FunctionalError(
      `Invalid version of the platform. Please upgrade your OpenCTI. Minimal version required: ${MINIMAL_VERSION_FOR_IMPORT}`,
      { reason: parsedData.openCTI_version },
    );
  }

  const fintelInput = {
    ...parsedData.configuration,
    fintel_template_widgets: await toImportedFintelTemplateWidgets(context, user, fintel_template_widgets),
  };

  return addFintelTemplate(context, user, fintelInput, true);
};
