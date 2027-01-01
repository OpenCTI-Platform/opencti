import { ATTR_DB_NAMESPACE, ATTR_DB_OPERATION_NAME, SEMATTRS_DB_NAME, SEMATTRS_DB_OPERATION } from '@opentelemetry/semantic-conventions';
import type { AuthContext, AuthUser } from '../../types/user';
import { createEntity, loadEntity, updateAttribute } from '../../database/middleware';
import type { BasicStoreEntityEntitySetting, StoreEntityEntitySetting } from './entitySetting-types';
import { ENTITY_TYPE_ENTITY_SETTING } from './entitySetting-types';
import { fullEntitiesList, pageEntitiesConnection, storeLoadById } from '../../database/middleware-loader';
import { type EditInput, type EntitySettingFintelTemplatesArgs, FilterMode, type QueryEntitySettingsArgs } from '../../generated/graphql';
import { SYSTEM_USER } from '../../utils/access';
import { notify } from '../../database/redis';
import { BUS_TOPICS } from '../../config/conf';
import { defaultEntitySetting, type EntitySettingSchemaAttribute, getAvailableSettings, type typeAvailableSetting } from './entitySetting-utils';
import { queryDefaultSubTypesPaginated } from '../../domain/subType';
import { publishUserAction } from '../../listener/UserActionListener';
import { telemetry } from '../../config/tracing';
import { INPUT_AUTHORIZED_MEMBERS } from '../../schema/general';
import { containsValidAdmin } from '../../utils/authorizedMembers';
import { FunctionalError } from '../../config/errors';
import { getEntitySettingSchemaAttributes, getMandatoryAttributesForSetting } from './entitySetting-attributeUtils';
import { schemaOverviewLayoutCustomization } from '../../schema/schema-overviewLayoutCustomization';
import type { BasicConnection, BasicStoreEntity } from '../../types/store';
import { findAllMembers } from '../user/user-domain';
import { authorizedMembers } from '../../schema/attribute-definition';
import { type BasicStoreEntityFintelTemplate, ENTITY_TYPE_FINTEL_TEMPLATE } from '../fintelTemplate/fintelTemplate-types';
import { canViewTemplates } from '../fintelTemplate/fintelTemplate-domain';
import { emptyPaginationResult } from '../../database/utils';
import { addFilter } from '../../utils/filtering/filtering-utils';

// -- LOADING --

export const findById = async (context: AuthContext, user: AuthUser, entitySettingId: string): Promise<BasicStoreEntityEntitySetting> => {
  return storeLoadById<BasicStoreEntityEntitySetting>(context, user, entitySettingId, ENTITY_TYPE_ENTITY_SETTING);
};

export const findByType = async (context: AuthContext, user: AuthUser, targetType: string): Promise<BasicStoreEntityEntitySetting> => {
  const findByTypeFn = async () => {
    return loadEntity<BasicStoreEntityEntitySetting>(context, user, [ENTITY_TYPE_ENTITY_SETTING], {
      filters: {
        mode: FilterMode.And,
        filters: [{ key: ['target_type'], values: [targetType] }],
        filterGroups: [],
      },
    });
  };
  return telemetry(context, user, 'QUERY entitySetting', {
    [ATTR_DB_NAMESPACE]: 'entitySetting_domain',
    // Deprecated attribute to be removed when transition done
    [SEMATTRS_DB_NAME]: 'entitySetting_domain',
    [ATTR_DB_OPERATION_NAME]: 'read',
    // Deprecated attribute to be removed when transition done
    [SEMATTRS_DB_OPERATION]: 'read',
  }, findByTypeFn);
};

export const batchEntitySettingsByType = async (context: AuthContext, user: AuthUser, targetTypes: string[]) => {
  const findByTypeFn = async () => {
    const entitySettings = await fullEntitiesList<BasicStoreEntityEntitySetting>(context, user, [ENTITY_TYPE_ENTITY_SETTING], {
      filters: {
        mode: FilterMode.And,
        filters: [{ key: ['target_type'], values: targetTypes }],
        filterGroups: [],
      },
    });
    return targetTypes.map((targetType) => entitySettings.find((entitySetting) => entitySetting.target_type === targetType));
  };
  return telemetry(context, user, 'BATCH entitySettings', {
    [ATTR_DB_NAMESPACE]: 'entitySetting_domain',
    // Deprecated attribute to be removed when transition done
    [SEMATTRS_DB_NAME]: 'entitySetting_domain',
    [ATTR_DB_OPERATION_NAME]: 'read',
    // Deprecated attribute to be removed when transition done
    [SEMATTRS_DB_OPERATION]: 'read',
  }, findByTypeFn);
};

export const findEntitySettingPaginated = (context: AuthContext, user: AuthUser, opts: QueryEntitySettingsArgs) => {
  return pageEntitiesConnection<BasicStoreEntityEntitySetting>(context, user, [ENTITY_TYPE_ENTITY_SETTING], opts);
};

// The default authorized members of an entity type keep at least one member with admin access
export const checkDefaultAuthorizedMembers = async (context: AuthContext, attributesConfiguration: { name: string; default_values?: string[] | null }[]) => {
  const authorizedMembersEdit = attributesConfiguration.find(({ name }) => name === INPUT_AUTHORIZED_MEMBERS);
  if (authorizedMembersEdit && Array.isArray(authorizedMembersEdit.default_values)) {
    const hasValidAdmin = await containsValidAdmin(
      context,
      authorizedMembersEdit.default_values.map((value) => JSON.parse(value)),
      ['KNOWLEDGE_KNUPDATE_KNMANAGEAUTHMEMBERS'],
    );
    if (!hasValidAdmin) {
      throw FunctionalError('It should have at least one member with admin access');
    }
  }
};

export const entitySettingEditField = async (context: AuthContext, user: AuthUser, entitySettingId: string, input: EditInput[]) => {
  const attributesConfiguration = input
    .filter(({ key, value }) => key === 'attributes_configuration' && value.length > 0)
    .flatMap(({ value }) => JSON.parse(value[0]));
  await checkDefaultAuthorizedMembers(context, attributesConfiguration);
  const { element } = await updateAttribute<StoreEntityEntitySetting>(context, user, entitySettingId, ENTITY_TYPE_ENTITY_SETTING, input);
  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'update',
    event_access: 'administration',
    message: `updates \`${input.map((i) => i.key).join(', ')}\` for entity setting \`${element.target_type}\``,
    context_data: { id: entitySettingId, entity_type: element.target_type, input },
  });
  return notify(BUS_TOPICS[ENTITY_TYPE_ENTITY_SETTING].EDIT_TOPIC, element, user);
};

export const getOverviewLayoutCustomization = (entitySetting: BasicStoreEntityEntitySetting) => {
  return entitySetting.overview_layout_customization?.[0] ? entitySetting.overview_layout_customization : schemaOverviewLayoutCustomization.get(entitySetting.target_type);
};

export const getTemplatesForSetting = async (
  context: AuthContext,
  user: AuthUser,
  targetType: string,
  opts: EntitySettingFintelTemplatesArgs,
): Promise<BasicConnection<BasicStoreEntityFintelTemplate>> => {
  const canGetTemplates = await canViewTemplates(context);
  if (!canGetTemplates) {
    return emptyPaginationResult<BasicStoreEntityFintelTemplate>();
  }
  const filters = addFilter(undefined, 'settings_types', [targetType]);
  return pageEntitiesConnection(context, user, [ENTITY_TYPE_FINTEL_TEMPLATE], { ...opts, filters });
};

export const entitySettingsEditField = async (context: AuthContext, user: AuthUser, entitySettingIds: string[], input: EditInput[]) => {
  return Promise.all(entitySettingIds.map((entitySettingId) => entitySettingEditField(context, user, entitySettingId, input)));
};

// -- INITIALIZATION --

export const addEntitySetting = async (context: AuthContext, user: AuthUser, entitySetting: Record<string, typeAvailableSetting>) => {
  const created = await createEntity(context, user, entitySetting, ENTITY_TYPE_ENTITY_SETTING);
  await notify(BUS_TOPICS[ENTITY_TYPE_ENTITY_SETTING].ADDED_TOPIC, created, user);
};

export const initCreateEntitySettings = async (context: AuthContext, user: AuthUser) => {
  // First check existing
  const subTypes = await queryDefaultSubTypesPaginated(context, user);
  // Get all current settings
  const entitySettings = await fullEntitiesList<BasicStoreEntityEntitySetting>(context, SYSTEM_USER, [ENTITY_TYPE_ENTITY_SETTING]);
  const currentEntityTypes = entitySettings.map((e) => e.target_type);
  for (let index = 0; index < subTypes.edges.length; index += 1) {
    const entityType = subTypes.edges[index].node.id;
    // If setting not yet initialize, do it
    if (!currentEntityTypes.includes(entityType)) {
      const availableSettings = getAvailableSettings(entityType);
      const entitySetting: Record<string, typeAvailableSetting> = {
        target_type: entityType,
      };
      availableSettings.forEach((key) => {
        if (defaultEntitySetting[key] !== undefined) {
          entitySetting[key] = defaultEntitySetting[key];
        }
      });
      await addEntitySetting(context, SYSTEM_USER, entitySetting);
    }
  }
};

// -- Schema

// Fetch the schemas attributes for an entity setting and extend them with
// what is saved in this entity setting.
export const queryEntitySettingSchemaAttributes = async (
  context: AuthContext,
  user: AuthUser,
  entitySetting: BasicStoreEntityEntitySetting,
): Promise<EntitySettingSchemaAttribute[]> => {
  return getEntitySettingSchemaAttributes(context, user, entitySetting);
};

export const queryScaleAttributesForSetting = async (
  context: AuthContext,
  user: AuthUser,
  entitySetting: BasicStoreEntityEntitySetting,
) => {
  const attributes = await getEntitySettingSchemaAttributes(context, user, entitySetting);
  return attributes.filter((a) => a.scale).map((a) => ({ name: a.name, scale: a.scale ?? '' }));
};

export const queryMandatoryAttributesForSetting = async (
  context: AuthContext,
  user: AuthUser,
  entitySetting: BasicStoreEntityEntitySetting,
) => {
  return getMandatoryAttributesForSetting(context, user, entitySetting);
};

export const queryDefaultValuesAttributesForSetting = async (
  context: AuthContext,
  user: AuthUser,
  entitySetting: BasicStoreEntityEntitySetting,
) => {
  const attributes = await getEntitySettingSchemaAttributes(context, user, entitySetting);
  const defaultValuesAttributes = await Promise.all(attributes.filter((a) => a.defaultValues).map(async (a) => {
    if (a.name === authorizedMembers.name && a.defaultValues) {
      const defaultValuesParsed = a.defaultValues.map((d) => JSON.parse(d.id));
      const membersIds = defaultValuesParsed.map((d) => d.id);
      const groupsRestrictionIds = defaultValuesParsed.flatMap((d) => d.groups_restriction_ids ?? []);
      const args = {
        filters: {
          mode: 'and',
          filters: [{ key: 'internal_id', values: [...membersIds, ...groupsRestrictionIds] }],
          filterGroups: [],
        },
      };
      const members = await findAllMembers(context, user, args) as BasicStoreEntity[];
      const membersDefaultValues = defaultValuesParsed.map((d) => {
        const defaultValueObject = { ...d };
        const memberId = defaultValueObject.id;
        const member = members.find((m) => m.id === memberId);
        defaultValueObject.name = member?.name ?? '';
        defaultValueObject.entity_type = member?.entity_type ?? '';
        defaultValueObject.groups_restriction = (defaultValueObject.groups_restriction_ids ?? []).map((groupId: string) => {
          const group = members.find((m) => m.id === groupId);
          return { id: groupId, name: group?.name ?? 'unknown' };
        });
        const jsonValue = JSON.stringify(defaultValueObject);
        return { ...d, id: jsonValue, name: jsonValue };
      });
      return { ...a, defaultValues: membersDefaultValues };
    }
    return { ...a, defaultValues: a.defaultValues ?? [] };
  }));
  return defaultValuesAttributes;
};

export const findAllEntitySettings = async (context: AuthContext, user: AuthUser) => {
  return fullEntitiesList<BasicStoreEntityEntitySetting>(context, user, [ENTITY_TYPE_ENTITY_SETTING]);
};

// Entity types hidden for the whole platform (platform_hidden_type on their entity setting), sorted
export const getPlatformHiddenEntityTypes = async (context: AuthContext, user: AuthUser): Promise<string[]> => {
  const entitySettings = await findAllEntitySettings(context, user);
  return entitySettings
    .filter((entitySetting) => entitySetting.platform_hidden_type)
    .map((entitySetting) => entitySetting.target_type)
    .sort();
};
