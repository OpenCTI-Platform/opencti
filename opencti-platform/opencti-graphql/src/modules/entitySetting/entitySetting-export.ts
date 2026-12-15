import type { AttributesConfigurationImportConfiguration, OverviewLayoutImportConfiguration } from './entitySetting-import-schema';
import { getOverviewLayoutCustomization } from './entitySetting-domain';
import type { AttributeConfiguration, BasicStoreEntityEntitySetting } from './entitySetting-types';
import { getAttributesConfiguration } from './entitySetting-utils';
import { schemaRelationsRefDefinition } from '../../schema/schema-relationsRef';
import { INPUT_AUTHORIZED_MEMBERS, INPUT_MARKINGS } from '../../schema/general';
import { MEMBER_ACCESS_ALL, MEMBER_ACCESS_CREATOR, SYSTEM_USER } from '../../utils/access';
import { internalFindByIdsMapped } from '../../database/middleware-loader';
import { extractRepresentative } from '../../database/entity-representative';
import { isInternalId } from '../../schema/schemaUtils';
import type { AuthContext } from '../../types/user';
import type { BasicStoreObject } from '../../types/store';

// The layout of an entity type as a configuration item: the widgets in their order, at a width the platform offers (6 or 12).
// The labels are not written, an import takes the ones of its own platform.
export const exportOverviewLayout = (entitySetting: BasicStoreEntityEntitySetting): OverviewLayoutImportConfiguration => ({
  target_type: entitySetting.target_type,
  overview_layout_customization: (getOverviewLayoutCustomization(entitySetting) ?? []).map(({ key, width }) => ({ key, width: width === 12 ? 12 : 6 })),
});

const SPECIAL_MEMBER_IDS = [MEMBER_ACCESS_ALL, MEMBER_ACCESS_CREATOR];

interface DefaultAuthorizedMember {
  id: string;
  groups_restriction_ids?: string[];
  [key: string]: unknown;
}

const parseAuthorizedMember = (value: string): DefaultAuthorizedMember | undefined => {
  try {
    const parsed = JSON.parse(value);
    return parsed && typeof parsed === 'object' && typeof parsed.id === 'string' ? parsed : undefined;
  } catch {
    return undefined;
  }
};

const isReferenceAttribute = (targetType: string, name: string) => name !== INPUT_MARKINGS && !!schemaRelationsRefDefinition.getRelationRef(targetType, name);

// The ids an attribute holds in its default values: the refs (author, assignees, kill chain phases...) and the members of the authorized members.
// The marking default is a flag, not an id.
export const attributeReferenceIds = (targetType: string, attribute: Pick<AttributeConfiguration, 'name' | 'default_values'>): string[] => {
  const values = attribute.default_values ?? [];
  if (attribute.name === INPUT_AUTHORIZED_MEMBERS) {
    return values.map(parseAuthorizedMember)
      .flatMap((member) => (member ? [member.id, ...(member.groups_restriction_ids ?? [])] : []))
      .filter((id) => !SPECIAL_MEMBER_IDS.includes(id));
  }
  return isReferenceAttribute(targetType, attribute.name) ? values : [];
};

// The default values with each id replaced, or left out when the replacement is undefined. A member whose own id is left out is left out
// with its restrictions; a restriction left out leaves the member.
export const mapAttributeReferences = <T extends Pick<AttributeConfiguration, 'name' | 'default_values'>>(
  targetType: string,
  attribute: T,
  mapId: (id: string) => string | undefined,
): T => {
  if (!attribute.default_values) {
    return attribute;
  }
  let defaultValues = attribute.default_values;
  if (attribute.name === INPUT_AUTHORIZED_MEMBERS) {
    defaultValues = defaultValues.flatMap((value) => {
      const member = parseAuthorizedMember(value);
      if (!member) {
        return [value];
      }
      const id = SPECIAL_MEMBER_IDS.includes(member.id) ? member.id : mapId(member.id);
      if (!id) {
        return [];
      }
      const restrictions = member.groups_restriction_ids?.map(mapId).filter((restriction): restriction is string => !!restriction);
      return [JSON.stringify({ ...member, id, ...(restrictions ? { groups_restriction_ids: restrictions } : {}) })];
    });
  } else if (isReferenceAttribute(targetType, attribute.name)) {
    defaultValues = defaultValues.map(mapId).filter((id): id is string => !!id);
  }
  const { default_values: _, ...rest } = attribute;
  return (defaultValues.length > 0 ? { ...rest, default_values: defaultValues } : rest) as T;
};

export const loadAttributesConfigurationReferences = async (context: AuthContext, entitySetting: BasicStoreEntityEntitySetting) => {
  const attributes = getAttributesConfiguration(entitySetting) ?? [];
  const ids = [...new Set(attributes.flatMap((attribute) => attributeReferenceIds(entitySetting.target_type, attribute)))].filter(isInternalId);
  const found: Record<string, BasicStoreObject> = ids.length > 0 ? await internalFindByIdsMapped<BasicStoreObject>(context, SYSTEM_USER, ids) : {};
  return found;
};

// The attribute settings of an entity type as a configuration item. The ids of the default values are written as standard ids, with their
// names in `references`; an id the platform no longer has is left out.
export const exportAttributesConfiguration = async (
  context: AuthContext,
  entitySetting: BasicStoreEntityEntitySetting,
): Promise<AttributesConfigurationImportConfiguration> => {
  const found = await loadAttributesConfigurationReferences(context, entitySetting);
  const references: Record<string, string> = {};
  const toStandardId = (id: string) => {
    const entity = found[id];
    if (!entity) {
      return isInternalId(id) ? undefined : id;
    }
    references[entity.standard_id] = extractRepresentative(entity).main ?? entity.standard_id;
    return entity.standard_id;
  };
  const attributes = (getAttributesConfiguration(entitySetting) ?? []).map((attribute) => {
    const { name, mandatory, default_values, scale } = mapAttributeReferences(entitySetting.target_type, attribute, toStandardId);
    return { name, mandatory: mandatory ?? false, ...(default_values ? { default_values } : {}), ...(scale ? { scale } : {}) };
  });
  return {
    target_type: entitySetting.target_type,
    attributes_configuration: attributes,
    ...(Object.keys(references).length > 0 ? { references } : {}),
  };
};
