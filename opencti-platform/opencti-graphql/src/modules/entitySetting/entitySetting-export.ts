import type { AttributesConfigurationImportConfiguration, OverviewLayoutImportConfiguration } from './entitySetting-import-schema';
import { getOverviewLayoutCustomization } from './entitySetting-domain';
import type { AttributeConfiguration, BasicStoreEntityEntitySetting } from './entitySetting-types';
import { getAttributesConfiguration } from './entitySetting-utils';
import { schemaRelationsRefDefinition } from '../../schema/schema-relationsRef';
import { INPUT_AUTHORIZED_MEMBERS, INPUT_MARKINGS } from '../../schema/general';
import { MEMBER_ACCESS_ALL, MEMBER_ACCESS_CREATOR, SYSTEM_USER } from '../../utils/access';
import { ENTITY_TYPE_GROUP, ENTITY_TYPE_USER } from '../../schema/internalObject';
import { ENTITY_TYPE_IDENTITY_ORGANIZATION } from '../organization/organization-types';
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
const MEMBER_TYPES = [ENTITY_TYPE_USER, ENTITY_TYPE_GROUP, ENTITY_TYPE_IDENTITY_ORGANIZATION];
const RESTRICTION_TYPES = [ENTITY_TYPE_GROUP];

interface DefaultAuthorizedMember {
  id: string;
  groups_restriction_ids?: string[];
  [key: string]: unknown;
}

export const parseAuthorizedMember = (value: string): DefaultAuthorizedMember | undefined => {
  try {
    const parsed = JSON.parse(value);
    const validRestrictions = parsed?.groups_restriction_ids === undefined
      || (Array.isArray(parsed.groups_restriction_ids) && parsed.groups_restriction_ids.every((id: unknown) => typeof id === 'string'));
    return parsed && typeof parsed === 'object' && typeof parsed.id === 'string' && validRestrictions ? parsed : undefined;
  } catch {
    return undefined;
  }
};

const isReferenceAttribute = (targetType: string, name: string) => name !== INPUT_MARKINGS && !!schemaRelationsRefDefinition.getRelationRef(targetType, name);

// An id of a default value, with the entity types it may point to
export interface AttributeReference {
  id: string;
  types: string[];
}

// The ids an attribute holds in its default values: the refs (author, assignees, kill chain phases...) and the members of the authorized members
// with their group restrictions. The marking default is a flag, not an id.
export const attributeReferences = (targetType: string, attribute: Pick<AttributeConfiguration, 'name' | 'default_values'>): AttributeReference[] => {
  const values = attribute.default_values ?? [];
  if (attribute.name === INPUT_AUTHORIZED_MEMBERS) {
    return values.map(parseAuthorizedMember).flatMap((member) => (member ? [
      ...(SPECIAL_MEMBER_IDS.includes(member.id) ? [] : [{ id: member.id, types: MEMBER_TYPES }]),
      ...(member.groups_restriction_ids ?? []).map((id) => ({ id, types: RESTRICTION_TYPES })),
    ] : []));
  }
  const ref = isReferenceAttribute(targetType, attribute.name) ? schemaRelationsRefDefinition.getRelationRef(targetType, attribute.name) : undefined;
  return ref ? values.map((id) => ({ id, types: ref.toTypes })) : [];
};

export const attributeReferenceIds = (targetType: string, attribute: Pick<AttributeConfiguration, 'name' | 'default_values'>) => {
  return attributeReferences(targetType, attribute).map(({ id }) => id);
};

// The default values with each id replaced, or left out when the replacement is undefined. A member of the authorized members is left out
// whole when its own id or one of its group restrictions is: a member never loses a restriction, which would give access to more users.
export const mapAttributeReferences = <T extends Pick<AttributeConfiguration, 'name' | 'default_values'>>(
  targetType: string,
  attribute: T,
  mapId: (reference: AttributeReference) => string | undefined,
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
      const id = SPECIAL_MEMBER_IDS.includes(member.id) ? member.id : mapId({ id: member.id, types: MEMBER_TYPES });
      const restrictions = member.groups_restriction_ids?.map((restriction) => mapId({ id: restriction, types: RESTRICTION_TYPES }));
      if (!id || restrictions?.some((restriction) => !restriction)) {
        return [];
      }
      return [JSON.stringify({ ...member, id, ...(restrictions ? { groups_restriction_ids: restrictions } : {}) })];
    });
  } else {
    const ref = isReferenceAttribute(targetType, attribute.name) ? schemaRelationsRefDefinition.getRelationRef(targetType, attribute.name) : undefined;
    if (ref) {
      defaultValues = defaultValues.map((id) => mapId({ id, types: ref.toTypes })).filter((id): id is string => !!id);
    }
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
// names in `references`.
export const exportAttributesConfiguration = async (
  context: AuthContext,
  entitySetting: BasicStoreEntityEntitySetting,
): Promise<AttributesConfigurationImportConfiguration> => {
  const found = await loadAttributesConfigurationReferences(context, entitySetting);
  const references: Record<string, string> = {};
  // An id the platform no longer has is written as is: the import does not find it, and reports it (an authorized member refuses the item)
  const toStandardId = ({ id }: AttributeReference) => {
    const entity = found[id];
    if (!entity) {
      return id;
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
