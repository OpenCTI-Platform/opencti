import { schemaAttributesDefinition } from '../schema/schema-attributes';
import type { AttributeDefinition, UpdateUse } from '../schema/attribute-definition';
import { allFieldsContributingToStandardId } from '../schema/identifier';
import { isBasicRelationship } from '../schema/stixRelationship';
import { isUserHasCapability, KNOWLEDGE_KNUPDATE_KNBYPASSFIELDS } from '../utils/access';
import type { AuthContext, AuthUser } from '../types/user';
import { EditOperation, type EditableAttribute, UpdateUse as GqlUpdateUse } from '../generated/graphql';
import { getSchemaAttributes } from './attribute';
import { isAbstract } from '../schema/general';
import { getParentTypes } from '../schema/schemaUtils';

const USES: Record<GqlUpdateUse, UpdateUse> = { [GqlUpdateUse.BulkEdit]: 'bulkEdit' };

// Inputs a generic update knows how to render
const EDITABLE_STRING_FORMATS = ['short', 'text', 'vocabulary'];
const EDITABLE_TYPES = ['numeric', 'boolean', 'date'];

export interface EditableCandidate {
  definition: AttributeDefinition;
  // Mandatory for the type, as configured in the entity settings
  mandatory: boolean;
  // The attribute contributes to the standard id of the type
  standardIdField: boolean;
}

// The attribute contributes to the standard id: a bulk replace can give several entities the same id, all but one
// update failing as a duplicate (Malware name alone, an observable key, Case-Incident name or created).
// Every contributing field is withheld, even when the other fields usually keep the ids distinct (Grouping context).
// Relationships do not regenerate their standard id; a type without id resolution (internal) is not concerned.
export const isStandardIdField = (type: string, name: string): boolean => {
  if (isBasicRelationship(type)) return false;
  try {
    const fields = allFieldsContributingToStandardId({ entity_type: type });
    // null: every field contributes
    return fields === null || (Array.isArray(fields) && fields.includes(name));
  } catch {
    return false;
  }
};

const formatOf = (definition: AttributeDefinition) => (definition as { format?: string }).format ?? null;
const vocabularyCategoryOf = (definition: AttributeDefinition) => (definition as { vocabularyCategory?: string }).vocabularyCategory ?? null;

const isEditable = ({ definition, standardIdField }: EditableCandidate, use: UpdateUse) => definition.update !== false
  && !definition.updateExcludedFrom?.includes(use)
  && !standardIdField
  && (EDITABLE_TYPES.includes(definition.type) || (definition.type === 'string' && EDITABLE_STRING_FORMATS.includes(formatOf(definition) ?? '')));

// Same field for the user: same name, type, multiplicity and vocabulary (an Incident severity is not a Case severity)
const isSameField = (a: AttributeDefinition, b: AttributeDefinition) => a.name === b.name
  && a.type === b.type
  && a.multiple === b.multiple
  && vocabularyCategoryOf(a) === vocabularyCategoryOf(b);

// Attributes every targeted type can update, with the operations allowed on them: replace always,
// add and remove on a multiple attribute, remove not on a mandatory one unless the user can bypass mandatory fields.
export const computeEditableAttributes = (
  candidatesOfTypes: EditableCandidate[][],
  use: UpdateUse,
  canBypassMandatoryFields: boolean,
): EditableAttribute[] => {
  if (candidatesOfTypes.length === 0) return [];
  const [first, ...others] = candidatesOfTypes;
  return first.flatMap((candidate) => {
    if (!isEditable(candidate, use)) return [];
    const sameFields = others.map((candidates) => candidates.find((other) => isSameField(candidate.definition, other.definition)));
    if (sameFields.some((other) => !other || !isEditable(other, use))) return [];
    const { definition } = candidate;
    const mandatory = [candidate, ...sameFields].some((c) => c?.mandatory === true);
    const operations = [EditOperation.Replace];
    if (definition.multiple) {
      operations.push(EditOperation.Add);
      if (!mandatory || canBypassMandatoryFields) operations.push(EditOperation.Remove);
    }
    return [{
      name: definition.name,
      label: definition.label || definition.name,
      type: definition.type,
      format: formatOf(definition),
      multiple: definition.multiple,
      vocabularyCategory: vocabularyCategoryOf(definition),
      operations,
    }];
  });
};

const parentTypesOf = (type: string): string[] => {
  try {
    return getParentTypes(type);
  } catch {
    return [];
  }
};

// An abstract type (Stix-Domain-Object) stands for its concrete sub types: it offers what all of them can update
export const concreteTypesOf = (type: string, registeredTypes: string[]): string[] => (isAbstract(type)
  ? registeredTypes.filter((registered) => !isAbstract(registered) && parentTypesOf(registered).includes(type))
  : [type]);

// An unknown type, or an abstract type without concrete sub type, offers nothing.
export const getEditableAttributes = async (context: AuthContext, user: AuthUser, entityTypes: string[], use: GqlUpdateUse) => {
  const registeredTypes = schemaAttributesDefinition.getRegisteredTypes();
  if (entityTypes.length === 0 || entityTypes.some((type) => !registeredTypes.includes(type))) return [];
  const concreteTypes = [...new Set(entityTypes.flatMap((type) => concreteTypesOf(type, registeredTypes)))];
  if (concreteTypes.length === 0) return [];
  const candidatesOfTypes = await Promise.all(concreteTypes.map(async (type) => {
    // The attributes as exposed to the user (no internal ones), with the mandatory status of the entity settings.
    // Refs and custom fields have no attribute definition: they keep their own inputs.
    const [{ attributes }] = await getSchemaAttributes(context, user, type);
    return attributes.flatMap((attribute) => {
      const definition = schemaAttributesDefinition.getAttribute(type, attribute.name);
      if (!definition) return [];
      return [{ definition, mandatory: attribute.mandatory, standardIdField: isStandardIdField(type, attribute.name) }];
    });
  }));
  return computeEditableAttributes(candidatesOfTypes, USES[use], isUserHasCapability(user, KNOWLEDGE_KNUPDATE_KNBYPASSFIELDS));
};
