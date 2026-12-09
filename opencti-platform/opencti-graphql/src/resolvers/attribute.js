import { getRuntimeAttributeValues, getSchemaAttributeNames, getSchemaAttributes } from '../domain/attribute';
import { getEditableAttributes } from '../domain/attribute-editable';

const attributeResolvers = {
  Query: {
    runtimeAttributes: (_, args, context) => getRuntimeAttributeValues(context, context.user, args),
    schemaAttributeNames: (_, { elementType }, context) => getSchemaAttributeNames(context, context.user, elementType),
    schemaAttributes: (_, { entityType }, context) => getSchemaAttributes(context, context.user, entityType),
    editableAttributes: (_, { entityTypes, use }, context) => getEditableAttributes(context, context.user, entityTypes, use),
  },
};

export default attributeResolvers;
