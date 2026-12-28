import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { type FieldDefinitionNode, Kind, parse } from 'graphql';

// Every user holds the capability KNOWLEDGE through the default role of the platform, so no test user can be refused on it:
// the directive of the queries is checked in the schema.
const schema = parse(readFileSync(path.resolve(__dirname, '../../../../src/modules/dataTableView/dataTableView.graphql'), 'utf8'));
const queryFields = schema.definitions.flatMap((definition) => (
  (definition.kind === Kind.OBJECT_TYPE_EXTENSION || definition.kind === Kind.OBJECT_TYPE_DEFINITION) && definition.name.value === 'Query'
    ? [...(definition.fields ?? [])]
    : []
));
const directiveArguments = (field: FieldDefinitionNode, name: string) => field.directives
  ?.find((directive) => directive.name.value === name)?.arguments?.map((argument) => argument.value.kind === Kind.LIST
    ? argument.value.values.map((value) => (value.kind === Kind.ENUM || value.kind === Kind.STRING ? value.value : ''))
    : []).flat();

describe('DataTableView attribute queries', () => {
  it.each(['dataTableAttributes', 'dataTableAttributeValues'])('should require the capability KNOWLEDGE and the feature flag on %s', (name) => {
    const field = queryFields.find((candidate) => candidate.name.value === name);
    expect(field, name).toBeDefined();
    expect(directiveArguments(field as FieldDefinitionNode, 'auth')).toEqual(['KNOWLEDGE']);
    expect(directiveArguments(field as FieldDefinitionNode, 'ff')).toEqual(['DATATABLE_COLUMNS']);
  });
});
