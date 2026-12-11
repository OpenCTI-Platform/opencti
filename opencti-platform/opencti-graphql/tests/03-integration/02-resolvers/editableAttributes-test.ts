import { describe, expect, it } from 'vitest';
import gql from 'graphql-tag';
import { queryAsAdminWithSuccess } from '../../utils/testQueryHelper';

const EDITABLE_ATTRIBUTES_QUERY = gql`
  query EditableAttributes($entityTypes: [String!]!) {
    editableAttributes(entityTypes: $entityTypes, use: BULK_EDIT) {
      name
      format
      multiple
      vocabularyCategory
      operations
    }
  }
`;

const editableAttributes = async (entityTypes: string[]) => {
  const result = await queryAsAdminWithSuccess({ query: EDITABLE_ATTRIBUTES_QUERY, variables: { entityTypes } });
  return result.data?.editableAttributes as { name: string; operations: string[] }[];
};

describe('editableAttributes resolver', () => {
  it('should offer the attributes of the schema, without the standard id fields, internal attributes and refs', async () => {
    const names = (await editableAttributes(['Malware'])).map((a) => a.name);
    expect(names).toEqual(expect.arrayContaining(['description', 'is_family', 'malware_types']));
    expect(names).not.toContain('name');
    expect(names).not.toContain('standard_id');
    expect(names).not.toContain('objectLabel');
  });

  it('should withhold every field contributing to the standard id', async () => {
    // Report id is name + published, Grouping id is name + context + created
    expect((await editableAttributes(['Report'])).map((a) => a.name)).not.toContain('published');
    const groupingNames = (await editableAttributes(['Grouping'])).map((a) => a.name);
    expect(groupingNames).not.toContain('context');
    expect(groupingNames).not.toContain('created');
    expect(groupingNames).toContain('description');
  });

  it('should give the operations of a vocabulary attribute', async () => {
    const reportTypes = (await editableAttributes(['Report'])).find((a) => a.name === 'report_types');
    expect(reportTypes).toMatchObject({ format: 'vocabulary', multiple: true, vocabularyCategory: 'report_types_ov', operations: ['replace', 'add', 'remove'] });
  });

  it('should offer only the attributes common to every type', async () => {
    expect((await editableAttributes(['Incident', 'Case-Incident'])).map((a) => a.name)).not.toContain('severity');
    expect(await editableAttributes(['Malware', 'Unknown-Type'])).toEqual([]);
  });

  it('should offer for an abstract type the attributes common to its concrete sub types', async () => {
    // Threat-Actor registers no attribute of its own: its sub types (group, individual) all carry these
    expect((await editableAttributes(['Threat-Actor'])).map((a) => a.name)).toEqual(expect.arrayContaining(['description', 'first_seen', 'goals']));
    // created contributes to the standard id of some domain objects (Grouping, Case-Incident)
    expect((await editableAttributes(['Malware', 'Stix-Domain-Object'])).map((a) => a.name)).toEqual(['confidence']);
    // Observables have no confidence: nothing is common to all the core objects
    expect(await editableAttributes(['Stix-Core-Object'])).toEqual([]);
  });
});
