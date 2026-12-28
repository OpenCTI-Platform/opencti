import { afterAll, describe, expect, it } from 'vitest';
import gql from 'graphql-tag';
import { ADMIN_USER, getAuthUser, testContext, USER_EDITOR, USER_PARTICIPATE } from '../../utils/testQuery';
import { queryAsAdmin, queryAsAuthUser, queryAsUser, queryAsUserIsExpectedForbidden } from '../../utils/testQueryHelper';
import { storeLoadById } from '../../../src/database/middleware-loader';
import { deleteElementById } from '../../../src/database/middleware';
import { ENTITY_TYPE_CONTAINER_NOTE } from '../../../src/schema/stixDomainObject';
import { elLoadById } from '../../../src/database/engine';

const LIST_QUERY = gql`
  query notes(
    $first: Int
    $after: ID
    $orderBy: NotesOrdering
    $orderMode: OrderingMode
    $filters: FilterGroup
    $search: String
  ) {
    notes(
      first: $first
      after: $after
      orderBy: $orderBy
      orderMode: $orderMode
      filters: $filters
      search: $search
    ) {
      edges {
        node {
          id
          attribute_abstract
          content
          authors
          likelihood
          confidence
        }
      }
    }
  }
`;

const READ_QUERY = gql`
  query note($id: String!) {
    note(id: $id) {
      id
      standard_id
      attribute_abstract
      content
      authors
      toStix
      likelihood
      confidence
    }
  }
`;

describe('Note resolver standard behavior', () => {
  let noteInternalId;
  let datasetNoteInternalId;
  const noteStixId = 'note--2cf49568-b812-45fe-8c48-bb0c7d5eb952';
  it('should note created', async () => {
    const CREATE_QUERY = gql`
      mutation NoteAdd($input: NoteAddInput!) {
        noteAdd(input: $input) {
          id
          standard_id
          attribute_abstract
          content
          authors
          likelihood
          confidence
        }
      }
    `;
    // Create the note
    const NOTE_TO_CREATE = {
      input: {
        stix_id: noteStixId,
        attribute_abstract: 'Note',
        content: 'Test content',
        objects: [
          'campaign--92d46985-17a6-4610-8be8-cc70c82ed214',
          'relationship--e35b3fc1-47f3-4ccb-a8fe-65a0864edd02',
        ],
        createdBy: 'identity--7b82b010-b1c0-4dae-981f-7756374a17df',
        likelihood: 90,
        confidence: 20,
      },
    };
    const note = await queryAsAdmin({
      query: CREATE_QUERY,
      variables: NOTE_TO_CREATE,
    });
    expect(note).not.toBeNull();
    expect(note.data.noteAdd).not.toBeNull();
    expect(note.data.noteAdd.attribute_abstract).toEqual('Note');
    expect(note.data.noteAdd.likelihood).toEqual(90);
    expect(note.data.noteAdd.confidence).toEqual(20);
    noteInternalId = note.data.noteAdd.id;
  });
  it('should note loaded by internal id', async () => {
    const queryResult = await queryAsAdmin({ query: READ_QUERY, variables: { id: noteInternalId } });
    expect(queryResult).not.toBeNull();
    expect(queryResult.data.note).not.toBeNull();
    expect(queryResult.data.note.id).toEqual(noteInternalId);
    expect(queryResult.data.note.toStix.length).toBeGreaterThan(5);
  });
  it('should note loaded by stix id', async () => {
    const queryResult = await queryAsAdmin({ query: READ_QUERY, variables: { id: noteStixId } });
    expect(queryResult).not.toBeNull();
    expect(queryResult.data.note).not.toBeNull();
    expect(queryResult.data.note.id).toEqual(noteInternalId);
  });
  it('should note stix objects or stix relationships accurate', async () => {
    const note = await elLoadById(testContext, ADMIN_USER, 'note--573f623c-bf68-4f19-9500-d618f0d00af0');
    datasetNoteInternalId = note.internal_id;
    const NOTE_STIX_DOMAIN_ENTITIES = gql`
      query note($id: String!) {
        note(id: $id) {
          id
          standard_id
          objects {
            edges {
              node {
                ... on BasicObject {
                  id
                  standard_id
                }
                ... on BasicRelationship {
                  id
                  standard_id
                }
              }
            }
          }
        }
      }
    `;
    const queryResult = await queryAsAdmin({
      query: NOTE_STIX_DOMAIN_ENTITIES,
      variables: { id: datasetNoteInternalId },
    });
    expect(queryResult).not.toBeNull();
    expect(queryResult.data.note).not.toBeNull();
    expect(queryResult.data.note.objects.edges.length).toEqual(4);
  });
  it('should list notes', async () => {
    const queryResult = await queryAsAdmin({ query: LIST_QUERY, variables: { first: 10 } });
    expect(queryResult.data.notes.edges.length).toEqual(2);
  });
  it('should update note', async () => {
    const UPDATE_QUERY = gql`
      mutation NoteEdit($id: ID!, $input: [EditInput]!) {
        noteEdit(id: $id) {
          fieldPatch(input: $input) {
            id
            attribute_abstract
          }
        }
      }
    `;
    const queryResult = await queryAsAdmin({
      query: UPDATE_QUERY,
      variables: { id: noteInternalId, input: { key: 'attribute_abstract', value: ['Note - test'] } },
    });
    expect(queryResult.data.noteEdit.fieldPatch.attribute_abstract).toEqual('Note - test');
  });
  it('should context patch note', async () => {
    const CONTEXT_PATCH_QUERY = gql`
      mutation NoteEdit($id: ID!, $input: EditContext) {
        noteEdit(id: $id) {
          contextPatch(input: $input) {
            id
          }
        }
      }
    `;
    const queryResult = await queryAsAdmin({
      query: CONTEXT_PATCH_QUERY,
      variables: { id: noteInternalId, input: { focusOn: 'description' } },
    });
    expect(queryResult.data.noteEdit.contextPatch.id).toEqual(noteInternalId);
  });
  it('should context clean note', async () => {
    const CONTEXT_PATCH_QUERY = gql`
      mutation NoteEdit($id: ID!) {
        noteEdit(id: $id) {
          contextClean {
            id
          }
        }
      }
    `;
    const queryResult = await queryAsAdmin({
      query: CONTEXT_PATCH_QUERY,
      variables: { id: noteInternalId },
    });
    expect(queryResult.data.noteEdit.contextClean.id).toEqual(noteInternalId);
  });
  it('should add relation in note', async () => {
    const RELATION_ADD_QUERY = gql`
      mutation NoteEdit($id: ID!, $input: StixRefRelationshipAddInput!) {
        noteEdit(id: $id) {
          relationAdd(input: $input) {
            id
            from {
              ... on Note {
                objectMarking {
                  id
                }
              }
            }
          }
        }
      }
    `;
    const queryResult = await queryAsAdmin({
      query: RELATION_ADD_QUERY,
      variables: {
        id: noteInternalId,
        input: {
          toId: 'marking-definition--78ca4366-f5b8-4764-83f7-34ce38198e27',
          relationship_type: 'object-marking',
        },
      },
    });
    expect(queryResult.data.noteEdit.relationAdd.from.objectMarking.length).toEqual(1);
  });
  it('should delete relation in note', async () => {
    const RELATION_DELETE_QUERY = gql`
      mutation NoteEdit($id: ID!, $toId: StixRef!, $relationship_type: String!) {
        noteEdit(id: $id) {
          relationDelete(toId: $toId, relationship_type: $relationship_type) {
            id
            objectMarking {
              id
            }
          }
        }
      }
    `;
    const queryResult = await queryAsAdmin({
      query: RELATION_DELETE_QUERY,
      variables: {
        id: noteInternalId,
        toId: 'marking-definition--78ca4366-f5b8-4764-83f7-34ce38198e27',
        relationship_type: 'object-marking',
      },
    });
    expect(queryResult.data.noteEdit.relationDelete.objectMarking.length).toEqual(0);
  });
  it('should note deleted', async () => {
    const DELETE_QUERY = gql`
      mutation noteDelete($id: ID!) {
        noteEdit(id: $id) {
          delete
        }
      }
    `;
    // Delete the note
    await queryAsAdmin({
      query: DELETE_QUERY,
      variables: { id: noteInternalId },
    });
    // Verify is no longer found
    const queryResult = await queryAsAdmin({ query: READ_QUERY, variables: { id: noteStixId } });
    expect(queryResult).not.toBeNull();
    expect(queryResult.data.note).toBeNull();
  });
});

describe('Note resolver behavior with Participant and Editor users', () => {
  const participantNoteStixId = 'note--1f0f3c1e-5b4f-4b52-9c1a-7c3d2a9e6b01';
  const editorNoteStixId = 'note--8a2d6e44-3c1b-4f0e-a6d5-2b9e7f1c4d02';
  const UPDATE_QUERY = gql`
    mutation NoteEdit($id: ID!, $input: [EditInput]!) {
      noteEdit(id: $id) {
        fieldPatch(input: $input) {
          id
          content
        }
      }
    }
  `;
  const DELETE_QUERY = gql`
    mutation noteDelete($id: ID!) {
      noteEdit(id: $id) {
        delete
      }
    }
  `;
  afterAll(async () => {
    for (const stixId of [participantNoteStixId, editorNoteStixId]) {
      const note = await storeLoadById(testContext, ADMIN_USER, stixId, ENTITY_TYPE_CONTAINER_NOTE);
      if (note) {
        await deleteElementById(testContext, ADMIN_USER, note.id, ENTITY_TYPE_CONTAINER_NOTE);
      }
    }
  });

  it('Participant should create note', async () => {
    const CREATE_QUERY = gql`
      mutation NoteAdd($input: NoteUserAddInput!) {
        userNoteAdd(input: $input) {
          id
          content
        }
      }
    `;
    const queryResult = await queryAsUser(USER_PARTICIPATE, {
      query: CREATE_QUERY,
      variables: { input: { stix_id: participantNoteStixId, content: 'Participant note' } },
    });
    expect(queryResult.data.userNoteAdd.content).toEqual('Participant note');
  });

  it('Participant should update his own note', async () => {
    const queryResult = await queryAsUser(USER_PARTICIPATE, {
      query: UPDATE_QUERY,
      variables: { id: participantNoteStixId, input: { key: 'content', value: ['Participant note updated'] } },
    });
    expect(queryResult.data.noteEdit.fieldPatch.content).toEqual('Participant note updated');
  });

  it('Editor should create note', async () => {
    const CREATE_QUERY = gql`
      mutation NoteAdd($input: NoteAddInput!) {
        noteAdd(input: $input) {
          id
          content
        }
      }
    `;
    const queryResult = await queryAsUser(USER_EDITOR, {
      query: CREATE_QUERY,
      variables: { input: { stix_id: editorNoteStixId, content: 'Editor note', createdBy: 'identity--7b82b010-b1c0-4dae-981f-7756374a17df' } },
    });
    expect(queryResult.data.noteAdd.content).toEqual('Editor note');
  });

  it('Participant should not update Editor note', async () => {
    await queryAsUserIsExpectedForbidden(USER_PARTICIPATE, {
      query: UPDATE_QUERY,
      variables: { id: editorNoteStixId, input: { key: 'content', value: ['Participant change'] } },
    });
  });

  it('Participant should not delete Editor note', async () => {
    await queryAsUserIsExpectedForbidden(USER_PARTICIPATE, {
      query: DELETE_QUERY,
      variables: { id: editorNoteStixId },
    });
  });

  it('Participant with Update only in draft should not update Editor note outside the draft', async () => {
    const participant = await getAuthUser(USER_PARTICIPATE.id);
    const participantInStoredDraft = {
      ...participant,
      draft_context: 'draft-stored-on-the-user',
      capabilitiesInDraft: [{ name: 'KNOWLEDGE_KNUPDATE' }],
    };
    const queryResult = await queryAsAuthUser(participantInStoredDraft, {
      query: UPDATE_QUERY,
      variables: { id: editorNoteStixId, input: { key: 'content', value: ['Participant change'] } },
    }, '');
    expect(queryResult.errors?.[0].extensions?.code).toEqual('FORBIDDEN_ACCESS');
  });

  it('Editor should update Participant note', async () => {
    const queryResult = await queryAsUser(USER_EDITOR, {
      query: UPDATE_QUERY,
      variables: { id: participantNoteStixId, input: { key: 'content', value: ['Editor change'] } },
    });
    expect(queryResult.data.noteEdit.fieldPatch.content).toEqual('Editor change');
  });

  it('Participant should delete his own note', async () => {
    await queryAsUser(USER_PARTICIPATE, { query: DELETE_QUERY, variables: { id: participantNoteStixId } });
    const queryResult = await queryAsAdmin({ query: READ_QUERY, variables: { id: participantNoteStixId } });
    expect(queryResult.data.note).toBeNull();
  });

  it('Editor should delete a note created by someone else', async () => {
    await queryAsUser(USER_EDITOR, { query: DELETE_QUERY, variables: { id: editorNoteStixId } });
    const queryResult = await queryAsAdmin({ query: READ_QUERY, variables: { id: editorNoteStixId } });
    expect(queryResult.data.note).toBeNull();
  });
});
