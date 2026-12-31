import { describe, expect, it, vi } from 'vitest';
import { makeExecutableSchema } from '@graphql-tools/schema';
import { graphql } from 'graphql';
import { authDirectiveBuilder } from '../../../src/graphql/authDirective';
import { OPENCTI_ADMIN_UUID } from '../../../src/schema/general';
import { BYPASS, PUBLIC_DASHBOARD_REFERER } from '../../../src/utils/access';
import '../../../src/modules/index';
import { findById, findDraftWorkspacePaginated } from '../../../src/modules/draftWorkspace/draftWorkspace-domain';
import { getWorkflowInstance } from '../../../src/modules/workflow/domain/workflow-domain';

vi.mock('../../../src/modules/draftWorkspace/draftWorkspace-domain');
vi.mock('../../../src/modules/workflow/domain/workflow-domain');

const typeDefs = `
  directive @auth(for: [String!] = [], and: Boolean = false, forDraft: [String!] = []) on OBJECT | FIELD_DEFINITION
  type Query {
    restricted: String @auth(for: ["SETTINGS_SETACCESSES"])
    open: String @auth(for: [])
    knowledgeUpdate: String @auth(for: ["KNOWLEDGE_KNUPDATE"])
    knowledgeDelete: String @auth(for: ["KNOWLEDGE_KNUPDATE_KNDELETE"])
    labelsManage: String @auth(for: ["SETTINGS_SETLABELS"])
    draftKnowledge: String @auth(for: ["KNOWLEDGE"], forDraft: ["KNOWLEDGE"])
  }
`;

const resolvers = {
  Query: {
    restricted: () => 'restricted-value',
    open: () => 'open-value',
    knowledgeUpdate: () => 'update-value',
    knowledgeDelete: () => 'delete-value',
    labelsManage: () => 'labels-value',
    draftKnowledge: () => 'draft-value',
  },
};

const buildSchema = () => {
  const schema = makeExecutableSchema({ typeDefs, resolvers });
  const { authDirectiveTransformer } = authDirectiveBuilder('auth');
  return authDirectiveTransformer(schema);
};

const buildUser = (overrides: Record<string, unknown> = {}) => ({
  id: 'standard-user-id',
  capabilities: [],
  administrated_organizations: [],
  origin: {},
  ...overrides,
});

const runRestrictedQuery = async (user: unknown) => {
  return graphql({
    schema: buildSchema(),
    source: '{ restricted }',
    contextValue: { user, otp_mandatory: false, user_otp_validated: true },
  });
};

describe('authDirective capability check', () => {
  it('denies access when the user is missing the required capability', async () => {
    const result = await runRestrictedQuery(buildUser());
    expect(result.data?.restricted).toBeNull();
    expect(result.errors?.[0]?.message).toBe('You are not allowed to do this.');
  });

  it('grants access when the user has the required capability', async () => {
    const user = buildUser({ capabilities: [{ name: 'SETTINGS_SETACCESSES' }] });
    const result = await runRestrictedQuery(user);
    expect(result.errors).toBeUndefined();
    expect(result.data?.restricted).toBe('restricted-value');
  });

  it('grants access when the user has the BYPASS capability', async () => {
    const user = buildUser({ capabilities: [{ name: BYPASS }] });
    const result = await runRestrictedQuery(user);
    expect(result.errors).toBeUndefined();
    expect(result.data?.restricted).toBe('restricted-value');
  });

  it('grants access to the platform admin id even without the required capability', async () => {
    const user = buildUser({ id: OPENCTI_ADMIN_UUID });
    const result = await runRestrictedQuery(user);
    expect(result.errors).toBeUndefined();
    expect(result.data?.restricted).toBe('restricted-value');
  });

  it('denies access to the platform admin id when the origin referer is restricted', async () => {
    const user = buildUser({
      id: OPENCTI_ADMIN_UUID,
      origin: { referer: PUBLIC_DASHBOARD_REFERER },
    });
    const result = await runRestrictedQuery(user);
    expect(result.data?.restricted).toBeNull();
    expect(result.errors?.[0]?.message).toBe('You are not allowed to do this.');
  });

  it('still denies access for a restricted origin referer without the BYPASS capability', async () => {
    const user = buildUser({
      capabilities: [{ name: 'KNOWLEDGE' }],
      origin: { referer: PUBLIC_DASHBOARD_REFERER },
    });
    const result = await runRestrictedQuery(user);
    expect(result.data?.restricted).toBeNull();
    expect(result.errors?.[0]?.message).toBe('You are not allowed to do this.');
  });
});

describe('authDirective - knowledge access in draft only', () => {
  const run = (user: unknown) => graphql({
    schema: buildSchema(),
    source: '{ draftKnowledge }',
    contextValue: { user, otp_mandatory: false, user_otp_validated: true },
  });

  it('grants a draft query to a user having knowledge access only in draft, outside any draft', async () => {
    const result = await run(buildUser({ capabilitiesInDraft: [{ name: 'KNOWLEDGE' }] }));
    expect(result.errors).toBeUndefined();
    expect(result.data?.draftKnowledge).toBe('draft-value');
  });

  it('denies a draft query to a user without any knowledge access', async () => {
    const result = await run(buildUser({ capabilitiesInDraft: [{ name: 'SETTINGS_SETLABELS' }] }));
    expect(result.data?.draftKnowledge).toBeNull();
    expect(result.errors?.[0]?.message).toBe('You are not allowed to do this.');
  });
});

// #20420: the real schema, domains mocked (no database), for a user having knowledge access only in draft
describe('authDirective - draft workspace access with knowledge only in draft', () => {
  const run = async (source: string) => {
    const { default: createSchema } = await import('../../../src/graphql/schema');
    return graphql({
      schema: createSchema(),
      source,
      contextValue: { user: buildUser({ capabilitiesInDraft: [{ name: 'KNOWLEDGE' }] }), otp_mandatory: false, user_otp_validated: true },
    });
  };
  const forbidden = (result: Awaited<ReturnType<typeof run>>) => (result.errors ?? []).filter((e) => e.message === 'You are not allowed to do this.');

  it('grants the draft list, a draft and its workflow instance', async () => {
    vi.mocked(findDraftWorkspacePaginated).mockResolvedValue({ edges: [], pageInfo: {} } as never);
    vi.mocked(findById).mockResolvedValue({ id: 'draft-id' } as never);
    const result = await run('{ draftWorkspaces { edges { cursor } } draftWorkspace(id: "draft-id") { workflowInstance { id } } }');
    expect(forbidden(result)).toEqual([]);
    expect(getWorkflowInstance).toHaveBeenCalled();
  });

  it('denies the dashboard stats, outside of any draft', async () => {
    const result = await run('{ draftWorkspacesNumber { total } }');
    expect(forbidden(result)).toHaveLength(1);
  });
});

// #21048: read-only user with KNOWLEDGE (no KNOWLEDGE_KNUPDATE, no draft capabilities)
describe('authDirective - draft workspace workflowInstance for read-only users', () => {
  const runAs = async (user: unknown, source: string) => {
    const { default: createSchema } = await import('../../../src/graphql/schema');
    return graphql({
      schema: createSchema(),
      source,
      contextValue: { user, otp_mandatory: false, user_otp_validated: true },
    });
  };
  const forbidden = (result: Awaited<ReturnType<typeof runAs>>) => (result.errors ?? []).filter((e) => e.message === 'You are not allowed to do this.');

  it('grants DraftWorkspace.workflowInstance to a user with KNOWLEDGE only', async () => {
    vi.mocked(findById).mockResolvedValue({ id: 'draft-id' } as never);
    vi.mocked(getWorkflowInstance).mockClear();
    const readOnlyUser = buildUser({ capabilities: [{ name: 'KNOWLEDGE' }] });
    const result = await runAs(readOnlyUser, '{ draftWorkspace(id: "draft-id") { workflowInstance { id } } }');
    expect(forbidden(result)).toEqual([]);
    expect(getWorkflowInstance).toHaveBeenCalled();
  });

  it('denies DraftWorkspace.workflowInstance to a user without KNOWLEDGE', async () => {
    vi.mocked(findById).mockResolvedValue({ id: 'draft-id' } as never);
    const noKnowledgeUser = buildUser({ capabilities: [{ name: 'SETTINGS_SETLABELS' }] });
    const result = await runAs(noKnowledgeUser, '{ draftWorkspace(id: "draft-id") { workflowInstance { id } } }');
    expect(forbidden(result)).toHaveLength(1);
  });
});

describe('authDirective - verified form submission', () => {
  const formOnlyUser = buildUser({ capabilities: [{ name: 'KNOWLEDGE_KNFORMINTAKE' }] });
  const run = (field: string, formSubmission?: boolean) => graphql({
    schema: buildSchema(),
    source: `{ ${field} }`,
    contextValue: { user: formOnlyUser, otp_mandatory: false, user_otp_validated: true, form_submission: formSubmission },
  });

  it('denies Create / Update knowledge to a form-only user outside a verified form submission', async () => {
    const result = await run('knowledgeUpdate');
    expect(result.data?.knowledgeUpdate).toBeNull();
    expect(result.errors?.[0]?.message).toBe('You are not allowed to do this.');
  });

  it('grants Create / Update knowledge to a form-only user during a verified form submission', async () => {
    const result = await run('knowledgeUpdate', true);
    expect(result.errors).toBeUndefined();
    expect(result.data?.knowledgeUpdate).toBe('update-value');
  });

  it('gives nothing else than Create / Update knowledge during a verified form submission', async () => {
    const deleted = await run('knowledgeDelete', true);
    expect(deleted.data?.knowledgeDelete).toBeNull();
    expect(deleted.errors?.[0]?.message).toBe('You are not allowed to do this.');
    const labels = await run('labelsManage', true);
    expect(labels.data?.labelsManage).toBeNull();
    expect(labels.errors?.[0]?.message).toBe('You are not allowed to do this.');
  });
});

describe('authDirective - malformed context user', () => {
  it('denies access instead of crashing when the user has no capabilities list', async () => {
    const user = buildUser({ capabilities: undefined });
    const result = await runRestrictedQuery(user);
    expect(result.data?.restricted).toBeNull();
    expect(result.errors?.[0]?.message).toBe('You are not allowed to do this.');
  });

  it('denies access to the platform admin id when the user has no capabilities list', async () => {
    const user = buildUser({ id: OPENCTI_ADMIN_UUID, capabilities: undefined });
    const result = await runRestrictedQuery(user);
    expect(result.data?.restricted).toBeNull();
    expect(result.errors?.[0]?.message).toBe('You are not allowed to do this.');
  });

  it('denies access during a verified form submission when the user has no capabilities list', async () => {
    const result = await graphql({
      schema: buildSchema(),
      source: '{ knowledgeUpdate }',
      contextValue: { user: buildUser({ capabilities: undefined }), otp_mandatory: false, user_otp_validated: true, form_submission: true },
    });
    expect(result.data?.knowledgeUpdate).toBeNull();
    expect(result.errors?.[0]?.message).toBe('You are not allowed to do this.');
  });
});
