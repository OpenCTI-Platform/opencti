import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import gql from 'graphql-tag';
import {
  awaitUntilCondition,
  queryAsAdminWithSuccess,
  queryAsUserIsExpectedForbidden,
  queryAsUserWithSuccess,
  queryUnauthenticatedIsExpectedForbidden,
} from '../../utils/testQueryHelper';
import { getUserIdByEmail, PLATFORM_ORGANIZATION, USER_DISINFORMATION_ANALYST, USER_PARTICIPATE, USER_SECURITY } from '../../utils/testQuery';

describe('Log/Audit resolver rights management checks', () => {
  const AUDIT_QUERY = gql`
        query AuditQuery(
            $search: String
            $types: [String!]
            $first: Int!
            $orderBy: LogsOrdering
            $orderMode: OrderingMode
            $filters: FilterGroup
        ) {
            audits(
                search: $search
                types: $types
                first: $first
                orderBy: $orderBy
                orderMode: $orderMode
                filters: $filters
            ) {
                edges {
                    node {
                        id
                        entity_type
                        event_type
                        event_scope
                        event_status
                        timestamp
                        context_uri
                        user {
                            id
                            name
                        }
                        context_data {
                            entity_id
                            entity_type
                            entity_name
                            message
                        }
                    }
                }
            }
        }
    `;

  it('should Participant user not be allowed to request audit data.', async () => {
    await queryAsUserIsExpectedForbidden(USER_PARTICIPATE.client, {
      query: AUDIT_QUERY,
      variables: {
        types: ['Activity'],
        first: 10
      },
    });
  });

  it('should Security user be allowed to request audit data.', async () => {
    await queryAsUserWithSuccess(USER_SECURITY.client, {
      query: AUDIT_QUERY,
      variables: {
        types: ['Activity'],
        first: 10
      },
    });
  });

  it('should read the requested types whatever their case', async () => {
    let entityTypes: string[] = [];
    await awaitUntilCondition(async () => {
      const { data } = await queryAsUserWithSuccess(USER_SECURITY.client, {
        query: AUDIT_QUERY,
        variables: {
          types: ['activity'],
          first: 10,
        },
      });
      entityTypes = data?.audits.edges.map(({ node }: { node: { entity_type: string } }) => node.entity_type) ?? [];
      return entityTypes.length > 0;
    }, 1000, 10, true, 'No Activity event found');
    entityTypes.forEach((entityType) => expect(entityType).toEqual('Activity'));
  });

  it('Should user cannot access audit and knowledge data if not authenticated', async () => {
    await queryUnauthenticatedIsExpectedForbidden({
      query: AUDIT_QUERY,
      variables: {
        types: ['Activity'],
        first: 10
      },
    });
  });

  // An organization administrator can read the audits, but only the History logs: it has no security activity capability
  describe('audits query of an organization administrator', () => {
    const ORGANIZATION_ADMIN_ADD = gql`
      mutation AuditOrganizationAdminAdd($id: ID!, $memberId: String!) {
        organizationAdminAdd(id: $id, memberId: $memberId) {
          id
        }
      }
    `;
    const ORGANIZATION_ADMIN_REMOVE = gql`
      mutation AuditOrganizationAdminRemove($id: ID!, $memberId: String!) {
        organizationAdminRemove(id: $id, memberId: $memberId) {
          id
        }
      }
    `;
    const ME_CAPABILITIES = gql`
      query AuditMeCapabilities {
        me {
          capabilities {
            name
          }
        }
      }
    `;
    // The users cache is refreshed asynchronously after an organization administrator change: wait for the analyst to see it
    const awaitOrganizationAdmin = async (isAdmin: boolean) => {
      await awaitUntilCondition(async () => {
        const { data } = await queryAsUserWithSuccess(USER_DISINFORMATION_ANALYST.client, { query: ME_CAPABILITIES, variables: {} });
        const capabilities: { name: string }[] = data?.me.capabilities ?? [];
        return capabilities.some(({ name }) => name === 'VIRTUAL_ORGANIZATION_ADMIN') === isAdmin;
      }, 500, 20, true, `Organization administrator capability not ${isAdmin ? 'granted' : 'removed'}`);
    };
    let analystId: string;

    beforeAll(async () => {
      analystId = await getUserIdByEmail(USER_DISINFORMATION_ANALYST.email);
      await queryAsAdminWithSuccess({ query: ORGANIZATION_ADMIN_ADD, variables: { id: PLATFORM_ORGANIZATION.id, memberId: analystId } });
      await awaitOrganizationAdmin(true);
    });

    afterAll(async () => {
      await queryAsAdminWithSuccess({ query: ORGANIZATION_ADMIN_REMOVE, variables: { id: PLATFORM_ORGANIZATION.id, memberId: analystId } });
      await awaitOrganizationAdmin(false);
    });

    it('should get only the log types allowed, among the types requested', async () => {
      const { data } = await queryAsUserWithSuccess(USER_DISINFORMATION_ANALYST.client, {
        query: AUDIT_QUERY,
        variables: {
          types: ['history', 'ACTIVITY', 'Report'],
          first: 50,
        },
      });
      data?.audits.edges.forEach(({ node }: { node: { entity_type: string } }) => expect(node.entity_type).toEqual('History'));
    });

    it('should not be allowed to request Activity data, whatever the types requested', async () => {
      for (const types of [['Activity'], ['activity'], ['Internal-Object']]) {
        await queryAsUserIsExpectedForbidden(USER_DISINFORMATION_ANALYST.client, {
          query: AUDIT_QUERY,
          variables: {
            types,
            first: 10,
          },
        });
      }
    });
  });
});
