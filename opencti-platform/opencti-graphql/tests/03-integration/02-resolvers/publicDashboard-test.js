import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import gql from 'graphql-tag';
import { ADMIN_USER, getUserIdByEmail, testContext, USER_EDITOR, USER_PARTICIPATE } from '../../utils/testQuery';
import { createUploadFromTestDataFile, queryAsAdmin, queryAsAdminWithError, queryAsAnonymous } from '../../utils/testQueryHelper';
import { PRIVATE_DASHBOARD_MANIFEST } from './publicDashboard-data';
import { resetCacheForEntity } from '../../../src/database/cache';
import { ENTITY_TYPE_PUBLIC_DASHBOARD } from '../../../src/modules/publicDashboard/publicDashboard-types';
import { queryAsUser, queryAsUserIsExpectedForbidden } from '../../utils/testQueryHelper';
import { fromB64, toB64 } from '../../../src/utils/base64';
import { addSavedFilter, deleteSavedFilter } from '../../../src/modules/savedFilter/savedFilter-domain';
import * as rabbitmq from '../../../src/modules/connector/connector-rabbitmq';
import { createWork, deleteWork } from '../../../src/domain/work';
import { connector as loadConnector } from '../../../src/modules/connector/connector-domain';
import { createEntity, deleteElementById } from '../../../src/database/middleware';
import { ENTITY_TYPE_EXTERNAL_REFERENCE } from '../../../src/schema/stixMetaObject';
import { externalReferenceAddRelation } from '../../../src/domain/externalReference';

const LIST_QUERY = gql`
  query publicDashboards(
    $first: Int
    $after: ID
    $orderBy: PublicDashboardsOrdering
    $orderMode: OrderingMode
    $filters: FilterGroup
    $search: String
  ) {
      publicDashboards(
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
          name
        }
      }
    }
  }
`;

const READ_QUERY = gql`
  query PublicDashboard($id: String!) {
    publicDashboard(id: $id) {
      id
      name
      uri_key
      enabled
      dashboard_id
      private_manifest
      dashboard {
        id
      }
    }
  }
`;

const READ_QUERY_PRIVATE_DASHBOARD = gql`
  query workspace($id: String!) {
    workspace(id: $id) {
      id
      type
      name
      isShared
    }
  }
`;

const READ_URI_KEY_QUERY = gql`
  query PublicDashboardByUriKey($uri_key: String!) {
    publicDashboardByUriKey(uri_key: $uri_key) {
      id
      name
      uri_key
      enabled
    }
  }
`;

const CREATE_PRIVATE_DASHBOARD_QUERY = gql`
    mutation WorkspaceAdd($input: WorkspaceAddInput!) {
        workspaceAdd(input: $input) {
            id
            name
        }
    }
`;

const CREATE_QUERY = gql`
  mutation PublicDashboardAdd($input: PublicDashboardAddInput!) {
    publicDashboardAdd(input: $input) {
      id
      name
      uri_key
    }
  }
`;

const UPDATE_QUERY = gql`
  mutation PublicDashboardEdit($id: ID!, $input: [EditInput!]!) {
    publicDashboardFieldPatch(id: $id, input: $input) {
      id
      name
      enabled
    }
  }
`;

const UPDATE_MEMBERS_QUERY = gql`
  mutation workspaceEditAuthorizedMembers(
    $id: ID!
    $input: [MemberAccessInput!]!
  ) {
    workspaceEditAuthorizedMembers(id: $id, input: $input) {
      id
      name
      authorizedMembers {
        id
        name
        entity_type
        access_right
      }
    }
  }
`;

const UPDATE_PRIVATE_DASHBOARD_QUERY = gql`
  mutation WorkspaceEdit($id: ID!, $input: [EditInput!]!) {
    workspaceFieldPatch(id: $id, input: $input) {
      id
      name
    }
  }
`;

const DELETE_QUERY = gql`
  mutation PublicDashboardDelete($id: ID!) {
    publicDashboardDelete(id: $id)
  }
`;

const DELETE_PRIVATE_DASHBOARD_QUERY = gql`
    mutation workspaceDelete($id: ID!) {
        workspaceDelete(id: $id)
    }
`;

const MARKINGS_QUERY = gql`
  query markings {
    markingDefinitions {
      edges {
        node {
          id
          definition
        }
      }
    }
  }
`;

const API_SCR_NUMBER_QUERY = gql`
    query PublicStixRelationshipsNumber(
        $startDate: DateTime
        $endDate: DateTime
        $uriKey: String!
        $widgetId : String!
    ) {
        publicStixRelationshipsNumber(
            startDate: $startDate
            endDate: $endDate
            uriKey: $uriKey
            widgetId : $widgetId
        ) {
            total
            count
        }
    }
`;

const API_SCO_BREAKDOWN_QUERY = gql`
  query PublicStixCoreObjectsTimeSeriesBreakdown(
    $startDate: DateTime
    $endDate: DateTime
    $uriKey: String!
    $widgetId : String!
  ) {
    publicStixCoreObjectsTimeSeriesBreakdown(
      startDate: $startDate
      endDate: $endDate
      uriKey: $uriKey
      widgetId : $widgetId
    ) {
      truncated
      interval
      dates
      series {
        label
        entity {
          ... on Organization {
            name
          }
        }
        total
        isOther
        values
      }
    }
  }
`;

const API_SCR_BREAKDOWN_QUERY = gql`
  query PublicStixRelationshipsTimeSeriesBreakdown(
    $startDate: DateTime
    $endDate: DateTime
    $uriKey: String!
    $widgetId : String!
  ) {
    publicStixRelationshipsTimeSeriesBreakdown(
      startDate: $startDate
      endDate: $endDate
      uriKey: $uriKey
      widgetId : $widgetId
    ) {
      truncated
      interval
      dates
      series {
        label
        total
        isOther
        values
      }
    }
  }
`;

const REPORT_ADD_QUERY = gql`
  mutation PublicDashboardTestReportAdd($input: ReportAddInput!) {
    reportAdd(input: $input) { id }
  }
`;

const REPORT_DELETE_QUERY = gql`
  mutation PublicDashboardTestReportDelete($id: ID!) {
    reportEdit(id: $id) {
      delete
    }
  }
`;

describe('PublicDashboard resolver', () => {
  let privateDashboardInternalId;
  const publicDashboardName = 'publicDashboard';

  let tlpClear;
  let tlpGreen;
  let tlpAmber;
  let tlpRed;

  beforeAll(async () => {
    // Create Private dashboard
    const privateDashboard = await queryAsAdmin({
      query: CREATE_PRIVATE_DASHBOARD_QUERY,
      variables: {
        input: {
          type: 'dashboard',
          name: 'private dashboard',
        },
      },
    });
    privateDashboardInternalId = privateDashboard.data.workspaceAdd.id;

    // Fetch markings.
    const { data } = await queryAsAdmin({ query: MARKINGS_QUERY, variables: {} });
    const markings = data.markingDefinitions.edges.map((e) => e.node);
    tlpClear = markings.find((m) => m.definition === 'TLP:CLEAR');
    tlpGreen = markings.find((m) => m.definition === 'TLP:GREEN');
    tlpAmber = markings.find((m) => m.definition === 'TLP:AMBER');
    tlpRed = markings.find((m) => m.definition === 'TLP:RED');
  });

  afterAll(async () => {
    // Delete private dashboard
    await queryAsAdmin({
      query: DELETE_PRIVATE_DASHBOARD_QUERY,
      variables: { id: privateDashboardInternalId },
    });
  });

  it('Empty dashboard should not be published', async () => {
    // Create the publicDashboard
    const PUBLICDASHBOARD_TO_CREATE = {
      input: {
        name: 'public dashboard',
        uri_key: 'public-dashboard',
        dashboard_id: privateDashboardInternalId,
        enabled: true,
      },
    };
    const emptyPublicDashboard = await queryAsAdmin({
      query: CREATE_QUERY,
      variables: PUBLICDASHBOARD_TO_CREATE,
    });

    expect(emptyPublicDashboard).not.toBeNull();
    expect(emptyPublicDashboard.errors.length).toEqual(1);
    expect(emptyPublicDashboard.errors.at(0).message).toEqual('Cannot publish an empty dashboard');
  });

  describe('Tests with manifest', () => {
    beforeAll(async () => {
      // Add manifest to Private dashboard as empty dashboard should not be published
      const manifest = toB64(PRIVATE_DASHBOARD_MANIFEST);
      await queryAsAdmin({
        query: UPDATE_PRIVATE_DASHBOARD_QUERY,
        variables: {
          id: privateDashboardInternalId,
          input: { key: 'manifest', value: manifest },
        },
      });
    });

    describe('PublicDashboard resolver standard behavior', () => {
      let publicDashboardInternalId;
      let publicDashboardUriKey;
      let userEditorId;

      it('User without EXPLORE_EXUPDATE_PUBLISH capability should not create public dashboards', async () => {
        // Create the publicDashboard
        const PUBLICDASHBOARD2_TO_CREATE = {
          input: {
            name: publicDashboardName,
            uri_key: publicDashboardName,
            dashboard_id: privateDashboardInternalId,
            enabled: true,
          },
        };
        await queryAsUserIsExpectedForbidden(USER_PARTICIPATE, {
          query: CREATE_QUERY,
          variables: PUBLICDASHBOARD2_TO_CREATE,
        });
      });

      it('User with EXPLORE_EXUPDATE_PUBLISH capability but private dashboard view access right cannot create public dashboard', async () => {
        // Add editor user in private dashboard authorizedMembers with view access right
        userEditorId = await getUserIdByEmail(USER_EDITOR.email);
        const authorizedMembersUpdate = [
          {
            id: ADMIN_USER.id,
            access_right: 'admin',
          },
          {
            id: userEditorId,
            access_right: 'view',
          },
        ];
        const authorizedMembersUpdateQuery = await queryAsAdmin({
          query: UPDATE_MEMBERS_QUERY,
          variables: { id: privateDashboardInternalId, input: authorizedMembersUpdate },
        });
        expect(authorizedMembersUpdateQuery.data.workspaceEditAuthorizedMembers.authorizedMembers.length).toEqual(2);

        // Create the publicDashboard
        const PUBLICDASHBOARD3_TO_CREATE = {
          input: {
            name: publicDashboardName,
            uri_key: publicDashboardName,
            dashboard_id: privateDashboardInternalId,
            enabled: true,
          },
        };
        const queryResult = await queryAsUser(USER_EDITOR, {
          query: CREATE_QUERY,
          variables: PUBLICDASHBOARD3_TO_CREATE,
        });
        expect(queryResult).not.toBeNull();
        expect(queryResult.errors.length).toEqual(1);
        expect(queryResult.errors.at(0).message).toEqual('You are not allowed to do this.');
      });

      it('User cannot create public dashboard with marking not in User allowed markings', async () => {
        // Add security user in private dashboard authorizedMembers with admin access right
        const authorizedMembersUpdate = [
          {
            id: ADMIN_USER.id,
            access_right: 'admin',
          },
          {
            id: userEditorId,
            access_right: 'admin',
          },
        ];

        const authorizedMembersUpdateQuery = await queryAsAdmin({
          query: UPDATE_MEMBERS_QUERY,
          variables: { id: privateDashboardInternalId, input: authorizedMembersUpdate },
        });
        expect(authorizedMembersUpdateQuery.data.workspaceEditAuthorizedMembers.authorizedMembers.length).toEqual(2);

        // Try to create public dashboard
        const PUBLIC_DASHBOARD_TO_CREATE = {
          input: {
            name: 'public dashboard ',
            uri_key: 'public-dashboard-markings-red',
            dashboard_id: privateDashboardInternalId,
            allowed_markings_ids: [tlpRed.id],
            enabled: true,
          },
        };

        const publicDashboardQuery = await queryAsUser(USER_EDITOR, {
          query: CREATE_QUERY,
          variables: PUBLIC_DASHBOARD_TO_CREATE,
        });
        expect(publicDashboardQuery).not.toBeNull();
        expect(publicDashboardQuery.errors.length).toEqual(1);
        expect(publicDashboardQuery.errors.at(0).message).toEqual('Not allowed markings');
      });

      it('User cannot create public dashboard with marking not in User shareable markings', async () => {
        // Try to create public dashboard
        const PUBLIC_DASHBOARD_TO_CREATE = {
          input: {
            name: 'public dashboard markings amber',
            uri_key: 'public-dashboard-markings-amber',
            dashboard_id: privateDashboardInternalId,
            allowed_markings_ids: [tlpAmber.id],
            enabled: true,
          },
        };

        const publicDashboardQuery = await queryAsUser(USER_EDITOR, {
          query: CREATE_QUERY,
          variables: PUBLIC_DASHBOARD_TO_CREATE,
        });
        expect(publicDashboardQuery).not.toBeNull();
        expect(publicDashboardQuery.errors.length).toEqual(1);
        expect(publicDashboardQuery.errors.at(0).message).toEqual('You are not allowed to share these markings');
      });

      it('should publicDashboard created', async () => {
        // Create the publicDashboard
        const PUBLIC_DASHBOARD_TO_CREATE = {
          input: {
            name: publicDashboardName,
            uri_key: publicDashboardName,
            dashboard_id: privateDashboardInternalId,
            enabled: true,
          },
        };
        const publicDashboard = await queryAsAdmin({
          query: CREATE_QUERY,
          variables: PUBLIC_DASHBOARD_TO_CREATE,
        });
        expect(publicDashboard.data.publicDashboardAdd).not.toBeNull();
        expect(publicDashboard.data.publicDashboardAdd.name).toEqual(publicDashboardName);
        publicDashboardInternalId = publicDashboard.data.publicDashboardAdd.id;
        publicDashboardUriKey = publicDashboard.data.publicDashboardAdd.uri_key;

        const queryResult2 = await queryAsAdmin({
          query: READ_QUERY_PRIVATE_DASHBOARD,
          variables: { id: privateDashboardInternalId },
        });
        expect(queryResult2.data.workspace.isShared).toEqual(true);
      });

      it('should publicDashboard loaded by internal id', async () => {
        const queryResult = await queryAsAdmin({
          query: READ_QUERY,
          variables: { id: publicDashboardInternalId },
        });
        expect(queryResult).not.toBeNull();
        expect(queryResult.data.publicDashboard).not.toBeNull();
        expect(queryResult.data.publicDashboard.id).toEqual(publicDashboardInternalId);
        expect(queryResult.data.publicDashboard.dashboard_id).toEqual(queryResult.data.publicDashboard.dashboard.id);
      });

      it('should fetch publicDashboard by uri key', async () => {
        const queryResult = await queryAsAdmin({
          query: READ_URI_KEY_QUERY,
          variables: { uri_key: publicDashboardUriKey },
        });
        expect(queryResult).not.toBeNull();
        expect(queryResult.data.publicDashboardByUriKey).not.toBeNull();
        expect(queryResult.data.publicDashboardByUriKey.id).toEqual(publicDashboardInternalId);
        expect(queryResult.data.publicDashboardByUriKey.uri_key).toEqual(publicDashboardUriKey);
      });

      it('should follow the lifecycle of the public dashboard for anonymous callers of its uri key', async () => {
        const READ_ANONYMOUS_QUERY = gql`
          query PublicDashboardByUriKey($uri_key: String!) {
            publicDashboardByUriKey(uri_key: $uri_key) {
              id
              name
              description
              enabled
              public_manifest
            }
          }
        `;
        const readAnonymously = async () => {
          const result = await queryAsAnonymous({ query: READ_ANONYMOUS_QUERY, variables: { uri_key: publicDashboardUriKey } });
          expect(result.errors).toBeUndefined();
          return result.data.publicDashboardByUriKey;
        };
        const setEnabled = async (value) => {
          await queryAsAdmin({
            query: UPDATE_QUERY,
            variables: { id: publicDashboardInternalId, input: { key: 'enabled', value } },
          });
          resetCacheForEntity(ENTITY_TYPE_PUBLIC_DASHBOARD);
        };
        // enabled
        const enabledResult = await readAnonymously();
        expect(enabledResult.id).toEqual(publicDashboardInternalId);
        expect(enabledResult.public_manifest).not.toBeNull();
        // disabled: same answer as an unknown key
        await setEnabled(false);
        expect(await readAnonymously()).toBeNull();
        const unknownResult = await queryAsAnonymous({ query: READ_ANONYMOUS_QUERY, variables: { uri_key: 'unknown-uri-key' } });
        expect(unknownResult.data.publicDashboardByUriKey).toBeNull();
        // re-enabled
        await setEnabled(true);
        expect((await readAnonymously()).id).toEqual(publicDashboardInternalId);
      });

      it('should resolve the public dashboard fields according to the access of the caller', async () => {
        const READ_ALL_FIELDS_QUERY = gql`
          query PublicDashboardByUriKeyAllFields($uri_key: String!) {
            publicDashboardByUriKey(uri_key: $uri_key) {
              id
              name
              public_manifest
              private_manifest
              allowed_markings_ids
              owner { id }
              user_id
              dashboard_id
              dashboard { id name }
              created_at
            }
          }
        `;
        const variables = { uri_key: publicDashboardUriKey };
        // Admin and USER_EDITOR are authorized members of the workspace (see above)
        for (const reader of [queryAsAdmin, (request) => queryAsUser(USER_EDITOR, request)]) {
          const member = await reader({ query: READ_ALL_FIELDS_QUERY, variables });
          expect(member.errors).toBeUndefined();
          expect(member.data.publicDashboardByUriKey.private_manifest).not.toBeNull();
          expect(member.data.publicDashboardByUriKey.dashboard_id).toEqual(privateDashboardInternalId);
          expect(member.data.publicDashboardByUriKey.dashboard.id).toEqual(privateDashboardInternalId);
          expect(member.data.publicDashboardByUriKey.owner).not.toBeNull();
        }
        // A user without access to the workspace
        const otherUser = await queryAsUser(USER_PARTICIPATE, { query: READ_ALL_FIELDS_QUERY, variables });
        expect(otherUser.data.publicDashboardByUriKey).toBeNull();
        const OPTIONAL_FIELDS_QUERY = gql`
          query PublicDashboardByUriKeyOptional($uri_key: String!) {
            publicDashboardByUriKey(uri_key: $uri_key) {
              id
              name
              public_manifest
              private_manifest
              allowed_markings_ids
              owner { id }
              created_at
            }
          }
        `;
        const otherUserOptional = await queryAsUser(USER_PARTICIPATE, { query: OPTIONAL_FIELDS_QUERY, variables });
        expect(otherUserOptional.errors).toBeUndefined();
        const result = otherUserOptional.data.publicDashboardByUriKey;
        expect(result.name).toEqual(publicDashboardName);
        expect(result.public_manifest).not.toBeNull();
        expect(result.private_manifest).toBeNull();
        expect(result.allowed_markings_ids).toBeNull();
        expect(result.owner).toBeNull();
        expect(result.created_at).toBeNull();
        // Anonymous callers keep reading the public fields only
        const anonymous = await queryAsAnonymous({ query: OPTIONAL_FIELDS_QUERY, variables });
        expect(anonymous.data.publicDashboardByUriKey?.private_manifest ?? null).toBeNull();
      });

      it('should resolve the fields of the public dashboard in a request that includes public widgets', async () => {
        const REQUEST_WITH_WIDGET_QUERY = gql`
          query PublicDashboardWithWidget($uri_key: String!, $widgetId: String!) {
            widget: publicStixCoreObjectsNumber(uriKey: $uri_key, widgetId: $widgetId) {
              total
            }
            publicDashboardByUriKey(uri_key: $uri_key) {
              name
              public_manifest
              private_manifest
              owner { id }
              created_at
            }
          }
        `;
        const variables = { uri_key: publicDashboardUriKey, widgetId: 'ebb25410-7048-4de7-9288-704e962215f6' };
        const callers = [
          (request) => queryAsUser(USER_PARTICIPATE, request),
          (request) => queryAsAnonymous(request),
        ];
        for (const call of callers) {
          // Repeated: the widget and the fields of the dashboard are resolved concurrently
          for (let i = 0; i < 5; i += 1) {
            const result = await call({ query: REQUEST_WITH_WIDGET_QUERY, variables });
            expect(result.data.widget).not.toBeNull();
            const dashboard = result.data.publicDashboardByUriKey;
            expect(dashboard.public_manifest).not.toBeNull();
            expect(dashboard.private_manifest).toBeNull();
            expect(dashboard.owner).toBeNull();
            expect(dashboard.created_at).toBeNull();
          }
        }
      });

      it('should list publicDashboards', async () => {
        const queryResult = await queryAsAdmin({
          query: LIST_QUERY,
          variables: { first: 10 },
        });
        expect(queryResult.data.publicDashboards.edges.length).toEqual(1);
      });

      it('should not update publicDashboard if invalidInput key', async () => {
        const updatedDescription = 'updated Description';
        const queryResult = await queryAsAdmin({
          query: UPDATE_QUERY,
          variables: {
            id: publicDashboardInternalId,
            input: { key: 'description', value: updatedDescription },
          },
        });
        expect(queryResult).not.toBeNull();
        expect(queryResult.errors.length).toEqual(1);
        expect(queryResult.errors.at(0).message).toEqual('You cannot update incompatible attribute');
      });

      it('should not update publicDashboard if not allowed', async () => {
        const updatedName = `${publicDashboardName} - updated`;
        const queryResult = await queryAsUser(USER_PARTICIPATE, {
          query: UPDATE_QUERY,
          variables: {
            id: publicDashboardInternalId,
            input: { key: 'name', value: updatedName },
          },
        });
        expect(queryResult).not.toBeNull();
        expect(queryResult.errors.length).toEqual(1);
        expect(queryResult.errors.at(0).message).toEqual('You are not allowed to do this.');
      });

      it('should not update publicDashboard if not allowed', async () => {
        const updatedName = `${publicDashboardName} - updated`;
        const queryResult = await queryAsUser(USER_PARTICIPATE, {
          query: UPDATE_QUERY,
          variables: {
            id: publicDashboardInternalId,
            input: { key: 'name', value: updatedName },
          },
        });
        expect(queryResult).not.toBeNull();
        expect(queryResult.errors.length).toEqual(1);
        expect(queryResult.errors.at(0).message).toEqual('You are not allowed to do this.');
      });

      it('should update publicDashboard', async () => {
        const updatedName = `${publicDashboardName} - updated`;
        const queryResult = await queryAsAdmin({
          query: UPDATE_QUERY,
          variables: {
            id: publicDashboardInternalId,
            input: { key: 'name', value: updatedName },
          },
        });
        expect(queryResult.data.publicDashboardFieldPatch.name).toEqual(updatedName);
      });

      it('should disabled/enabled publicDashboard', async () => {
        // Disabled public dashboard
        const disabledQueryResult = await queryAsAdmin({
          query: UPDATE_QUERY,
          variables: {
            id: publicDashboardInternalId,
            input: { key: 'enabled', value: false },
          },
        });
        expect(disabledQueryResult.data.publicDashboardFieldPatch.enabled).toEqual(false);

        // Enabled public dashboard
        const enabledQueryResult = await queryAsAdmin({
          query: UPDATE_QUERY,
          variables: {
            id: publicDashboardInternalId,
            input: { key: 'enabled', value: true },
          },
        });
        expect(enabledQueryResult.data.publicDashboardFieldPatch.enabled).toEqual(true);
      });

      describe('Tests widgets API', () => {
        let vadorId;
        let magnetoId;
        let octopusId;
        let franceId;
        let belgiqueId;

        afterAll(async () => {
          // region Delete areas.
          const DELETE_AREA = gql`
            mutation administrativeAreaDelete($id: ID!) {
              administrativeAreaDelete(id: $id)
            }
          `;
          await queryAsAdmin({
            query: DELETE_AREA,
            variables: { id: franceId },
          });
          await queryAsAdmin({
            query: DELETE_AREA,
            variables: { id: belgiqueId },
          });
          // endregion

          // region Delete malwares.
          const DELETE_MALWARE = gql`
            mutation malwareDelete($id: ID!) {
              malwareEdit(id: $id) {
                delete
              }
            }
          `;
          await queryAsAdmin({
            query: DELETE_MALWARE,
            variables: { id: vadorId },
          });
          await queryAsAdmin({
            query: DELETE_MALWARE,
            variables: { id: magnetoId },
          });
          await queryAsAdmin({
            query: DELETE_MALWARE,
            variables: { id: octopusId },
          });
          // endregion
        });

        beforeAll(async () => {
          // region Create some areas.
          const CREATE_AREA = gql`
            mutation AdministrativeAreaAdd($input: AdministrativeAreaAddInput!) {
              administrativeAreaAdd(input: $input) { id }
            }
          `;
          const france = await queryAsUser(USER_EDITOR, {
            query: CREATE_AREA,
            variables: { input: { name: 'france', description: 'widget tests' } },
          });
          franceId = france.data.administrativeAreaAdd.id;
          const belgique = await queryAsUser(USER_EDITOR, {
            query: CREATE_AREA,
            variables: { input: { name: 'belgique', description: 'widget tests' } },
          });
          belgiqueId = belgique.data.administrativeAreaAdd.id;
          // endregion

          // region Create some malwares.
          const CREATE_MALWARES = gql`
            mutation MalwareAdd($input: MalwareAddInput!) {
              malwareAdd(input: $input) { id }
            }
          `;
          const vador = await queryAsUser(USER_EDITOR, {
            query: CREATE_MALWARES,
            variables: { input: { name: 'vador', malware_types: ['ddos'], description: 'widget tests' } },
          });
          vadorId = vador.data.malwareAdd.id;
          const magneto = await queryAsUser(USER_EDITOR, {
            query: CREATE_MALWARES,
            variables: { input: { name: 'magneto', malware_types: ['backdoor'], description: 'widget tests' } },
          });
          magnetoId = magneto.data.malwareAdd.id;
          const octopus = await queryAsUser(USER_EDITOR, {
            query: CREATE_MALWARES,
            variables: { input: { name: 'octopus', malware_types: ['rootkit'], description: 'widget tests' } },
          });
          octopusId = octopus.data.malwareAdd.id;
          // endregion

          // region Create targets relationships between areas and malwares
          const ADD_TARGETS_REL = gql`
            mutation StixCoreRelationshipAdd($input: StixCoreRelationshipAddInput!) {
              stixCoreRelationshipAdd(input: $input) { id }
            }
          `;
          await queryAsUser(USER_EDITOR, {
            query: ADD_TARGETS_REL,
            variables: {
              input: {
                relationship_type: 'targets',
                fromId: vadorId,
                toId: franceId,
              },
            },
          });
          await queryAsUser(USER_EDITOR, {
            query: ADD_TARGETS_REL,
            variables: {
              input: {
                relationship_type: 'targets',
                fromId: magnetoId,
                toId: franceId,
              },
            },
          });
          await queryAsUser(USER_EDITOR, {
            query: ADD_TARGETS_REL,
            variables: {
              input: {
                relationship_type: 'targets',
                fromId: magnetoId,
                toId: belgiqueId,
              },
            },
          });
          await queryAsUser(USER_EDITOR, {
            query: ADD_TARGETS_REL,
            variables: {
              input: {
                relationship_type: 'targets',
                fromId: octopusId,
                toId: belgiqueId,
              },
            },
          });
          // endregion
        });

        it('should not return data if disabled publicDashboard', async () => {
          // Disabled public dashboard
          const disabledQueryResult = await queryAsAdmin({
            query: UPDATE_QUERY,
            variables: {
              id: publicDashboardInternalId,
              input: { key: 'enabled', value: false },
            },
          });
          resetCacheForEntity(ENTITY_TYPE_PUBLIC_DASHBOARD);
          expect(disabledQueryResult.data.publicDashboardFieldPatch.enabled).toEqual(false);

          const API_SCO_NUMBER_QUERY = gql`
            query PublicStixCoreObjectsNumber(
              $startDate: DateTime
              $endDate: DateTime
              $uriKey: String!
              $widgetId : String!
            ) {
              publicStixCoreObjectsNumber(
                startDate: $startDate
                endDate: $endDate
                uriKey: $uriKey
                widgetId : $widgetId
              ) {
                total
                count
              }
            }
          `;
          const { data } = await queryAsAdmin({
            query: API_SCO_NUMBER_QUERY,
            variables: {
              uriKey: publicDashboardUriKey,
              widgetId: 'ebb25410-7048-4de7-9288-704e962215f6',
            },
          });
          expect(data.publicStixCoreObjectsNumber).toBeNull();

          // Enabled public dashboard
          const enabledQueryResult = await queryAsAdmin({
            query: UPDATE_QUERY,
            variables: {
              id: publicDashboardInternalId,
              input: { key: 'enabled', value: true },
            },
          });
          resetCacheForEntity(ENTITY_TYPE_PUBLIC_DASHBOARD);
          expect(enabledQueryResult.data.publicDashboardFieldPatch.enabled).toEqual(true);
        });

        it('should return the data for API: SCO Number', async () => {
          const API_SCO_NUMBER_QUERY = gql`
            query PublicStixCoreObjectsNumber(
              $startDate: DateTime
              $endDate: DateTime
              $uriKey: String!
              $widgetId : String!
            ) {
              publicStixCoreObjectsNumber(
                startDate: $startDate
                endDate: $endDate
                uriKey: $uriKey
                widgetId : $widgetId
              ) {
                total
                count
              }
            }
          `;
          resetCacheForEntity(ENTITY_TYPE_PUBLIC_DASHBOARD);

          const { data } = await queryAsAdmin({
            query: API_SCO_NUMBER_QUERY,
            variables: {
              uriKey: publicDashboardUriKey,
              widgetId: 'ebb25410-7048-4de7-9288-704e962215f6',
            },
          });
          const { publicStixCoreObjectsNumber } = data;
          expect(publicStixCoreObjectsNumber.total).toEqual(3);
          expect(publicStixCoreObjectsNumber.count).toEqual(0);
        });

        it('should return the data for API: SCR Number', async () => {
          const { data } = await queryAsAdmin({
            query: API_SCR_NUMBER_QUERY,
            variables: {
              uriKey: publicDashboardUriKey,
              widgetId: 'ecb25410-7048-4de7-9288-704e962215f6',
            },
          });
          const { publicStixRelationshipsNumber } = data;
          expect(publicStixRelationshipsNumber.total).toEqual(4);
          expect(publicStixRelationshipsNumber.count).toEqual(0);
        });

        it('should return the data for API: SCO Time series', async () => {
          const API_SCO_LIST_QUERY = gql`
            query PublicStixCoreObjectsMultiTimeSeries(
              $startDate: DateTime
              $endDate: DateTime
              $uriKey: String!
              $widgetId : String!
            ) {
              publicStixCoreObjectsMultiTimeSeries(
                startDate: $startDate
                endDate: $endDate
                uriKey: $uriKey
                widgetId : $widgetId
              ) {
                data {
                  date
                  value
                }
              }
            }
          `;
          const { data } = await queryAsAdmin({
            query: API_SCO_LIST_QUERY,
            variables: {
              uriKey: publicDashboardUriKey,
              widgetId: '0a471055-7426-4840-9501-33770b845f92',
            },
          });
          const { publicStixCoreObjectsMultiTimeSeries } = data;
          const areasData = publicStixCoreObjectsMultiTimeSeries[0].data;
          const malwaressData = publicStixCoreObjectsMultiTimeSeries[1].data;
          expect(areasData.length).toEqual(1);
          expect(areasData[0].value).toEqual(2);
          expect(malwaressData.length).toEqual(1);
          expect(malwaressData[0].value).toEqual(3);
        });

        describe('SCO Time series breakdown', () => {
          const yesterday = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();

          it('should return the data for API: SCO Time series breakdown', async () => {
            // Computed right before the query, not when the file is collected: the server ends the period
            // at its own "now", and both must fall on consecutive UTC days for the 2 buckets asserted below
            const startDate = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
            const { data, errors } = await queryAsAdmin({
              query: API_SCO_BREAKDOWN_QUERY,
              variables: {
                uriKey: publicDashboardUriKey,
                widgetId: 'd7a1c3e2-5b64-4f0e-8a39-2c1f6e9b7a10',
                startDate,
              },
            });
            expect(errors).toBeUndefined();
            const { publicStixCoreObjectsTimeSeriesBreakdown } = data;
            expect(publicStixCoreObjectsTimeSeriesBreakdown.truncated).toEqual(false);
            const { series } = publicStixCoreObjectsTimeSeriesBreakdown;
            expect(series.map((serie) => serie.label).sort()).toEqual(['Administrative-Area', 'Malware']);
            expect(series.every((serie) => serie.isOther === false)).toEqual(true);
            // Without end date, the period ends now: yesterday and today, at the interval of the widget
            expect(publicStixCoreObjectsTimeSeriesBreakdown.interval).toEqual('day');
            expect(publicStixCoreObjectsTimeSeriesBreakdown.dates).toHaveLength(2);
            expect(series.every((serie) => serie.values.length === 2)).toEqual(true);
            const total = (label) => series.find((serie) => serie.label === label).values.reduce((sum, value) => sum + value, 0);
            expect(total('Administrative-Area')).toEqual(2);
            expect(total('Malware')).toEqual(3);
          });

          it('should count a long period in coarser intervals, keeping the whole period', async () => {
            // 30 years of days for 5 series would be about 55,000 points: they come back as about 360 months
            const startDate = new Date(Date.UTC(new Date().getUTCFullYear() - 30, 0, 1)).toISOString();
            const { data, errors } = await queryAsAdmin({
              query: API_SCO_BREAKDOWN_QUERY,
              variables: { uriKey: publicDashboardUriKey, widgetId: 'd7a1c3e2-5b64-4f0e-8a39-2c1f6e9b7a10', startDate },
            });
            expect(errors).toBeUndefined();
            const breakdown = data.publicStixCoreObjectsTimeSeriesBreakdown;
            expect(breakdown.interval).toEqual('month');
            // The first month is the one of the start date: the period is not cut
            const monthMs = 31 * 24 * 60 * 60 * 1000;
            expect(Math.abs(new Date(breakdown.dates[0]).getTime() - new Date(startDate).getTime())).toBeLessThan(monthMs);
            expect(breakdown.dates.length).toBeGreaterThan(360);
            const total = (label) => breakdown.series.find((serie) => serie.label === label).values.reduce((sum, value) => sum + value, 0);
            expect(total('Administrative-Area')).toEqual(2);
            expect(total('Malware')).toEqual(3);
          });

          it('should refuse the breakdown of a widget without breakdown', async () => {
            const { data } = await queryAsAdminWithError(
              {
                query: API_SCO_BREAKDOWN_QUERY,
                variables: {
                  uriKey: publicDashboardUriKey,
                  widgetId: '0a471055-7426-4840-9501-33770b845f92',
                  startDate: yesterday,
                },
              },
              'This widget has no breakdown',
              'BAD_USER_INPUT_ERROR',
            );
            expect(data.publicStixCoreObjectsTimeSeriesBreakdown).toBeNull();
          });

          it('should refuse the breakdown of a relationships widget through the query of the entities', async () => {
            const { data } = await queryAsAdminWithError(
              {
                query: API_SCO_BREAKDOWN_QUERY,
                variables: { uriKey: publicDashboardUriKey, widgetId: 'e4b9f2a6-1c3d-4e8f-9a07-6b5c2d1e0f38', startDate: yesterday },
              },
              'This widget is broken down on another perspective',
              'FUNCTIONAL_ERROR',
            );
            expect(data.publicStixCoreObjectsTimeSeriesBreakdown).toBeNull();
          });

          it('should refuse the breakdown without start date', async () => {
            await queryAsAdminWithError(
              {
                query: API_SCO_BREAKDOWN_QUERY,
                variables: {
                  uriKey: publicDashboardUriKey,
                  widgetId: 'd7a1c3e2-5b64-4f0e-8a39-2c1f6e9b7a10',
                },
              },
              'A start date is required for a time series breakdown',
              'FUNCTIONAL_ERROR',
            );
          });
        });

        it('should return the data for API: SCR Time series', async () => {
          const API_SCR_LIST_QUERY = gql`
            query PublicStixRelationshipsMultiTimeSeries(
              $startDate: DateTime
              $endDate: DateTime
              $uriKey: String!
              $widgetId : String!
            ) {
              publicStixRelationshipsMultiTimeSeries(
                startDate: $startDate
                endDate: $endDate
                uriKey: $uriKey
                widgetId : $widgetId
              ) {
                data {
                  date
                  value
                }
              }
            }
          `;
          const { data } = await queryAsAdmin({
            query: API_SCR_LIST_QUERY,
            variables: {
              uriKey: publicDashboardUriKey,
              widgetId: '9e6afa7e-0db7-424c-8951-16b867245583',
            },
          });
          const { publicStixRelationshipsMultiTimeSeries } = data;
          const attacksData = publicStixRelationshipsMultiTimeSeries[0].data;
          expect(attacksData.length).toEqual(1);
          expect(attacksData[0].value).toEqual(4); // same result as for '6dbb6564-3e4a-4a28-85b1-e2ac479e38e7' widget
        });

        describe('SCR Time series breakdown', () => {
          const yesterday = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();

          it('should return the data for API: SCR Time series breakdown', async () => {
            // Computed right before the query, for the same reason as the SCO Time series breakdown
            const startDate = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
            const { data, errors } = await queryAsAdmin({
              query: API_SCR_BREAKDOWN_QUERY,
              variables: {
                uriKey: publicDashboardUriKey,
                widgetId: 'e4b9f2a6-1c3d-4e8f-9a07-6b5c2d1e0f38',
                startDate,
              },
            });
            expect(errors).toBeUndefined();
            const { publicStixRelationshipsTimeSeriesBreakdown } = data;
            expect(publicStixRelationshipsTimeSeriesBreakdown.truncated).toEqual(false);
            const { series } = publicStixRelationshipsTimeSeriesBreakdown;
            // The 4 targets of the malwares of the dynamic source, all of them on areas, and the Other serie of the widget
            expect(series.map((serie) => [serie.label, serie.total, serie.isOther])).toEqual([['Administrative-Area', 4, false], ['Other', 0, true]]);
            // Without end date, the period ends now: yesterday and today
            expect(publicStixRelationshipsTimeSeriesBreakdown.dates).toHaveLength(2);
            expect(series.every((serie) => serie.values.length === 2)).toEqual(true);
            expect(series[0].values.reduce((sum, value) => sum + value, 0)).toEqual(4); // same total as the 'Evolution of attacks' widget
          });

          it('should only break down the relationships the widgets display, without relationship type filter', async () => {
            const startDate = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
            const { data, errors } = await queryAsAdmin({
              query: API_SCR_BREAKDOWN_QUERY,
              variables: {
                uriKey: publicDashboardUriKey,
                widgetId: '2f27537c-a5ae-45de-b8d4-1e85e325a71c',
                startDate,
              },
            });
            expect(errors).toBeUndefined();
            const { truncated, series } = data.publicStixRelationshipsTimeSeriesBreakdown;
            // The dataset of the 'Evolution of attacks without filters' widget, whose 7 relationships include references
            // of their sources: only the 4 targets are displayed by the widgets, no reference gets a serie
            expect(truncated).toEqual(false);
            expect(series.map((serie) => [serie.label, serie.total])).toEqual([['targets', 4]]);
          });

          it('should refuse the breakdown of a relationships widget without breakdown', async () => {
            const { data } = await queryAsAdminWithError(
              {
                query: API_SCR_BREAKDOWN_QUERY,
                variables: {
                  uriKey: publicDashboardUriKey,
                  widgetId: '9e6afa7e-0db7-424c-8951-16b867245583',
                  startDate: yesterday,
                },
              },
              'This widget has no breakdown',
              'BAD_USER_INPUT_ERROR',
            );
            expect(data.publicStixRelationshipsTimeSeriesBreakdown).toBeNull();
          });

          it('should refuse the relationships breakdown without start date', async () => {
            await queryAsAdminWithError(
              {
                query: API_SCR_BREAKDOWN_QUERY,
                variables: {
                  uriKey: publicDashboardUriKey,
                  widgetId: 'e4b9f2a6-1c3d-4e8f-9a07-6b5c2d1e0f38',
                },
              },
              'A start date is required for a time series breakdown',
              'FUNCTIONAL_ERROR',
            );
          });
        });

        it('should return the data for API: SCR Time series when filters are undefined', async () => {
          const API_SCR_LIST_QUERY = gql`
            query PublicStixRelationshipsMultiTimeSeries(
              $startDate: DateTime
              $endDate: DateTime
              $uriKey: String!
              $widgetId : String!
            ) {
              publicStixRelationshipsMultiTimeSeries(
                startDate: $startDate
                endDate: $endDate
                uriKey: $uriKey
                widgetId : $widgetId
              ) {
                data {
                  date
                  value
                }
              }
            }
          `;
          const { data } = await queryAsAdmin({
            query: API_SCR_LIST_QUERY,
            variables: {
              uriKey: publicDashboardUriKey,
              widgetId: 'f05b4f8f-9386-4890-9f9c-a6bd5b0913eb',
            },
          });
          const { publicStixRelationshipsMultiTimeSeries } = data;
          const attacksData = publicStixRelationshipsMultiTimeSeries[0].data;
          expect(attacksData.length).toEqual(1);
          expect(attacksData[0].value).toEqual(7);
        });

        it('should return the data for API: SCO Distribution', async () => {
          const API_SCO_DONUT_QUERY = gql`
            query PublicStixCoreObjectsDistribution(
              $startDate: DateTime
              $endDate: DateTime
              $uriKey: String!
              $widgetId : String!
            ) {
              publicStixCoreObjectsDistribution(
                startDate: $startDate
                endDate: $endDate
                uriKey: $uriKey
                widgetId : $widgetId
              ) {
                label
                entity {
                  __typename
                }
                value
              }
            }
          `;
          const { data } = await queryAsAdmin({
            query: API_SCO_DONUT_QUERY,
            variables: {
              uriKey: publicDashboardUriKey,
              widgetId: '9865bec0-d8b1-4592-b14e-0e81e1645f59',
            },
          });
          const { publicStixCoreObjectsDistribution } = data;
          expect(publicStixCoreObjectsDistribution[0].label).toEqual('Administrative-Area');
          expect(publicStixCoreObjectsDistribution[0].value).toEqual(2);

          const { data: dataMalwares } = await queryAsAdmin({
            query: API_SCO_DONUT_QUERY,
            variables: {
              uriKey: publicDashboardUriKey,
              widgetId: '1865bec0-d8b1-4592-b14e-0e81e1645f59',
            },
          });
          const malwaresDistribution = dataMalwares.publicStixCoreObjectsDistribution;
          expect(malwaresDistribution.length).toEqual(3);
          const backdoor = malwaresDistribution.find((m) => m.label === 'Backdoor');
          const ddos = malwaresDistribution.find((m) => m.label === 'Ddos');
          const rootkit = malwaresDistribution.find((m) => m.label === 'Rootkit');
          expect(backdoor).toBeDefined();
          expect(ddos).toBeDefined();
          expect(rootkit).toBeDefined();
          expect(backdoor.value).toEqual(1);
          expect(ddos.value).toEqual(1);
          expect(rootkit.value).toEqual(1);
        });

        it('should return the data for API: SCR Distribution', async () => {
          const API_SCR_DONUT_QUERY = gql`
            query PublicStixRelationshipsDistribution(
              $startDate: DateTime
              $endDate: DateTime
              $uriKey: String!
              $widgetId : String!
            ) {
              publicStixRelationshipsDistribution(
                startDate: $startDate
                endDate: $endDate
                uriKey: $uriKey
                widgetId : $widgetId
              ) {
                label
                entity {
                  __typename
                  ... on AdministrativeArea {
                    name
                  }
                }
                value
              }
            }
          `;
          const { data } = await queryAsAdmin({
            query: API_SCR_DONUT_QUERY,
            variables: {
              uriKey: publicDashboardUriKey,
              widgetId: '2b3c637b-bf25-46ca-8b28-b891d349cc31',
            },
          });
          const { publicStixRelationshipsDistribution } = data;
          const france = publicStixRelationshipsDistribution.find((d) => d.entity.name === 'france');
          const belgique = publicStixRelationshipsDistribution.find((d) => d.entity.name === 'belgique');
          expect(france).toBeDefined();
          expect(belgique).toBeDefined();
          expect(france.value).toEqual(2);
          expect(belgique.value).toEqual(2);
        });

        it('should return the data for API: SCO List', async () => {
          const API_SCO_LIST_QUERY = gql`
            query PublicStixCoreObjects(
              $startDate: DateTime
              $endDate: DateTime
              $uriKey: String!
              $widgetId : String!
            ) {
              publicStixCoreObjects(
                startDate: $startDate
                endDate: $endDate
                uriKey: $uriKey
                widgetId : $widgetId
              ) {
                edges {
                  node {
                    entity_type
                    ... on AdministrativeArea {
                      name
                    }
                  }
                }
                pageInfo {
                  globalCount
                }
              }
            }
          `;
          const { data } = await queryAsAdmin({
            query: API_SCO_LIST_QUERY,
            variables: {
              uriKey: publicDashboardUriKey,
              widgetId: 'bec879df-4da2-46c0-994a-e795c1b3a649',
            },
          });
          const { publicStixCoreObjects } = data;
          const entityTypes = new Set(publicStixCoreObjects.edges.map((e) => e.node.entity_type));
          expect(entityTypes.size).toEqual(1);
          expect(entityTypes.has('Administrative-Area')).toEqual(true);
          expect(publicStixCoreObjects.pageInfo.globalCount).toEqual(2);
          const france = publicStixCoreObjects.edges.find((e) => e.node.name === 'france');
          const belgique = publicStixCoreObjects.edges.find((e) => e.node.name === 'belgique');
          expect(france).toBeDefined();
          expect(belgique).toBeDefined();
        });

        it('should not expose enrichment connectors, files and jobs through API: SCO List', async () => {
          const enrichmentConnectorId = '5d3c8a4e-3b1f-4f63-9c1e-2a7f0d6b8e41';
          const pushToConnector = vi.spyOn(rabbitmq, 'pushToConnector').mockResolvedValue(true);
          let fileId;
          let workId;
          let externalReferenceId;
          let importWorkId;
          await queryAsAdmin({
            query: gql`
              mutation RegisterConnector($input: RegisterConnectorInput) {
                registerConnector(input: $input) { id }
              }
            `,
            variables: { input: { id: enrichmentConnectorId, name: 'Public dashboard enrichment', type: 'INTERNAL_ENRICHMENT', scope: 'Administrative-Area', auto: false, only_contextual: false } },
          });
          try {
            const upload = await createUploadFromTestDataFile('file-storage-helper-test.txt', 'public-dashboard-import.txt', 'text/plain');
            const { data: importData } = await queryAsAdmin({
              query: gql`
                mutation AreaImportPush($id: ID!, $file: Upload!) {
                  stixCoreObjectEdit(id: $id) { importPush(file: $file, noTriggerImport: true) { id } }
                }
              `,
              variables: { id: franceId, file: upload },
            });
            fileId = importData.stixCoreObjectEdit.importPush.id;
            const { data: enrichmentData } = await queryAsAdmin({
              query: gql`
                mutation AreaAskEnrichment($id: ID!, $connectorId: ID!) {
                  stixCoreObjectEdit(id: $id) { askEnrichment(connectorId: $connectorId) { id } }
                }
              `,
              variables: { id: franceId, connectorId: enrichmentConnectorId },
            });
            workId = enrichmentData.stixCoreObjectEdit.askEnrichment.id;
            const externalReference = await createEntity(
              testContext,
              ADMIN_USER,
              { source_name: 'public-dashboard-import.txt', url: `/storage/get/${fileId}`, fileId },
              ENTITY_TYPE_EXTERNAL_REFERENCE,
            );
            externalReferenceId = externalReference.id;
            await externalReferenceAddRelation(testContext, ADMIN_USER, externalReferenceId, { fromId: franceId, relationship_type: 'external-reference' });
            const enrichmentConnector = await loadConnector(testContext, ADMIN_USER, enrichmentConnectorId);
            const importWork = await createWork(testContext, ADMIN_USER, enrichmentConnector, 'Public dashboard import', fileId);
            importWorkId = importWork.id;

            const { data: privateData } = await queryAsAdmin({
              query: gql`
                query AreaConnectorsFilesAndJobs($id: String!) {
                  administrativeArea(id: $id) {
                    connectors { id }
                    importFiles { edges { node { id } } }
                    jobs { id connector { id } }
                    externalReferences { edges { node { id importFiles { edges { node { id works { id connector { id } } } } } } } }
                  }
                }
              `,
              variables: { id: franceId },
            });
            expect(privateData.administrativeArea.connectors.map((c) => c.id)).toContain(enrichmentConnectorId);
            expect(privateData.administrativeArea.importFiles.edges.map((e) => e.node.id)).toContain(fileId);
            expect(privateData.administrativeArea.jobs.map((j) => j.id)).toContain(workId);
            const privateReference = privateData.administrativeArea.externalReferences.edges.find((e) => e.node.id === externalReferenceId);
            const privateReferenceFile = privateReference.node.importFiles.edges.find((e) => e.node.id === fileId);
            const privateImportWork = privateReferenceFile.node.works.find((w) => w.id === importWorkId);
            expect(privateImportWork.connector.id).toEqual(enrichmentConnectorId);

            const { data } = await queryAsAdmin({
              query: gql`
                query PublicStixCoreObjectsConnectorsFilesAndJobs($uriKey: String!, $widgetId: String!) {
                  publicStixCoreObjects(uriKey: $uriKey, widgetId: $widgetId) {
                    edges {
                      node {
                        id
                        ... on StixCoreObject {
                          connectors { id }
                          importFiles { edges { node { id } } }
                          pendingFiles { edges { node { id } } }
                          exportFiles { edges { node { id } } }
                          jobs {
                            id
                            connector {
                              id
                              connector_state
                              manager_contract_configuration { key value }
                              manager_connector_logs
                            }
                          }
                          externalReferences {
                            edges {
                              node {
                                id
                                importFiles {
                                  edges {
                                    node {
                                      id
                                      works {
                                        id
                                        connector {
                                          id
                                          connector_state
                                          manager_contract_configuration { key value }
                                          manager_connector_logs
                                        }
                                      }
                                    }
                                  }
                                }
                              }
                            }
                          }
                        }
                      }
                    }
                  }
                }
              `,
              variables: { uriKey: publicDashboardUriKey, widgetId: 'bec879df-4da2-46c0-994a-e795c1b3a649' },
            });
            expect(data.publicStixCoreObjects.edges.map((e) => e.node.id)).toContain(franceId);
            data.publicStixCoreObjects.edges.forEach(({ node }) => {
              expect(node.connectors).toEqual([]);
              expect(node.importFiles.edges).toEqual([]);
              expect(node.pendingFiles.edges).toEqual([]);
              expect(node.exportFiles.edges).toEqual([]);
              expect(node.jobs).toEqual([]);
            });
            const publicFrance = data.publicStixCoreObjects.edges.find((e) => e.node.id === franceId);
            const publicReference = publicFrance.node.externalReferences.edges.find((e) => e.node.id === externalReferenceId);
            expect(publicReference.node.importFiles.edges).toEqual([]);
          } finally {
            pushToConnector.mockRestore();
            if (workId) {
              await deleteWork(testContext, ADMIN_USER, workId);
            }
            if (importWorkId) {
              await deleteWork(testContext, ADMIN_USER, importWorkId);
            }
            if (externalReferenceId) {
              await deleteElementById(testContext, ADMIN_USER, externalReferenceId, ENTITY_TYPE_EXTERNAL_REFERENCE);
            }
            if (fileId) {
              await queryAsAdmin({
                query: gql`mutation AreaImportDelete($fileName: String) { deleteImport(fileName: $fileName) }`,
                variables: { fileName: fileId },
              });
            }
            await queryAsAdmin({
              query: gql`mutation ConnectorDelete($id: ID!) { deleteConnector(id: $id) }`,
              variables: { id: enrichmentConnectorId },
            });
          }
        });

        it('should return the data for API: SCR List', async () => {
          const API_SCR_LIST_QUERY = gql`
            query PublicStixRelationships(
              $startDate: DateTime
              $endDate: DateTime
              $uriKey: String!
              $widgetId : String!
            ) {
              publicStixRelationships(
                startDate: $startDate
                endDate: $endDate
                uriKey: $uriKey
                widgetId : $widgetId
              ) {
                edges {
                  node {
                    relationship_type
                  }
                }
                pageInfo {
                  globalCount
                }
              }
            }
          `;
          const { data } = await queryAsAdmin({
            query: API_SCR_LIST_QUERY,
            variables: {
              uriKey: publicDashboardUriKey,
              widgetId: '6dbb6564-3e4a-4a28-85b1-e2ac479e38e7',
            },
          });
          const { publicStixRelationships } = data;
          expect(publicStixRelationships.edges[0].node.relationship_type).toEqual('targets');
          expect(publicStixRelationships.pageInfo.globalCount).toEqual(4);
        });
      });

      it('should not delete publicDashboard if not allowed', async () => {
        // Delete the publicDashboard
        const queryResult = await queryAsUser(USER_PARTICIPATE, {
          query: DELETE_QUERY,
          variables: { id: publicDashboardInternalId },
        });
        expect(queryResult).not.toBeNull();
        expect(queryResult.errors.length).toEqual(1);
        expect(queryResult.errors.at(0).message).toEqual('You are not allowed to do this.');
      });

      it('should delete publicDashboard', async () => {
        // Delete the publicDashboard
        await queryAsAdmin({
          query: DELETE_QUERY,
          variables: { id: publicDashboardInternalId },
        });

        // Verify is no longer found
        const queryResult = await queryAsAdmin({
          query: LIST_QUERY,
          variables: { first: 10 },
        });
        expect(queryResult).not.toBeNull();
        expect(queryResult.data.publicDashboards.edges.length).toEqual(0);

        // Anonymous callers get nothing once deleted
        const anonymousResult = await queryAsAnonymous({
          query: READ_URI_KEY_QUERY,
          variables: { uri_key: publicDashboardUriKey },
        });
        expect(anonymousResult.data.publicDashboardByUriKey).toBeNull();
      });
    });

    describe('Saved filters resolution in private_manifest', () => {
      let savedFilterDashboardId;
      let savedFilterId;
      let dynamicFromSavedFilterId;
      let reportsSavedFilterId;
      let publicDashboardId;
      const reportIds = [];
      // In quotes: the search matches the phrase, not any report holding one of its words
      const reportsDescription = { key: 'description', values: ['"public breakdown by report types"'], operator: 'search', mode: 'or' };
      // Reports through a saved filter: the breakdown reads their type once it is resolved in the private manifest
      const reportsFilterContent = {
        mode: 'and',
        filters: [{ key: 'entity_type', values: ['Report'], operator: 'eq', mode: 'or' }, reportsDescription],
        filterGroups: [],
      };
      const reportTypesBreakdown = (label, dataSelection) => ({
        id: label,
        type: 'vertical-bar',
        perspective: 'entities',
        dataSelection: [{ label, date_attribute: 'created_at', perspective: 'entities', ...dataSelection }],
        parameters: { title: label, interval: 'day', breakdownBy: 'report_types' },
        layout: { w: 4, h: 2, x: 4, y: 0, i: label, moved: false, static: false },
      });

      const savedFilterContent = {
        mode: 'and',
        filters: [{ key: 'entity_type', values: ['Malware'], operator: 'eq', mode: 'or' }],
        filterGroups: [],
      };
      const dynamicFromFilterContent = {
        mode: 'and',
        filters: [{ key: 'entity_type', values: ['Threat-Actor-Group'], operator: 'eq', mode: 'or' }],
        filterGroups: [],
      };

      beforeAll(async () => {
        // Create saved filters
        const savedFilter = await addSavedFilter(testContext, ADMIN_USER, {
          name: 'public-dashboard-test-filter',
          filters: JSON.stringify(savedFilterContent),
          scope: 'Stix-Core-Object',
        });
        savedFilterId = savedFilter.id;

        const dynamicFromSavedFilter = await addSavedFilter(testContext, ADMIN_USER, {
          name: 'public-dashboard-test-dynamic-from-filter',
          filters: JSON.stringify(dynamicFromFilterContent),
          scope: 'Stix-Core-Object',
        });
        dynamicFromSavedFilterId = dynamicFromSavedFilter.id;

        const reportsSavedFilter = await addSavedFilter(testContext, ADMIN_USER, {
          name: 'public-dashboard-test-reports-filter',
          filters: JSON.stringify(reportsFilterContent),
          scope: 'Stix-Core-Object',
        });
        reportsSavedFilterId = reportsSavedFilter.id;

        // Two threat reports and an internal one, without marking: the public dashboard reads them
        for (const [index, reportType] of ['threat-report', 'threat-report', 'internal-report'].entries()) {
          const report = await queryAsAdmin({
            query: REPORT_ADD_QUERY,
            variables: {
              input: {
                name: `public breakdown report ${index}`,
                description: 'public breakdown by report types',
                published: new Date().toISOString(),
                report_types: [reportType],
              },
            },
          });
          reportIds.push(report.data.reportAdd.id);
        }

        // Build a manifest with saved filter references (filters_id and dynamicFrom_id)
        const manifestWithSavedFilters = {
          widgets: {
            'widget-saved-filter-test': {
              id: 'widget-saved-filter-test',
              type: 'number',
              perspective: 'relationships',
              dataSelection: [
                {
                  filters_id: savedFilterId,
                  dynamicFrom_id: dynamicFromSavedFilterId,
                  date_attribute: 'created_at',
                  label: 'Test widget with saved filters',
                },
              ],
              parameters: { title: 'Saved filter resolution test' },
              layout: { w: 4, h: 2, x: 0, y: 0, i: 'widget-saved-filter-test', moved: false, static: false },
            },
            'widget-saved-filter-report-types': reportTypesBreakdown('widget-saved-filter-report-types', { filters_id: reportsSavedFilterId }),
            // The same reports, without the type: every entity
            'widget-report-types-without-type': reportTypesBreakdown('widget-report-types-without-type', {
              filters: { mode: 'and', filters: [reportsDescription], filterGroups: [] },
            }),
          },
          config: {},
        };

        // Create a dedicated private dashboard with saved filter references in its manifest
        const privateDashboard = await queryAsAdmin({
          query: CREATE_PRIVATE_DASHBOARD_QUERY,
          variables: {
            input: {
              type: 'dashboard',
              name: 'private dashboard for saved filters test',
            },
          },
        });
        savedFilterDashboardId = privateDashboard.data.workspaceAdd.id;

        await queryAsAdmin({
          query: UPDATE_PRIVATE_DASHBOARD_QUERY,
          variables: {
            id: savedFilterDashboardId,
            input: { key: 'manifest', value: toB64(manifestWithSavedFilters) },
          },
        });

        // Create public dashboard from the dedicated private dashboard
        const publicDashboard = await queryAsAdmin({
          query: CREATE_QUERY,
          variables: {
            input: {
              name: 'public dashboard saved filters test',
              uri_key: 'public-dashboard-saved-filters-test',
              dashboard_id: savedFilterDashboardId,
              enabled: true,
            },
          },
        });
        expect(publicDashboard.data.publicDashboardAdd).not.toBeNull();
        publicDashboardId = publicDashboard.data.publicDashboardAdd.id;
        resetCacheForEntity(ENTITY_TYPE_PUBLIC_DASHBOARD);
      });

      afterAll(async () => {
        // Delete the public dashboard, private dashboard, and saved filters
        await queryAsAdmin({
          query: DELETE_QUERY,
          variables: { id: publicDashboardId },
        });
        await queryAsAdmin({
          query: DELETE_PRIVATE_DASHBOARD_QUERY,
          variables: { id: savedFilterDashboardId },
        });
        await deleteSavedFilter(testContext, ADMIN_USER, savedFilterId);
        await deleteSavedFilter(testContext, ADMIN_USER, dynamicFromSavedFilterId);
        await deleteSavedFilter(testContext, ADMIN_USER, reportsSavedFilterId);
        for (let i = 0; i < reportIds.length; i += 1) {
          await queryAsAdmin({ query: REPORT_DELETE_QUERY, variables: { id: reportIds[i] } });
        }
      });

      it('should resolve saved filter references into inline filters in private_manifest', async () => {
        // Read the public dashboard and check private_manifest
        const queryResult = await queryAsAdmin({
          query: READ_QUERY,
          variables: { id: publicDashboardId },
        });
        expect(queryResult.data.publicDashboard.private_manifest).toBeDefined();

        const privateManifest = fromB64(queryResult.data.publicDashboard.private_manifest);
        const widget = privateManifest.widgets['widget-saved-filter-test'];
        expect(widget).toBeDefined();

        const selection = widget.dataSelection[0];

        // filters_id should be resolved: cleared and replaced by inline filters
        expect(selection.filters_id).toBeUndefined();
        expect(selection.filters).toEqual(savedFilterContent);

        // dynamicFrom_id should be resolved: cleared and replaced by inline dynamicFrom
        expect(selection.dynamicFrom_id).toBeUndefined();
        expect(selection.dynamicFrom).toEqual(dynamicFromFilterContent);
      });

      it('should break the reports of a saved filter down by a field of the reports, read from the type it stores', async () => {
        // Computed right before the query, as in the breakdown tests above
        const startDate = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
        const { data, errors } = await queryAsAdmin({
          query: API_SCO_BREAKDOWN_QUERY,
          variables: { uriKey: 'public-dashboard-saved-filters-test', widgetId: 'widget-saved-filter-report-types', startDate },
        });
        // report_types is a field of the reports only: accepted because the saved filter restricts the dataset to them
        expect(errors).toBeUndefined();
        const { truncated, series } = data.publicStixCoreObjectsTimeSeriesBreakdown;
        expect(truncated).toEqual(false);
        expect(series.map((serie) => [serie.label, serie.total, serie.isOther])).toEqual([['threat-report', 2, false], ['internal-report', 1, false]]);
      });

      it('should refuse a field of the reports on a dataset of every entity, saying why and nothing of the stored filters', async () => {
        const startDate = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
        const { data, errors } = await queryAsAdminWithError(
          {
            query: API_SCO_BREAKDOWN_QUERY,
            variables: { uriKey: 'public-dashboard-saved-filters-test', widgetId: 'widget-report-types-without-type', startDate },
          },
          'Time series breakdown does not support this field for these entity types',
          'FUNCTIONAL_ERROR',
        );
        expect(data.publicStixCoreObjectsTimeSeriesBreakdown).toBeNull();
        // The public dashboards tell the reason to their visitors: the field and the types stay in the stored widget
        expect(errors[0].extensions.data).toEqual({ http_status: 400, genre: 'BUSINESS', reason: 'unsupported_field' });
      });
    });

    describe('Tests widgets API with markings', () => {
      let greenPublicDashboardInternalId;
      let clearPublicDashboardInternalId;

      let spainId;
      let raditzId;
      let vegetaId;
      // Above the markings of both public dashboards
      let portugalId;
      let nappaId;
      // The author of clear reports, above the markings of both public dashboards
      let authorId;
      const authorReportIds = [];

      afterAll(async () => {
        // region Delete areas.
        const DELETE_AREA = gql`
          mutation administrativeAreaDelete($id: ID!) {
            administrativeAreaDelete(id: $id)
          }
        `;
        await queryAsAdmin({
          query: DELETE_AREA,
          variables: { id: spainId },
        });
        await queryAsAdmin({
          query: DELETE_AREA,
          variables: { id: portugalId },
        });
        // endregion
        // region Delete malwares.
        const DELETE_MALWARE = gql`
          mutation malwareDelete($id: ID!) {
            malwareEdit(id: $id) {
              delete
            }
          }
        `;
        await queryAsAdmin({
          query: DELETE_MALWARE,
          variables: { id: raditzId },
        });
        await queryAsAdmin({
          query: DELETE_MALWARE,
          variables: { id: vegetaId },
        });
        await queryAsAdmin({
          query: DELETE_MALWARE,
          variables: { id: nappaId },
        });
        // endregion
        // region Delete the reports, then their author.
        for (let i = 0; i < authorReportIds.length; i += 1) {
          await queryAsAdmin({ query: REPORT_DELETE_QUERY, variables: { id: authorReportIds[i] } });
        }
        await queryAsAdmin({
          query: gql`
            mutation PublicDashboardTestOrganizationDelete($id: ID!) {
              organizationDelete(id: $id)
            }
          `,
          variables: { id: authorId },
        });
        // endregion
        // region Delete the publicDashboards.
        await queryAsAdmin({
          query: DELETE_QUERY,
          variables: { id: greenPublicDashboardInternalId },
        });
        await queryAsAdmin({
          query: DELETE_QUERY,
          variables: { id: clearPublicDashboardInternalId },
        });
        // endregion
      });

      beforeAll(async () => {
        // endregion
        // region Create the publicDashboards.
        const GREEN_PUBLIC_DASHBOARD_TO_CREATE = {
          input: {
            name: 'public dashboard marking green',
            uri_key: 'public-dashboard-marking-green',
            dashboard_id: privateDashboardInternalId,
            allowed_markings_ids: [tlpGreen.id],
            enabled: true,
          },
        };
        const greenPublicDashboard = await queryAsUser(USER_EDITOR, {
          query: CREATE_QUERY,
          variables: GREEN_PUBLIC_DASHBOARD_TO_CREATE,
        });
        const CLEAR_PUBLIC_DASHBOARD_TO_CREATE = { // a dashboard with more a restricted marking
          input: {
            name: 'public dashboard marking clear',
            uri_key: 'public-dashboard-marking-clear',
            dashboard_id: privateDashboardInternalId,
            allowed_markings_ids: [tlpClear.id],
            enabled: true,
          },
        };
        const clearPublicDashboard = await queryAsUser(USER_EDITOR, {
          query: CREATE_QUERY,
          variables: CLEAR_PUBLIC_DASHBOARD_TO_CREATE,
        });
        resetCacheForEntity(ENTITY_TYPE_PUBLIC_DASHBOARD);
        greenPublicDashboardInternalId = greenPublicDashboard.data.publicDashboardAdd.id;
        clearPublicDashboardInternalId = clearPublicDashboard.data.publicDashboardAdd.id;
        // endregion
        // region Create some areas.
        const CREATE_AREA = gql`
          mutation AdministrativeAreaAdd($input: AdministrativeAreaAddInput!) {
            administrativeAreaAdd(input: $input) { id }
          }
        `;
        const spain = await queryAsAdmin({
          query: CREATE_AREA,
          variables: {
            input: {
              name: 'spain',
              description: 'widget tests',
              objectMarking: [tlpGreen.id],
            },
          },
        });
        spainId = spain.data.administrativeAreaAdd.id;
        // endregion
        // region Create some malwares.
        const CREATE_MALWARES = gql`
          mutation MalwareAdd($input: MalwareAddInput!) {
            malwareAdd(input: $input) { id }
          }
        `;
        const raditz = await queryAsAdmin({
          query: CREATE_MALWARES,
          variables: {
            input: {
              name: 'raditz',
              malware_types: ['ddos'],
              description: 'widget tests',
              objectMarking: [tlpGreen.id],
            },
          },
        });
        raditzId = raditz.data.malwareAdd.id;
        const vegeta = await queryAsUser(USER_EDITOR, {
          query: CREATE_MALWARES,
          variables: {
            input: {
              name: 'vegeta',
              malware_types: ['backdoor'],
              description: 'widget tests',
              objectMarking: [tlpGreen.id],
            },
          },
        });
        vegetaId = vegeta.data.malwareAdd.id;
        // endregion
        // region Create targets relationships between areas and malwares.
        const ADD_TARGETS_REL = gql`
          mutation StixCoreRelationshipAdd($input: StixCoreRelationshipAddInput!) {
            stixCoreRelationshipAdd(input: $input) { id }
          }
        `;
        await queryAsUser(USER_EDITOR, {
          query: ADD_TARGETS_REL,
          variables: {
            input: {
              relationship_type: 'targets',
              fromId: raditzId,
              toId: spainId,
              objectMarking: [tlpGreen.id],
            },
          },
        });
        await queryAsUser(USER_EDITOR, {
          query: ADD_TARGETS_REL,
          variables: {
            input: {
              relationship_type: 'targets',
              fromId: vegetaId,
              toId: spainId,
              objectMarking: [tlpGreen.id],
            },
          },
        });
        // endregion
        // region Create an area, a malware and a targets relationship above the markings of both public dashboards.
        const portugal = await queryAsAdmin({
          query: CREATE_AREA,
          variables: { input: { name: 'portugal', description: 'widget tests', objectMarking: [tlpAmber.id] } },
        });
        portugalId = portugal.data.administrativeAreaAdd.id;
        const nappa = await queryAsAdmin({
          query: CREATE_MALWARES,
          variables: { input: { name: 'nappa', malware_types: ['ddos'], description: 'widget tests', objectMarking: [tlpAmber.id] } },
        });
        nappaId = nappa.data.malwareAdd.id;
        // From a green malware: only the marking of the relationship itself hides it
        await queryAsAdmin({
          query: ADD_TARGETS_REL,
          variables: {
            input: {
              relationship_type: 'targets',
              fromId: vegetaId,
              toId: portugalId,
              objectMarking: [tlpAmber.id],
            },
          },
        });
        // endregion
        // region Create a red author and two of its reports, clear.
        const author = await queryAsAdmin({
          query: gql`
            mutation PublicDashboardTestOrganizationAdd($input: OrganizationAddInput!) {
              organizationAdd(input: $input) { id }
            }
          `,
          variables: { input: { name: 'public breakdown author', objectMarking: [tlpRed.id] } },
        });
        authorId = author.data.organizationAdd.id;
        for (let i = 0; i < 2; i += 1) {
          const report = await queryAsAdmin({
            query: REPORT_ADD_QUERY,
            variables: {
              input: {
                name: `public breakdown report by author ${i}`,
                description: 'public breakdown by author',
                published: new Date().toISOString(),
                report_types: ['threat-report'],
                createdBy: authorId,
                objectMarking: [tlpClear.id],
              },
            },
          });
          authorReportIds.push(report.data.reportAdd.id);
        }
        // endregion
      });

      it('should return the data for API: SCR Number', async () => {
        const aaa = await queryAsAdmin({
          query: API_SCR_NUMBER_QUERY,
          variables: {
            uriKey: 'public-dashboard-marking-green',
            widgetId: 'ecb25410-7048-4de7-9288-704e962215f6',
          },
        });
        const result = aaa.data.publicStixRelationshipsNumber;
        expect(result.total).toEqual(2);
        expect(result.count).toEqual(0);
      });

      it('should return the data for API: SCR Number with limited max marking', async () => {
        // Same query but with a dashboard with more restrictive markings (clear marking)
        const aaa = await queryAsAdmin({
          query: API_SCR_NUMBER_QUERY,
          variables: {
            uriKey: 'public-dashboard-marking-clear',
            widgetId: 'ecb25410-7048-4de7-9288-704e962215f6',
          },
        });
        const result = aaa.data.publicStixRelationshipsNumber;
        expect(result.total).toEqual(0);
        expect(result.count).toEqual(0);
      });

      // Computed right before each query, as in the breakdown tests above
      const breakdownOf = async (query, uriKey, widgetId) => {
        const startDate = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
        const { data, errors } = await queryAsAdmin({ query, variables: { uriKey, widgetId, startDate } });
        expect(errors).toBeUndefined();
        return Object.values(data)[0];
      };
      const seriesOf = ({ series }) => series.map((serie) => [serie.label, serie.total, serie.isOther]);

      it('should only break down the elements under the markings of the dashboard, in the series and in Other', async () => {
        // Green: spain, raditz and vegeta, not the amber portugal and nappa. The top type is Malware, the areas are
        // counted in Other: with the amber elements, Malware would count 3 and Other 2.
        const green = await breakdownOf(API_SCO_BREAKDOWN_QUERY, 'public-dashboard-marking-green', '65b10e7f-f502-4fed-a192-085f460fb94a');
        expect(seriesOf(green)).toEqual([['Malware', 2, false], ['Other', 1, true]]);
        expect(green.truncated).toEqual(true);
      });

      it('should only break down the elements under the markings of the dashboard, with more restricted markings', async () => {
        // Clear: every element is above, none is counted, not even in Other
        const clear = await breakdownOf(API_SCO_BREAKDOWN_QUERY, 'public-dashboard-marking-clear', '65b10e7f-f502-4fed-a192-085f460fb94a');
        expect(seriesOf(clear)).toEqual([['Other', 0, true]]);
        expect(clear.truncated).toEqual(false);
      });

      it('should break the reports the dashboard reads down by an author it cannot read, as a restricted entity', async () => {
        // The clear reports are counted, under the id of their red author, whose name the visitors never get
        for (const uriKey of ['public-dashboard-marking-clear', 'public-dashboard-marking-green']) {
          const byAuthor = await breakdownOf(API_SCO_BREAKDOWN_QUERY, uriKey, 'c3f1a7d2-8e4b-4c6a-9d15-7b2e0f4a6c91');
          expect(byAuthor.series.map((serie) => [serie.label, serie.entity?.name, serie.total, serie.isOther])).toEqual([[authorId, 'Restricted', 2, false]]);
          expect(byAuthor.truncated).toEqual(false);
        }
      });

      it('should only break down the relationships under the markings of the dashboard', async () => {
        // The two green targets of spain, not the amber one of portugal, whose source vegeta is green
        const green = await breakdownOf(API_SCR_BREAKDOWN_QUERY, 'public-dashboard-marking-green', 'e4b9f2a6-1c3d-4e8f-9a07-6b5c2d1e0f38');
        expect(seriesOf(green)).toEqual([['Administrative-Area', 2, false], ['Other', 0, true]]);
      });
    });
  });
});

describe('Public dashboards and dashboard variables', () => {
  const READ_PUBLIC_MANIFEST_QUERY = gql`
    query PublicDashboardManifest($id: String!) {
      publicDashboard(id: $id) {
        id
        public_manifest
      }
    }
  `;
  const UPSERT_VARIABLE_QUERY = gql`
    mutation PublicDashboardTestVariableUpsert($id: ID!, $input: DashboardVariableInput!) {
      workspaceVariableUpsert(id: $id, input: $input) {
        id
      }
    }
  `;
  let privateDashboardId;
  let publicDashboardId;

  afterAll(async () => {
    if (publicDashboardId) await queryAsAdmin({ query: DELETE_QUERY, variables: { id: publicDashboardId } });
    if (privateDashboardId) await queryAsAdmin({ query: DELETE_PRIVATE_DASHBOARD_QUERY, variables: { id: privateDashboardId } });
  });

  it('should never expose dashboard variables in the public manifest', async () => {
    const created = await queryAsAdmin({ query: CREATE_PRIVATE_DASHBOARD_QUERY, variables: { input: { type: 'dashboard', name: 'Dashboard with variables' } } });
    privateDashboardId = created.data.workspaceAdd.id;
    await queryAsAdmin({ query: UPDATE_PRIVATE_DASHBOARD_QUERY, variables: { id: privateDashboardId, input: { key: 'manifest', value: toB64(PRIVATE_DASHBOARD_MANIFEST) } } });
    const restrictionFilters = JSON.stringify({ mode: 'and', filters: [{ key: ['entity_type'], values: ['Sector'], operator: 'eq', mode: 'or' }], filterGroups: [] });
    const upsert = await queryAsAdmin({
      query: UPSERT_VARIABLE_QUERY,
      variables: { id: privateDashboardId, input: { name: 'Sector', type: 'entity', entityTypes: ['Sector'], defaultValue: 'sector-id', restriction: { mode: 'filters', filters: restrictionFilters } } },
    });
    expect(upsert.errors).toBeUndefined();
    const published = await queryAsAdmin({
      query: CREATE_QUERY,
      variables: { input: { name: 'public-dashboard-variables', uri_key: 'public-dashboard-variables', dashboard_id: privateDashboardId, enabled: true } },
    });
    publicDashboardId = published.data.publicDashboardAdd.id;
    const read = await queryAsAdmin({ query: READ_PUBLIC_MANIFEST_QUERY, variables: { id: publicDashboardId } });
    const publicManifest = fromB64(read.data.publicDashboard.public_manifest);
    expect(Object.keys(publicManifest.widgets)).toHaveLength(Object.keys(PRIVATE_DASHBOARD_MANIFEST.widgets).length);
    expect(publicManifest.variables).toBeUndefined();
    expect(publicManifest.presets).toBeUndefined();
    // The datasets keep their perspective, which routes a widget to its breakdown, and never their filters
    expect(publicManifest.widgets['e4b9f2a6-1c3d-4e8f-9a07-6b5c2d1e0f38'].dataSelection).toEqual([
      { label: 'attacks by target type', attribute: 'entity_type', date_attribute: 'created_at', perspective: 'relationships' },
    ]);
  });

  const READ_PRIVATE_MANIFEST_QUERY = gql`
    query PublicDashboardPrivateManifest($id: String!) {
      publicDashboard(id: $id) {
        id
        private_manifest
      }
    }
  `;
  const READ_DASHBOARD_MANIFEST_QUERY = gql`
    query PublicDashboardTestDashboardManifest($id: String!) {
      workspace(id: $id) {
        id
        manifest
      }
    }
  `;
  const ORPHAN_VARIABLE_ID = '33333333-3333-4333-8333-333333333333';
  const tokenWidget = (variableId, operator) => ({
    id: 'variable-widget',
    type: 'number',
    perspective: 'entities',
    dataSelection: [{
      label: 'variable',
      attribute: 'entity_type',
      date_attribute: 'created_at',
      perspective: 'entities',
      filters: { mode: 'and', filters: [{ key: ['entity_type'], values: [`$var:${variableId}`], operator, mode: 'or' }], filterGroups: [] },
      dynamicFrom: { mode: 'and', filters: [], filterGroups: [] },
      dynamicTo: { mode: 'and', filters: [], filterGroups: [] },
    }],
    parameters: { title: 'variable widget' },
    layout: { w: 4, h: 2, x: 0, y: 0, i: 'variable-widget', moved: false, static: false },
  });
  const extraDashboardIds = [];
  const extraPublicDashboardIds = [];
  const createDashboardWithVariableWidget = async (name, operator, withVariable) => {
    const created = await queryAsAdmin({ query: CREATE_PRIVATE_DASHBOARD_QUERY, variables: { input: { type: 'dashboard', name } } });
    const dashboardId = created.data.workspaceAdd.id;
    extraDashboardIds.push(dashboardId);
    let variableId = ORPHAN_VARIABLE_ID;
    if (withVariable) {
      const upsert = await queryAsAdmin({ query: UPSERT_VARIABLE_QUERY, variables: { id: dashboardId, input: { name: 'Type', type: 'entityType', defaultValue: 'Malware' } } });
      expect(upsert.errors).toBeUndefined();
      const read = await queryAsAdmin({ query: READ_DASHBOARD_MANIFEST_QUERY, variables: { id: dashboardId } });
      variableId = fromB64(read.data.workspace.manifest).variables[0].id;
    }
    const read = await queryAsAdmin({ query: READ_DASHBOARD_MANIFEST_QUERY, variables: { id: dashboardId } });
    const manifest = { ...fromB64(read.data.workspace.manifest), widgets: { 'variable-widget': tokenWidget(variableId, operator) }, config: {} };
    await queryAsAdmin({ query: UPDATE_PRIVATE_DASHBOARD_QUERY, variables: { id: dashboardId, input: { key: 'manifest', value: toB64(manifest) } } });
    return dashboardId;
  };
  const publish = (dashboardId, uriKey, extraInput = {}) => queryAsAdmin({
    query: CREATE_QUERY,
    variables: { input: { name: uriKey, uri_key: uriKey, dashboard_id: dashboardId, enabled: true, ...extraInput } },
  });
  const READ_MANIFESTS_QUERY = gql`
    query PublicDashboardTestManifests($id: String!) {
      publicDashboard(id: $id) {
        id
        public_manifest
        private_manifest
      }
    }
  `;
  const readManifests = async (publicDashboardId) => {
    const read = await queryAsAdmin({ query: READ_MANIFESTS_QUERY, variables: { id: publicDashboardId } });
    return { publicManifest: fromB64(read.data.publicDashboard.public_manifest), privateManifest: fromB64(read.data.publicDashboard.private_manifest) };
  };
  const publishedValues = (privateManifest) => privateManifest.widgets['variable-widget'].dataSelection[0].filters.filters[0].values;
  const readVariableId = async (dashboardId) => {
    const read = await queryAsAdmin({ query: READ_DASHBOARD_MANIFEST_QUERY, variables: { id: dashboardId } });
    return fromB64(read.data.workspace.manifest).variables[0].id;
  };
  const publishAndRead = async (dashboardId, uriKey, extraInput) => {
    const published = await publish(dashboardId, uriKey, extraInput);
    expect(published.errors).toBeUndefined();
    extraPublicDashboardIds.push(published.data.publicDashboardAdd.id);
    return readManifests(published.data.publicDashboardAdd.id);
  };

  afterAll(async () => {
    for (let i = 0; i < extraPublicDashboardIds.length; i += 1) {
      await queryAsAdmin({ query: DELETE_QUERY, variables: { id: extraPublicDashboardIds[i] } });
    }
    for (let i = 0; i < extraDashboardIds.length; i += 1) {
      await queryAsAdmin({ query: DELETE_PRIVATE_DASHBOARD_QUERY, variables: { id: extraDashboardIds[i] } });
    }
  });

  it('should freeze the default values of dashboard variables in the private manifest', async () => {
    const dashboardId = await createDashboardWithVariableWidget('Dashboard variables resolved', 'eq', true);
    const published = await publish(dashboardId, 'public-dashboard-variables-resolved');
    expect(published.errors).toBeUndefined();
    extraPublicDashboardIds.push(published.data.publicDashboardAdd.id);
    const read = await queryAsAdmin({ query: READ_PRIVATE_MANIFEST_QUERY, variables: { id: published.data.publicDashboardAdd.id } });
    const privateManifest = fromB64(read.data.publicDashboard.private_manifest);
    expect(JSON.stringify(privateManifest)).not.toContain('$var:');
    expect(privateManifest.widgets['variable-widget'].dataSelection[0].filters.filters[0].values).toEqual(['Malware']);
    expect(privateManifest.variables).toBeUndefined();
  });

  it('should not keep dashboard variables in the private manifest of a dashboard without widget', async () => {
    const created = await queryAsAdmin({ query: CREATE_PRIVATE_DASHBOARD_QUERY, variables: { input: { type: 'dashboard', name: 'Dashboard variables without widget' } } });
    const dashboardId = created.data.workspaceAdd.id;
    extraDashboardIds.push(dashboardId);
    const upsert = await queryAsAdmin({ query: UPSERT_VARIABLE_QUERY, variables: { id: dashboardId, input: { name: 'Type', type: 'entityType', defaultValue: 'Malware' } } });
    expect(upsert.errors).toBeUndefined();
    const published = await publish(dashboardId, 'public-dashboard-variables-no-widget');
    expect(published.errors).toBeUndefined();
    extraPublicDashboardIds.push(published.data.publicDashboardAdd.id);
    const read = await queryAsAdmin({ query: READ_PRIVATE_MANIFEST_QUERY, variables: { id: published.data.publicDashboardAdd.id } });
    const privateManifest = fromB64(read.data.publicDashboard.private_manifest);
    expect(privateManifest.variables).toBeUndefined();
    expect(privateManifest.presets).toBeUndefined();
  });

  it('should never write the viewer switches of the dashboard in the public manifest', async () => {
    const dashboardId = await createDashboardWithVariableWidget('Dashboard viewer switches', 'eq', true);
    const read = await queryAsAdmin({ query: READ_DASHBOARD_MANIFEST_QUERY, variables: { id: dashboardId } });
    const switches = { allowViewersToEditTimeFilters: true, allowViewersToChangeVariables: false, allowViewersToSwitchPresets: true };
    const manifest = { ...fromB64(read.data.workspace.manifest), config: { relativeDate: 'days-7', ...switches } };
    await queryAsAdmin({ query: UPDATE_PRIVATE_DASHBOARD_QUERY, variables: { id: dashboardId, input: { key: 'manifest', value: toB64(manifest) } } });
    const { publicManifest } = await publishAndRead(dashboardId, 'public-dashboard-viewer-switches');
    expect(publicManifest.config.relativeDate).toEqual('days-7');
    Object.keys(switches).forEach((key) => expect(publicManifest.config).not.toHaveProperty(key));
  });

  it('should freeze the provided variable values in the private manifest', async () => {
    const dashboardId = await createDashboardWithVariableWidget('Dashboard variables provided', 'eq', true);
    const variableId = await readVariableId(dashboardId);
    const { privateManifest } = await publishAndRead(dashboardId, 'public-dashboard-variables-provided', { variable_values: [{ variable_id: variableId, value: 'Report' }] });
    expect(publishedValues(privateManifest)).toEqual(['Report']);
    expect(JSON.stringify(privateManifest)).not.toContain('$var:');
  });

  it('should publish one dashboard twice with two different values', async () => {
    const dashboardId = await createDashboardWithVariableWidget('Dashboard variables twice', 'eq', true);
    const variableId = await readVariableId(dashboardId);
    const first = await publishAndRead(dashboardId, 'public-dashboard-variables-first', { variable_values: [{ variable_id: variableId, value: 'Malware' }] });
    const second = await publishAndRead(dashboardId, 'public-dashboard-variables-second', { variable_values: [{ variable_id: variableId, value: 'Report' }] });
    expect(publishedValues(first.privateManifest)).toEqual(['Malware']);
    expect(publishedValues(second.privateManifest)).toEqual(['Report']);
  });

  it('should refuse an unknown variable or an invalid value', async () => {
    const dashboardId = await createDashboardWithVariableWidget('Dashboard variables refused', 'eq', true);
    const variableId = await readVariableId(dashboardId);
    const unknown = await publish(dashboardId, 'public-dashboard-variables-unknown', { variable_values: [{ variable_id: ORPHAN_VARIABLE_ID, value: 'Report' }] });
    if (unknown.data?.publicDashboardAdd) extraPublicDashboardIds.push(unknown.data.publicDashboardAdd.id);
    expect(unknown.errors?.[0].message).toEqual('Unknown dashboard variable');
    const invalid = await publish(dashboardId, 'public-dashboard-variables-invalid', { variable_values: [{ variable_id: variableId, value: `$var:${variableId}` }] });
    if (invalid.data?.publicDashboardAdd) extraPublicDashboardIds.push(invalid.data.publicDashboardAdd.id);
    expect(invalid.errors?.[0].message).toEqual('Invalid dashboard variable value');
  });

  it('should write the provided time range in both manifests', async () => {
    const dashboardId = await createDashboardWithVariableWidget('Dashboard variables time range', 'eq', true);
    const { publicManifest, privateManifest } = await publishAndRead(dashboardId, 'public-dashboard-variables-time-range', {
      time_range: { relative_date: 'days-7', start_date: '2026-01-01T00:00:00+01:00', end_date: null },
      time_zone: 'Europe/Paris',
    });
    const expected = expect.objectContaining({ relativeDate: 'days-7', startDate: null, endDate: null });
    expect(publicManifest.config).toEqual(expected);
    expect(privateManifest.config).toEqual(expected);
  });

  it('should refuse an unsupported time zone rather than counting the dates in UTC', async () => {
    const dashboardId = await createDashboardWithVariableWidget('Dashboard variables time zone', 'eq', true);
    // Without a date variable the zone is never used: it is not checked
    const accepted = await publish(dashboardId, 'public-dashboard-variables-time-zone-unused', { time_zone: 'Mars/Olympus' });
    expect(accepted.errors).toBeUndefined();
    extraPublicDashboardIds.push(accepted.data.publicDashboardAdd.id);
    const upsert = await queryAsAdmin({ query: UPSERT_VARIABLE_QUERY, variables: { id: dashboardId, input: { name: 'Since', type: 'date', defaultValue: '2026-01-01' } } });
    expect(upsert.errors).toBeUndefined();
    const refused = await publish(dashboardId, 'public-dashboard-variables-time-zone', { time_zone: 'Mars/Olympus' });
    if (refused.data?.publicDashboardAdd) extraPublicDashboardIds.push(refused.data.publicDashboardAdd.id);
    expect(refused.errors?.[0].message).toEqual('Invalid public dashboard time zone');
  });

  it.each(['eq', 'not_eq'])('should refuse to publish a widget using a variable without value (%s)', async (operator) => {
    const dashboardId = await createDashboardWithVariableWidget(`Dashboard variables orphan ${operator}`, operator, false);
    const published = await publish(dashboardId, `public-dashboard-variables-orphan-${operator}`);
    if (published.data?.publicDashboardAdd) extraPublicDashboardIds.push(published.data.publicDashboardAdd.id);
    expect(published.errors?.[0].message).toEqual('Cannot publish this dashboard, some widgets use dashboard variables without value');
  });
});
