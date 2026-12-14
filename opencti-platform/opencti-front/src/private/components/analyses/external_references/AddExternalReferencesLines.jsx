import React, { Component } from 'react';
import * as PropTypes from 'prop-types';
import { createPaginationContainer, graphql } from 'react-relay';
import List from '@mui/material/List';
import ListItemIcon from '@mui/material/ListItemIcon';
import ListItemText from '@mui/material/ListItemText';
import { ConnectionHandler } from 'relay-runtime';
import { ListItemButton } from '@mui/material';
import { Checkbox } from '@filigran/design-system';
import { truncate } from '../../../../utils/String';
import inject18n from '../../../../components/i18n';
import { commitMutation } from '../../../../relay/environment';
import ExternalReferenceCreation from './ExternalReferenceCreation';
import { isNotEmptyField } from '../../../../utils/utils';
import ItemIcon from '../../../../components/ItemIcon';

export const externalReferenceLinesMutationRelationAdd = graphql`
  mutation AddExternalReferencesLinesRelationAddMutation(
    $id: ID!
    $input: StixRefRelationshipAddInput!
  ) {
    externalReferenceEdit(id: $id) {
      relationAdd(input: $input) {
        id
        to {
          ... on ExternalReference {
            id
            source_name
            description
            url
            hash
            external_id
            importFiles(first: 500) {
              edges {
                node {
                  id
                  lastModified
                  ...FileLine_file
                  metaData {
                    mimetype
                  }
                }
              }
            }
          }
        }
      }
    }
  }
`;

export const externalReferenceMutationRelationDelete = graphql`
  mutation AddExternalReferencesLinesRelationDeleteMutation(
    $id: ID!
    $fromId: StixRef!
    $relationship_type: String!
  ) {
    externalReferenceEdit(id: $id) {
      relationDelete(fromId: $fromId, relationship_type: $relationship_type) {
        id
      }
    }
  }
`;

// The external references list of the panel, when it is mounted
const getPanelConnection = (store, stixCoreObjectId) => {
  const entity = store.get(stixCoreObjectId);
  return entity ? ConnectionHandler.getConnection(entity, 'Pagination_externalReferences') : null;
};

const shiftGlobalCount = (conn, delta) => {
  const pageInfo = conn.getLinkedRecord('pageInfo');
  const globalCount = pageInfo?.getValue('globalCount');
  if (Number.isInteger(globalCount)) {
    pageInfo.setValue(Math.max(globalCount + delta, 0), 'globalCount');
  }
};

// A reference attached from the picker goes at the top of the panel list
const insertInPanel = (store, stixCoreObjectId, newEdge) => {
  const conn = getPanelConnection(store, stixCoreObjectId);
  if (!conn) return;
  const id = newEdge.getLinkedRecord('node')?.getValue('id');
  const edges = conn.getLinkedRecords('edges') ?? [];
  if (edges.some((edge) => edge?.getLinkedRecord('node')?.getValue('id') === id)) return;
  ConnectionHandler.insertEdgeBefore(conn, newEdge);
  shiftGlobalCount(conn, 1);
};

// A reference detached from the picker leaves the panel, and its total, even if the panel has not loaded it
const removeFromPanel = (store, stixCoreObjectId, id) => {
  const conn = getPanelConnection(store, stixCoreObjectId);
  if (!conn) return;
  ConnectionHandler.deleteNode(conn, id);
  shiftGlobalCount(conn, -1);
};

class AddExternalReferencesLinesContainer extends Component {
  constructor(props) {
    super(props);
    // References attached (true) or detached (false) since the picker was opened
    this.state = { toggled: {} };
  }

  isAttached(externalReferenceId) {
    const toggled = this.state.toggled[externalReferenceId];
    if (toggled !== undefined) return toggled;
    return (this.props.attachedExternalReferencesIds ?? []).includes(externalReferenceId);
  }

  setToggled(externalReferenceId, attached) {
    this.setState(({ toggled }) => ({ toggled: { ...toggled, [externalReferenceId]: attached } }));
  }

  toggleExternalReference(externalReference, onlyCreate = false) {
    const { stixCoreObjectOrStixCoreRelationshipId } = this.props;
    const alreadyAdded = this.isAttached(externalReference.id);
    if (alreadyAdded && !onlyCreate) {
      commitMutation({
        mutation: externalReferenceMutationRelationDelete,
        variables: {
          id: externalReference.id,
          fromId: stixCoreObjectOrStixCoreRelationshipId,
          relationship_type: 'external-reference',
        },
        updater: (store) => removeFromPanel(store, stixCoreObjectOrStixCoreRelationshipId, externalReference.id),
        onCompleted: () => this.setToggled(externalReference.id, false),
      });
    } else if (!alreadyAdded) {
      const input = {
        fromId: stixCoreObjectOrStixCoreRelationshipId,
        relationship_type: 'external-reference',
      };
      commitMutation({
        mutation: externalReferenceLinesMutationRelationAdd,
        variables: { id: externalReference.id, input },
        updater: (store) => {
          const payload = store
            .getRootField('externalReferenceEdit')
            .getLinkedRecord('relationAdd', { input });
          const relationId = payload.getValue('id');
          const node = payload.getLinkedRecord('to');
          const relation = store.get(relationId);
          payload.setLinkedRecord(node, 'node');
          payload.setLinkedRecord(relation, 'relation');
          insertInPanel(store, stixCoreObjectOrStixCoreRelationshipId, payload);
        },
        onCompleted: () => this.setToggled(externalReference.id, true),
      });
    }
  }

  render() {
    const {
      data,
      open,
      search,
      paginationOptions,
      openContextual,
      handleCloseContextual,
    } = this.props;
    const computeTextItem = (externalReferenceNode) => {
      const externalReference = externalReferenceNode.node;
      const externalReferenceId = externalReference.external_id
        ? `(${externalReference.external_id})`
        : '';
      return (
        <ListItemText
          primary={`${externalReference.source_name} ${externalReferenceId}`}
          secondary={truncate(
            externalReference.description !== null
            && externalReference.description.length > 0
              ? externalReference.description
              : externalReference.url,
            120,
          )}
        />
      );
    };
    return (
      <div>
        <List>
          {data.externalReferences.edges.map((externalReferenceNode) => {
            const externalReference = externalReferenceNode.node;
            const alreadyAdded = this.isAttached(externalReference.id);
            const isLinkedRef = isNotEmptyField(externalReference.fileId);
            if (isLinkedRef) {
              return (
                <ListItemButton
                  key={externalReference.id}
                  divider={true}
                  onClick={this.toggleExternalReference.bind(
                    this,
                    externalReference,
                    false,
                  )}
                >
                  <ListItemIcon style={{ minWidth: 40 }}>
                    <Checkbox checked={alreadyAdded} />
                  </ListItemIcon>
                  <ListItemIcon>
                    <ItemIcon type="External-Reference" />
                  </ListItemIcon>
                  {computeTextItem(externalReferenceNode)}
                </ListItemButton>
              );
            }
            return (
              <ListItemButton
                key={externalReference.id}
                divider={true}
                onClick={this.toggleExternalReference.bind(
                  this,
                  externalReference,
                  false,
                )}
              >
                <ListItemIcon style={{ minWidth: 40 }}>
                  <Checkbox checked={alreadyAdded} />
                </ListItemIcon>
                <ListItemIcon>
                  <ItemIcon type="External-Reference" />
                </ListItemIcon>
                {computeTextItem(externalReferenceNode)}
              </ListItemButton>
            );
          })}
        </List>
        <ExternalReferenceCreation
          display={open}
          contextual={true}
          openContextual={openContextual}
          handleCloseContextual={handleCloseContextual}
          inputValue={search}
          paginationOptions={paginationOptions}
          onCreate={this.toggleExternalReference.bind(this)}
        />
      </div>
    );
  }
}

AddExternalReferencesLinesContainer.propTypes = {
  stixCoreObjectOrStixCoreRelationshipId: PropTypes.string,
  attachedExternalReferencesIds: PropTypes.arrayOf(PropTypes.string),
  data: PropTypes.object,
  limit: PropTypes.number,
  t: PropTypes.func,
  fld: PropTypes.func,
  paginationOptions: PropTypes.object,
  open: PropTypes.bool,
  search: PropTypes.string,
};

export const addExternalReferencesLinesQuery = graphql`
  query AddExternalReferencesLinesQuery(
    $search: String
    $count: Int!
    $cursor: ID
    $orderBy: ExternalReferencesOrdering
    $orderMode: OrderingMode
  ) {
    ...AddExternalReferencesLines_data
      @arguments(search: $search, count: $count, cursor: $cursor, orderBy: $orderBy, orderMode: $orderMode)
  }
`;

const AddExternalReferencesLines = createPaginationContainer(
  AddExternalReferencesLinesContainer,
  {
    data: graphql`
      fragment AddExternalReferencesLines_data on Query
      @argumentDefinitions(
        search: { type: "String" }
        count: { type: "Int", defaultValue: 25 }
        cursor: { type: "ID" }
        orderBy: { type: "ExternalReferencesOrdering" }
        orderMode: { type: "OrderingMode" }
      ) {
        externalReferences(search: $search, first: $count, after: $cursor, orderBy: $orderBy, orderMode: $orderMode)
          @connection(key: "Pagination_externalReferences") {
          edges {
            node {
              id
              source_name
              description
              url
              external_id
              fileId
              importFiles(first: 500) {
                edges {
                  node {
                    id
                    lastModified
                    ...FileLine_file
                    metaData {
                      mimetype
                    }
                  }
                }
              }
            }
          }
        }
      }
    `,
  },
  {
    direction: 'forward',
    getConnectionFromProps(props) {
      return props.data && props.data.externalReferences;
    },
    getFragmentVariables(prevVars, totalCount) {
      return {
        ...prevVars,
        count: totalCount,
      };
    },
    getVariables(props, { count, cursor }) {
      return {
        count,
        cursor,
      };
    },
    query: addExternalReferencesLinesQuery,
  },
);

export default inject18n(AddExternalReferencesLines);
