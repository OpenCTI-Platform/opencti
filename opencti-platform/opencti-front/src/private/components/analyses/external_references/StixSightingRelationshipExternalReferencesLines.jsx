import Button from '@common/button/Button';
import ShowMoreButton from '@common/button/ShowMoreButton';
import IconButton from '@common/button/IconButton';
import Card from '@common/card/Card';
import { OpenInBrowserOutlined } from '@mui/icons-material';
import { ListItemButton } from '@mui/material';
import DialogTitle from '@mui/material/DialogTitle';
import Dialog from '@mui/material/Dialog';
import DialogActions from '@mui/material/DialogActions';
import DialogContentText from '@mui/material/DialogContentText';
import List from '@mui/material/List';
import ListItem from '@mui/material/ListItem';
import ListItemIcon from '@mui/material/ListItemIcon';
import ListItemText from '@mui/material/ListItemText';
import Slide from '@mui/material/Slide';
import Tooltip from '@mui/material/Tooltip';
import * as PropTypes from 'prop-types';
import * as R from 'ramda';
import React, { Component } from 'react';
import { createPaginationContainer, graphql } from 'react-relay';
import { Link } from 'react-router';
import { interval } from 'rxjs';
import ItemIcon from '../../../../components/ItemIcon';
import { NO_DATA_WIDGET_MESSAGE } from '../../../../components/dashboard/WidgetNoData';
import inject18n from '../../../../components/i18n';
import { commitMutation } from '../../../../relay/environment';
import Security from '../../../../utils/Security';
import { truncate } from '../../../../utils/String';
import { FIVE_SECONDS } from '../../../../utils/Time';
import { KNOWLEDGE_KNENRICHMENT, KNOWLEDGE_KNUPDATE, KNOWLEDGE_KNUPLOAD } from '../../../../utils/hooks/useGranted';
import { deleteNodeFromId } from '../../../../utils/store';
import { isNotEmptyField } from '../../../../utils/utils';
import FileLine from '../../common/files/FileLine';
import FileUploader from '../../common/files/FileUploader';
import AddExternalReferences from './AddExternalReferences';
import { externalReferenceMutationRelationDelete } from './AddExternalReferencesLines';
import ExternalReferenceEnrichment from './ExternalReferenceEnrichment';
import ExternalReferencePopover from './ExternalReferencePopover';
import {
  EXTERNAL_REFERENCES_FIRST_BATCH,
  getExternalReferencesNextBatch,
  getExternalReferencesRefetchCount,
  getExternalReferencesShowMoreState,
} from './externalReferencesShowMore';
import { SURFACE_LAYER, fdsLayerClass, layerInputVars } from '../../../../utils/fdsLayer';

const interval$ = interval(FIVE_SECONDS);

const Transition = React.forwardRef((props, ref) => (
  <Slide direction="up" ref={ref} {...props} />
));
Transition.displayName = 'TransitionSlide';

class StixSightingRelationshipExternalReferencesLinesContainer extends Component {
  constructor(props) {
    super(props);
    this.state = {
      displayDialog: false,
      displayExternalLink: false,
      externalLink: null,
      removeExternalReference: null,
      removing: false,
      // How many references the user asked to see: the first batch, then 10 more per "Show more"
      shownCount: EXTERNAL_REFERENCES_FIRST_BATCH,
    };
  }

  componentDidMount() {
    this.subscription = interval$.subscribe(() => {
      this.refetchLoaded();
    });
  }

  componentWillUnmount() {
    this.subscription.unsubscribe();
  }

  loadedCount() {
    return this.props.data.stixSightingRelationship.externalReferences.edges.length;
  }

  // Keep the references already loaded when the list is refetched (polling, file upload)
  refetchLoaded() {
    this.props.relay.refetchConnection(getExternalReferencesRefetchCount(this.loadedCount()));
  }

  handleToggleShowMore(expanded) {
    if (expanded) {
      this.setState({ shownCount: EXTERNAL_REFERENCES_FIRST_BATCH });
      return;
    }
    const { relay } = this.props;
    if (relay.isLoading()) return;
    const nextBatch = getExternalReferencesNextBatch(this.state.shownCount, this.loadedCount());
    if (nextBatch.countToLoad > 0 && relay.hasMore()) {
      relay.loadMore(nextBatch.countToLoad);
    }
    this.setState({ shownCount: nextBatch.shownCount });
  }

  handleOpenDialog(externalReferenceEdge) {
    const openedState = {
      displayDialog: true,
      removeExternalReference: externalReferenceEdge,
    };
    this.setState(openedState);
  }

  handleCloseDialog() {
    const closedState = {
      displayDialog: false,
      removeExternalReference: null,
    };
    this.setState(closedState);
  }

  handleRemoval() {
    this.setState({ removing: true });
    this.removeExternalReference(this.state.removeExternalReference);
  }

  handleOpenExternalLink(url) {
    this.setState({ displayExternalLink: true, externalLink: url });
  }

  handleCloseExternalLink() {
    this.setState({ displayExternalLink: false, externalLink: null });
  }

  handleBrowseExternalLink() {
    window.open(this.state.externalLink, '_blank');
    this.setState({ displayExternalLink: false, externalLink: null });
  }

  removeExternalReference(externalReferenceEdge) {
    commitMutation({
      mutation: externalReferenceMutationRelationDelete,
      variables: {
        id: externalReferenceEdge.node.id,
        fromId: this.props.stixSightingRelationshipId,
        relationship_type: 'external-reference',
      },
      updater: (store) => {
        deleteNodeFromId(
          store,
          this.props.stixSightingRelationshipId,
          'Pagination_externalReferences',
          undefined,
          externalReferenceEdge.node.id,
        );
      },
      onCompleted: () => {
        this.setState({ removing: false });
        this.handleCloseDialog();
      },
    });
  }

  render() {
    const { t, stixSightingRelationshipId, data } = this.props;
    const externalReferencesEdges = data.stixSightingRelationship.externalReferences.edges;
    const { visibleCount, expanded, hiddenCount } = getExternalReferencesShowMoreState(
      this.state.shownCount,
      externalReferencesEdges.length,
      data.stixSightingRelationship.externalReferences.pageInfo.globalCount,
    );
    return (
      <div style={{ height: '100%' }}>
        <Card
          title={t('External references')}
          action={(
            <Security needs={[KNOWLEDGE_KNUPDATE]} placeholder={<div style={{ height: 29 }} />}>
              <AddExternalReferences
                stixCoreObjectOrStixCoreRelationshipId={stixSightingRelationshipId}
              />
            </Security>
          )}
        >
          {externalReferencesEdges.length > 0 ? (
            <List style={{ marginBottom: 0 }}>
              {R.take(visibleCount, externalReferencesEdges).map(
                (externalReferenceEdge) => {
                  const externalReference = externalReferenceEdge.node;
                  const isFileAttached = isNotEmptyField(
                    externalReference.fileId,
                  );
                  const externalReferenceId = externalReference.external_id
                    ? `(${externalReference.external_id})`
                    : '';
                  let externalReferenceSecondary;
                  if (
                    externalReference.url
                    && externalReference.url.length > 0
                  ) {
                    externalReferenceSecondary = externalReference.url;
                  } else if (
                    externalReference.description
                    && externalReference.description.length > 0
                  ) {
                    externalReferenceSecondary = externalReference.description;
                  } else {
                    externalReferenceSecondary = t('No description');
                  }
                  if (externalReference.url) {
                    return (
                      <div key={externalReference.id}>
                        <ListItem
                          dense={true}
                          divider={true}
                          disablePadding
                          secondaryAction={(
                            <>
                              <Tooltip title={t('Browse the link')}>
                                <IconButton
                                  onClick={this.handleOpenExternalLink.bind(
                                    this,
                                    externalReference.url,
                                  )}
                                  color="primary"
                                  aria-label={t('Browse the link')}
                                >
                                  <OpenInBrowserOutlined />
                                </IconButton>
                              </Tooltip>
                              {!isFileAttached && (
                                <Security needs={[KNOWLEDGE_KNUPLOAD]}>
                                  <FileUploader
                                    entityId={externalReference.id}
                                    onUploadSuccess={() => this.refetchLoaded()}
                                  />
                                </Security>
                              )}
                              {!isFileAttached && (
                                <Security needs={[KNOWLEDGE_KNENRICHMENT]}>
                                  <ExternalReferenceEnrichment
                                    externalReferenceId={externalReference.id}
                                  />
                                </Security>
                              )}
                              <Security needs={[KNOWLEDGE_KNUPDATE]}>
                                <ExternalReferencePopover
                                  id={externalReference.id}
                                  objectId={stixSightingRelationshipId}
                                  isExternalReferenceAttachment={isFileAttached}
                                  handleRemove={this.handleOpenDialog.bind(
                                    this,
                                    externalReferenceEdge,
                                  )}
                                  variant="inLine"
                                />
                              </Security>
                            </>
                          )}
                        >
                          <ListItemButton
                            component={Link}
                            to={`/dashboard/analyses/external_references/${externalReference.id}`}
                          >
                            <ListItemIcon>
                              <ItemIcon type="External-Reference" />
                            </ListItemIcon>
                            <ListItemText
                              primary={`${externalReference.source_name} ${externalReferenceId}`}
                              secondary={truncate(externalReferenceSecondary, 90)}
                            />
                          </ListItemButton>
                        </ListItem>
                        {externalReference.importFiles.edges.length > 0 && (
                          <List>
                            {externalReference.importFiles.edges.map((file) => file?.node && (
                              <FileLine
                                key={file.node.id}
                                dense={true}
                                disableImport={true}
                                file={file.node}
                                nested={true}
                              />
                            ))}
                          </List>
                        )}
                      </div>
                    );
                  }
                  return (
                    <div key={externalReference.id}>
                      <ListItem
                        dense={true}
                        divider={true}
                        secondaryAction={(
                          <>
                            <Security needs={[KNOWLEDGE_KNUPLOAD]}>
                              <FileUploader
                                entityId={externalReference.id}
                                onUploadSuccess={() => this.refetchLoaded()}
                              />
                            </Security>
                            <Security needs={[KNOWLEDGE_KNUPDATE]}>
                              <ExternalReferencePopover
                                id={externalReference.id}
                                isExternalReferenceAttachment={isFileAttached}
                                handleRemove={this.handleOpenDialog.bind(
                                  this,
                                  externalReferenceEdge,
                                )}
                                variant="inLine"
                              />
                            </Security>
                          </>
                        )}
                      >
                        <ListItemButton
                          component={Link}
                          to={`/dashboard/analyses/external_references/${externalReference.id}`}
                        >
                          <ListItemIcon>
                            <ItemIcon type="External-Reference" />
                          </ListItemIcon>
                          <ListItemText
                            primary={`${externalReference.source_name} ${externalReferenceId}`}
                            secondary={truncate(
                              externalReference.description,
                              120,
                            )}
                          />
                        </ListItemButton>
                      </ListItem>
                      {externalReference.importFiles.edges.length > 0 && (
                        <List>
                          {externalReference.importFiles.edges.map((file) => file?.node && (
                            <FileLine
                              key={file.node.id}
                              dense={true}
                              disableImport={true}
                              file={file.node}
                              nested={true}
                            />
                          ))}
                        </List>
                      )}
                    </div>
                  );
                },
              )}
            </List>
          ) : (
            <div style={{ display: 'table', height: '100%', width: '100%' }}>
              <span
                style={{
                  display: 'table-cell',
                  verticalAlign: 'middle',
                  textAlign: 'center',
                }}
              >
                {t(NO_DATA_WIDGET_MESSAGE)}
              </span>
            </div>
          )}
          <ShowMoreButton
            expanded={expanded}
            onToggle={() => this.handleToggleShowMore(expanded)}
            hiddenCount={hiddenCount}
            sx={{ mt: 1, display: 'flex', mx: 'auto' }}
          />
        </Card>
        <Dialog
          slotProps={{ paper: { className: fdsLayerClass(SURFACE_LAYER), sx: { ...layerInputVars } } }}
          open={this.state.displayDialog}
          onClose={this.handleCloseDialog.bind(this)}
        >
          <DialogTitle>{t('Are you sure?')}</DialogTitle>
          <DialogContentText>
            {t('Do you want to remove this external reference?')}
          </DialogContentText>
          <DialogActions>
            <Button
              variant="secondary"
              onClick={this.handleCloseDialog.bind(this)}
              disabled={this.state.removing}
            >
              {t('Cancel')}
            </Button>
            <Button
              onClick={this.handleRemoval.bind(this)}
              disabled={this.state.removing}
            >
              {t('Confirm')}
            </Button>
          </DialogActions>
        </Dialog>
        <Dialog
          slotProps={{ paper: { className: fdsLayerClass(SURFACE_LAYER), sx: { ...layerInputVars } } }}
          open={this.state.displayExternalLink}
          onClose={this.handleCloseExternalLink.bind(this)}
        >
          <DialogTitle>{t('Do you want to browse this external link?')}</DialogTitle>
          <DialogContentText>
            {t('Do you want to browse this external link?')}
          </DialogContentText>
          <DialogActions>
            <Button variant="secondary" onClick={this.handleCloseExternalLink.bind(this)}>
              {t('Cancel')}
            </Button>
            <Button
              button={true}
              onClick={this.handleBrowseExternalLink.bind(this)}
            >
              {t('Browse the link')}
            </Button>
          </DialogActions>
        </Dialog>
      </div>
    );
  }
}

StixSightingRelationshipExternalReferencesLinesContainer.propTypes = {
  stixSightingRelationshipId: PropTypes.string,
  data: PropTypes.object,
  limit: PropTypes.number,
  t: PropTypes.func,
  fld: PropTypes.func,
};

export const stixSightingRelationshipExternalReferencesLinesQuery = graphql`
  query StixSightingRelationshipExternalReferencesLinesQuery(
    $count: Int!
    $cursor: ID
    $id: String!
  ) {
    ...StixSightingRelationshipExternalReferencesLines_data
      @arguments(count: $count, cursor: $cursor, id: $id)
  }
`;

const StixSightingRelationshipExternalReferencesLines = createPaginationContainer(
  StixSightingRelationshipExternalReferencesLinesContainer,
  {
    data: graphql`
        fragment StixSightingRelationshipExternalReferencesLines_data on Query
        @argumentDefinitions(
          count: { type: "Int", defaultValue: 7 }
          cursor: { type: "ID" }
          id: { type: "String!" }
        ) {
          stixSightingRelationship(id: $id) {
            id
            externalReferences(first: $count, after: $cursor)
              @connection(key: "Pagination_externalReferences") {
                pageInfo {
                  globalCount
                }
              edges {
                node {
                  id
                  source_name
                  entity_type
                  description
                  url
                  hash
                  fileId
                  external_id
                  importFiles(first: 500) {
                    edges {
                      node {
                        id
                        lastModified
                        ...FileLine_file
                        metaData {
                          mimetype
                          external_reference_id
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
  },
  {
    direction: 'forward',
    getConnectionFromProps(props) {
      return (
        props.data && props.data.stixSightingRelationship.externalReferences
      );
    },
    getFragmentVariables(prevVars, totalCount) {
      return {
        ...prevVars,
        count: totalCount,
      };
    },
    getVariables(props, { count, cursor }, fragmentVariables) {
      return {
        count,
        cursor,
        id: fragmentVariables.id,
      };
    },
    query: stixSightingRelationshipExternalReferencesLinesQuery,
  },
);

export default inject18n(StixSightingRelationshipExternalReferencesLines);
