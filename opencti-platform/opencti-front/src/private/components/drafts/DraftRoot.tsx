import React, { Suspense, useCallback, useEffect } from 'react';
import { Link, Navigate, Route, Routes, useLocation, useParams } from 'react-router';
import DraftEntities from '@components/drafts/DraftEntities';
import DraftRelationships from '@components/drafts/DraftRelationships';
import DraftSightings from '@components/drafts/DraftSightings';
import DraftReview from '@components/drafts/DraftReview';
import { DraftRootQuery } from '@components/drafts/__generated__/DraftRootQuery.graphql';
import { graphql, PreloadedQuery, useFragment, usePreloadedQuery, useQueryLoader } from 'react-relay';
import { interval } from 'rxjs';
import ConnectorWorkLine from '@components/data/connectors/ConnectorWorkLine';
import { Paper, Tabs, TabsList, TabsTrigger } from '@filigran/design-system';
import DialogActions from '@mui/material/DialogActions';
import DialogContentText from '@mui/material/DialogContentText';
import ImportFilesContent from '@components/data/import/ImportFilesContent';
import useDraftContext from '../../../utils/hooks/useDraftContext';
import Loader, { LoaderVariant } from '../../../components/Loader';
import ErrorNotFound from '../../../components/ErrorNotFound';
import { getCurrentTab } from '../../../utils/tabUtils';
import { useFormatter } from '../../../components/i18n';
import { MESSAGING$ } from '../../../relay/environment';
import Breadcrumbs from '../../../components/Breadcrumbs';
import { TEN_SECONDS } from '../../../utils/Time';
import useGranted, { KNOWLEDGE_KNASKIMPORT } from '../../../utils/hooks/useGranted';
import useSwitchDraft from './useSwitchDraft';
import useDraftAutoEnter from './useDraftAutoEnter';
import useDraftCommentPopup from './useDraftCommentPopup';
import { DraftRootFragment$key } from './__generated__/DraftRootFragment.graphql';
import DraftOverview from '@components/drafts/DraftOverview';
import Dialog from '@common/dialog/Dialog';
import Button from '../../../components/common/button/Button';

const interval$ = interval(TEN_SECONDS);

const draftRootQuery = graphql`
  query DraftRootQuery($id: String!) {
    draftWorkspace(id: $id) {
      ...DraftRootFragment
    }
  }
`;

export const draftRootFragment = graphql`
  fragment DraftRootFragment on DraftWorkspace {
    id
    name
    entity_type
    entity_id
    description
    created_at
    objectAssignee {
      id
      name
      entity_type
    }
    objectParticipant {
      id
      name
      entity_type
    }
    createdBy {
      id
      name
      entity_type
    }
    objectsCount {
      containersCount
      entitiesCount
      observablesCount
      relationshipsCount
      sightingsCount
      reviewsCount
      totalCount
    }
    draft_status
    currentUserAccessRight
    authorizedMembers {
      id
      name
      entity_type
      access_right
      member_id
      groups_restriction {
        id
        name
      }
    }
    validationWork {
      id
      name
      received_time
      processed_time
      completed_time
      status
      tracking {
        import_expected_number
        import_processed_number
      }
      errors {
        timestamp
        message
        sequence
        source
      }
    }
    workflowInstance {
      lastHistoryEntry {
        comment
        timestamp
      }
    }
  }
`;

interface RootDraftComponentProps {
  draftId: string;
  refetch: () => void;
  queryRef: PreloadedQuery<DraftRootQuery>;
}

const RootDraftComponent = ({ draftId, queryRef, refetch }: RootDraftComponentProps) => {
  const location = useLocation();
  const { t_i18n } = useFormatter();
  const draftContext = useDraftContext();
  const canAskImportKnowledge = useGranted([KNOWLEDGE_KNASKIMPORT]);

  const { draftWorkspace: draftWorkspaceFragment } = usePreloadedQuery<DraftRootQuery>(draftRootQuery, queryRef);
  if (!draftWorkspaceFragment) {
    return (<ErrorNotFound />);
  }

  const draft = useFragment<DraftRootFragment$key>(draftRootFragment, draftWorkspaceFragment);
  const {
    name,
    objectsCount,
    draft_status,
    validationWork,
  } = draft;
  const isDraftReadOnly = draft_status !== 'open';

  const { showCommentPopup, handleClose } = useDraftCommentPopup(draftId, draft.workflowInstance?.lastHistoryEntry);

  // switch to draft
  const { enterDraft } = useSwitchDraft();
  const enterThisDraft = useCallback((id: string) => {
    enterDraft(id, {
      onCompleted: () => {
        MESSAGING$.notifySuccess(<span>{t_i18n('You are now in Draft Mode')}</span>);
      },
      onError: (error) => {
        MESSAGING$.notifyRelayError(error);
      },
    });
  }, [enterDraft, t_i18n]);
  useDraftAutoEnter({ draftId, disabled: isDraftReadOnly, enterDraft: enterThisDraft });

  useEffect(() => {
    // Refresh
    const subscription = interval$.subscribe(() => {
      refetch();
    });
    return function cleanup() {
      subscription.unsubscribe();
    };
  }, []);

  // If me user is not yet updated to be in draft, display loader
  if (!isDraftReadOnly && !draftContext) {
    return (<Loader />);
  }

  const basePath = `/dashboard/data/import/draft/${draftId}`;
  return (
    <>
      <Dialog
        open={showCommentPopup}
        onClose={handleClose}
        title={t_i18n('Last workflow comment')}
        size="large"
      >
        <DialogContentText sx={{ whiteSpace: 'pre-wrap' }}>
          {draft.workflowInstance?.lastHistoryEntry?.comment}
        </DialogContentText>
        <DialogActions>
          <Button onClick={handleClose}>
            {t_i18n('Close')}
          </Button>
        </DialogActions>
      </Dialog>
      {isDraftReadOnly && (
        <>
          <Breadcrumbs
            elements={[
              { label: t_i18n('Data') },
              { label: t_i18n('Import'), link: '/dashboard/data/import' },
              { label: t_i18n('Drafts'), link: '/dashboard/data/import/draft' },
              { label: name, current: true },
            ]}
          />
          {validationWork && (
            <Paper
              key={validationWork.id}
              padding={16}
              style={{ margin: '10px 0 20px 0', position: 'relative' }}
            >
              <ConnectorWorkLine
                workId={validationWork.id}
                workName={validationWork.name}
                workStatus={validationWork.status}
                workReceivedTime={validationWork.received_time}
                workEndTime={validationWork.completed_time}
                workExpectedNumber={validationWork.tracking?.import_processed_number}
                workProcessedNumber={validationWork.tracking?.import_expected_number}
                workErrors={validationWork.errors}
                statusLabel={t_i18n('Validation progress')}
                readOnly
              />
            </Paper>
          )}
        </>
      )}
      <Tabs
        id="tabs-container"
        value={getCurrentTab(location.pathname, basePath)}
        panels="external"
      >
        <TabsList className="mb-6">
          <TabsTrigger value="overview" asChild>
            <Link to={`${basePath}/overview`}>{t_i18n('Overview')}</Link>
          </TabsTrigger>
          <TabsTrigger value="entities" asChild>
            <Link to={`${basePath}/entities`}>{`${t_i18n('Entities')} (${objectsCount.entitiesCount})`}</Link>
          </TabsTrigger>
          <TabsTrigger value="observables" asChild>
            <Link to={`${basePath}/observables`}>{`${t_i18n('Observables')} (${objectsCount.observablesCount})`}</Link>
          </TabsTrigger>
          <TabsTrigger value="relationships" asChild>
            <Link to={`${basePath}/relationships`}>{`${t_i18n('Relationships')} (${objectsCount.relationshipsCount})`}</Link>
          </TabsTrigger>
          <TabsTrigger value="sightings" asChild>
            <Link to={`${basePath}/sightings`}>{`${t_i18n('Sightings')} (${objectsCount.sightingsCount})`}</Link>
          </TabsTrigger>
          <TabsTrigger value="containers" asChild>
            <Link to={`${basePath}/containers`}>{`${t_i18n('Containers')} (${objectsCount.containersCount})`}</Link>
          </TabsTrigger>
          {!isDraftReadOnly && canAskImportKnowledge && (
            <TabsTrigger value="files" asChild>
              <Link to={`${basePath}/files`}>{t_i18n('Files')}</Link>
            </TabsTrigger>
          )}
          <TabsTrigger value="review" asChild>
            <Link to={`${basePath}/review`}>{`${t_i18n('Review')} (${objectsCount.reviewsCount})`}</Link>
          </TabsTrigger>
        </TabsList>
      </Tabs>
      <Routes>
        <Route
          path="/"
          element={<Navigate to={`/dashboard/data/import/draft/${draftId}/entities`} replace={true} />}
        />
        <Route
          path="/overview"
          element={<DraftOverview draft={draft} />}
        />
        <Route
          path="/entities"
          element={<DraftEntities entitiesType="Stix-Domain-Object" excludedEntityTypes="Container" isReadOnly={isDraftReadOnly} />}
        />
        <Route
          path="/observables"
          element={<DraftEntities entitiesType="Stix-Cyber-Observable" isReadOnly={isDraftReadOnly} />}
        />
        <Route
          path="/relationships"
          element={<DraftRelationships isReadOnly={isDraftReadOnly} />}
        />
        <Route
          path="/sightings"
          element={<DraftSightings isReadOnly={isDraftReadOnly} />}
        />
        <Route
          path="/containers"
          element={<DraftEntities entitiesType="Container" isReadOnly={isDraftReadOnly} />}
        />
        <Route
          path="/files"
          element={<ImportFilesContent inDraftOverview />}
        />
        <Route
          path="/review"
          element={<DraftReview draftId={draftId} />}
        />
      </Routes>
    </>
  );
};

const RootDraft = () => {
  const { draftId } = useParams() as { draftId: string };
  const [queryRef, loadQuery] = useQueryLoader<DraftRootQuery>(draftRootQuery);
  useEffect(() => {
    loadQuery({ id: draftId }, { fetchPolicy: 'store-and-network' });
  }, [draftId, loadQuery]);

  const refetch = React.useCallback(() => {
    loadQuery({ id: draftId }, { fetchPolicy: 'store-and-network' });
  }, [draftId, loadQuery]);

  return (
    <>
      {queryRef && (
        <Suspense fallback={<Loader variant={LoaderVariant.container} />}>
          <RootDraftComponent draftId={draftId} queryRef={queryRef} refetch={refetch} />
        </Suspense>
      )}
    </>
  );
};

export default RootDraft;
