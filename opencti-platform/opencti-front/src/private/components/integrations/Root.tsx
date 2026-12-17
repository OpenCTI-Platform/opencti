import React, { lazy, Suspense } from 'react';
import { Navigate, Route, Routes, useParams } from 'react-router';
import { boundaryWrapper } from '../Error';
import Loader from '../../../components/Loader';
import EntryGuard from '../nav/EntryGuard';

const Integrations = lazy(() => import('./Integrations'));
const RootConnector = lazy(() => import('@components/data/connectors/Root'));
const IngestionCatalogConnector = lazy(() => import('./catalog/IngestionCatalogConnector'));
const FeedDetail = lazy(() => import('./feeds/FeedDetail'));

// Form intakes are gated by FeedDetail itself (KNFORMINTAKE, like the legacy
// /data/ingestion/forms/:formId route). The integrations entry requires the
// ingestion capabilities, which a form-intake-only role does not have.
export const FeedDetailRoute = () => {
  const { feedKind } = useParams();
  if (feedKind === 'form') {
    return boundaryWrapper(FeedDetail);
  }
  return (
    <EntryGuard path="/dashboard/integrations">
      {boundaryWrapper(FeedDetail)}
    </EntryGuard>
  );
};

const Root = () => {
  return (
    <Suspense fallback={<Loader />}>
      <Routes>
        <Route
          path="/"
          element={<Navigate to="/dashboard/integrations/deployed" replace={true} />}
        />
        {/* Generic entity links (resolveLink) target the connectors base URL:
            the deployed tab is the connectors landing view. */}
        <Route
          path="/connectors"
          element={<Navigate to="/dashboard/integrations/deployed" replace={true} />}
        />
        <Route
          path="/connectors/:connectorId/*"
          element={(
            <EntryGuard path="/dashboard/integrations">
              <RootConnector />
            </EntryGuard>
          )}
        />
        <Route
          path="/catalog"
          element={<Navigate to="/dashboard/integrations/available" replace={true} />}
        />
        <Route
          path="/catalog/:connectorSlug"
          element={(
            <EntryGuard path="/dashboard/integrations">
              {boundaryWrapper(IngestionCatalogConnector)}
            </EntryGuard>
          )}
        />
        <Route
          path="/feeds/:feedKind/:feedId"
          element={<FeedDetailRoute />}
        />
        <Route
          path="/:tab"
          element={(
            <EntryGuard path="/dashboard/integrations">
              {boundaryWrapper(Integrations)}
            </EntryGuard>
          )}
        />
      </Routes>
    </Suspense>
  );
};

export default Root;
