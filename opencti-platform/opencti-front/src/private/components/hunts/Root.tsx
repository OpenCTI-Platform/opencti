import React, { Suspense } from 'react';
import { Navigate, Route, Routes } from 'react-router';
import { boundaryWrapper } from '@components/Error';
import StixCoreRelationship from '@components/common/stix_core_relationships/StixCoreRelationship';
import Loader from '../../../components/Loader';
import useHelper from '../../../utils/hooks/useHelper';
import { KNOWLEDGE } from '../../../utils/hooks/capabilities';
import Security from '../../../utils/Security';
import EntryGuard from '../nav/EntryGuard';
import HuntRuns from './HuntRuns';
import Hunt from './Hunt';
import HuntRun from './HuntRun';
import { THREAT_HUNTING_FEATURE_FLAG } from './Hunt.entries';

// The runs need the right to hunt, a Hunt is knowledge like any other.
const HuntRoot = () => {
  const { isFeatureEnable } = useHelper();
  if (!isFeatureEnable(THREAT_HUNTING_FEATURE_FLAG)) return <Navigate to="/dashboard" replace={true} />;
  return (
    <Suspense fallback={<Loader />}>
      <Routes>
        <Route path="/" element={<EntryGuard path="/dashboard/hunts">{boundaryWrapper(HuntRuns)}</EntryGuard>} />
        <Route
          path="/:huntId"
          element={(
            <Security needs={[KNOWLEDGE]} placeholder={<Navigate to="/dashboard" replace={true} />}>
              {boundaryWrapper(Hunt)}
            </Security>
          )}
        />
        <Route
          path="/:huntId/knowledge/relations/:relationId"
          element={(
            <Security needs={[KNOWLEDGE]} placeholder={<Navigate to="/dashboard" replace={true} />}>
              {boundaryWrapper(StixCoreRelationship)}
            </Security>
          )}
        />
        <Route path="/:huntId/runs/:runId" element={<EntryGuard path="/dashboard/hunts">{boundaryWrapper(HuntRun)}</EntryGuard>} />
      </Routes>
    </Suspense>
  );
};

export default HuntRoot;
