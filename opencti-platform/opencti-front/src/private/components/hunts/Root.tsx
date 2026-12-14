import React, { Suspense } from 'react';
import { Route, Routes } from 'react-router';
import { boundaryWrapper } from '@components/Error';
import Loader from '../../../components/Loader';
import EntryGuard from '../nav/EntryGuard';
import Hunts from './Hunts';
import Hunt from './Hunt';

const HuntRoot = () => (
  <Suspense fallback={<Loader />}>
    <EntryGuard path="/dashboard/hunts">
      <Routes>
        <Route path="/" element={boundaryWrapper(Hunts)} />
        <Route path="/:huntId" element={boundaryWrapper(Hunt)} />
      </Routes>
    </EntryGuard>
  </Suspense>
);

export default HuntRoot;
