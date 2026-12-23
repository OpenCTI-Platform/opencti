import React from 'react';
import { Navigate, useParams } from 'react-router';

// Former URLs of a form intake page (under Data ingestion, then under Integrations) lead to its current page,
// preserving any query params of the deep link.
const LegacyFormRedirect = () => {
  const { formId } = useParams();
  return <Navigate to={{ pathname: `/dashboard/data/forms/${formId}`, search: window.location.search }} replace={true} />;
};

export default LegacyFormRedirect;
