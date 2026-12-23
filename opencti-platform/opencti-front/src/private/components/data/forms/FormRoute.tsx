import React from 'react';
import { Navigate, useParams } from 'react-router';
import Security from '../../../../utils/Security';
import { KNOWLEDGE_KNASKIMPORT, KNOWLEDGE_KNFORMINTAKE, KNOWLEDGE_KNUPDATE } from '../../../../utils/hooks/useGranted';
import FormView from './view/FormView';

// Page of a form intake. It lives outside Integrations on purpose: it is gated by the form
// capabilities only, so a user holding just KNFORMINTAKE can open it without any Integrations access.
const FormRoute = () => {
  const { formId } = useParams();

  if (!formId) {
    return <Navigate to="/dashboard" replace={true} />;
  }

  return (
    <Security
      needs={[KNOWLEDGE_KNUPDATE, KNOWLEDGE_KNFORMINTAKE]}
      capabilitiesInDraft={[KNOWLEDGE_KNASKIMPORT, KNOWLEDGE_KNFORMINTAKE]}
      placeholder={<Navigate to="/dashboard" replace={true} />}
    >
      <FormView formId={formId} />
    </Security>
  );
};

export default FormRoute;
