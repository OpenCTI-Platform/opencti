import React, { useEffect, useState } from 'react';
import { graphql } from 'react-relay';
import { Alert } from '@filigran/design-system';
import { useFormatter } from '../../../../../components/i18n';
import { fetchQuery } from '../../../../../relay/environment';
import useHelper from '../../../../../utils/hooks/useHelper';
import { splitMultilines } from '../../../../../utils/String';
import { CreationRedirectWarningQuery, CreationRedirectWarningQuery$data } from './__generated__/CreationRedirectWarningQuery.graphql';

// In a creation form: says when the entity will not be created, because another one absorbed it and will be updated
// instead (opencti#20693).

const redirectTargetQuery = graphql`
  query CreationRedirectWarningQuery($entityType: String!, $input: String!) {
    stixCoreObjectRedirectTarget(entityType: $entityType, input: $input) {
      id
      entity_type
      representative {
        main
      }
    }
  }
`;

// The user is still typing before that
export const REDIRECT_LOOKUP_DELAY = 500;

type RedirectTarget = NonNullable<CreationRedirectWarningQuery$data['stixCoreObjectRedirectTarget']>;

interface CreationRedirectWarningProps {
  entityType: string;
  name: string;
}

const CreationRedirectWarning = ({ entityType, name }: CreationRedirectWarningProps) => {
  const { t_i18n } = useFormatter();
  const { isFeatureEnable } = useHelper();
  const enabled = isFeatureEnable('CROSS_TYPE_MERGE');
  const [target, setTarget] = useState<RedirectTarget | null>(null);
  // Several names: a bulk creation, whose results are listed once done
  const names = splitMultilines(name);
  const searchedName = names.length === 1 ? names[0] : '';

  useEffect(() => {
    setTarget(null);
    if (!enabled || searchedName.length < 2) return undefined;
    let cancelled = false;
    const timeout = setTimeout(() => {
      fetchQuery<CreationRedirectWarningQuery>(
        redirectTargetQuery,
        { entityType, input: JSON.stringify({ name: searchedName }) },
        { fetchPolicy: 'network-only' },
      )
        .toPromise()
        .then((data) => {
          if (!cancelled) setTarget(data?.stixCoreObjectRedirectTarget ?? null);
        })
        // The lookup never prevents a creation
        .catch(() => {});
    }, REDIRECT_LOOKUP_DELAY);
    return () => {
      cancelled = true;
      clearTimeout(timeout);
    };
  }, [enabled, entityType, searchedName]);

  if (!target) {
    return null;
  }
  const values = {
    type: t_i18n(`entity_${entityType}`),
    survivorType: t_i18n(`entity_${target.entity_type}`),
    survivorName: target.representative.main,
  };
  return (
    <Alert
      role="status"
      severity="info"
      style={{ marginTop: 20 }}
      title={t_i18n('This {type} is now {survivorType} {survivorName}', { values })}
      description={t_i18n('No new entity will be created: {survivorType} {survivorName} will be updated instead.', { values })}
    />
  );
};

export default CreationRedirectWarning;
