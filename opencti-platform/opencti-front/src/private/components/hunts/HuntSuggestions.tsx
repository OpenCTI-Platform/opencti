import React, { useState } from 'react';
import { graphql, useLazyLoadQuery } from 'react-relay';
import { Link as RouterLink, useNavigate } from 'react-router';
import { Box, Stack } from '@mui/material';
import { Card, Icon, Text } from '@filigran/design-system';
import Button from '@common/button/Button';
import { useFormatter } from '../../../components/i18n';
import useApiMutation from '../../../utils/hooks/useApiMutation';
import { HuntSuggestionsQuery } from './__generated__/HuntSuggestionsQuery.graphql';
import { HuntSuggestionsSourcesQuery } from './__generated__/HuntSuggestionsSourcesQuery.graphql';
import { HuntSuggestionsLaunchMutation } from './__generated__/HuntSuggestionsLaunchMutation.graphql';

const SUGGESTIONS_COUNT = 5;
const ROW_BORDER = '1px solid var(--border-elevation-subtle-soft-layer-1-transparency-15)';

const huntSuggestionsQuery = graphql`
  query HuntSuggestionsQuery($first: Int) {
    huntSuggestions(first: $first) {
      entity_id
      entity_type
      name
      created_at
      reason
      values_count
      kinds {
        kind
        count
      }
    }
  }
`;

const huntSuggestionsSourcesQuery = graphql`
  query HuntSuggestionsSourcesQuery {
    huntSources {
      id
      active
    }
  }
`;

// Left without a period or sources, a hunt covers the last 7 days in every running source.
const huntSuggestionsLaunchMutation = graphql`
  mutation HuntSuggestionsLaunchMutation($input: HuntLaunchInput!) {
    huntLaunch(input: $input) {
      id
    }
  }
`;

// "IP addresses, hashes": the kinds of value a suggestion would search, most frequent first.
const kindGroupLabel = (kind: string) => {
  if (kind === 'ipv4' || kind === 'ipv6') return 'IP addresses';
  if (kind === 'domain') return 'domains';
  if (kind === 'url') return 'URLs';
  return 'hashes';
};

const kindsSummary = (kinds: ReadonlyArray<{ kind: string; count: number }>) => {
  const grouped = new Map<string, number>();
  kinds.forEach(({ kind, count }) => grouped.set(kindGroupLabel(kind), (grouped.get(kindGroupLabel(kind)) ?? 0) + count));
  return Array.from(grouped.entries()).sort((a, b) => b[1] - a[1]).map(([label]) => label);
};

// No hunt can run without a source. Until one runs, the hunting page says so above the history.
export const HuntSourceNotice = () => {
  const { t_i18n } = useFormatter();
  const { huntSources } = useLazyLoadQuery<HuntSuggestionsSourcesQuery>(huntSuggestionsSourcesQuery, {}, { fetchPolicy: 'store-and-network' });
  if (huntSources.some((source) => source.active)) return null;
  const inactive = huntSources.length > 0;
  return (
    <Card padding={16}>
      <Stack direction="row" spacing={2} sx={{ alignItems: 'center' }}>
        <Icon name="satellite-dish" size={20} />
        <Box sx={{ flex: 1, minWidth: 0 }}>
          <Text variant="content-base-bold" as="p">
            {inactive ? t_i18n('Your hunt sources are not running') : t_i18n('Connect a source to start hunting')}
          </Text>
          <Text variant="content-compact" as="p" className="text-default-secondary">
            {inactive
              ? t_i18n('A hunt runs in your SIEM or EDR through its hunt connector. Start the connector to hunt again.')
              : t_i18n('A hunt runs in your SIEM or EDR through a hunt connector, such as Elastic Hunt. An administrator deploys one per platform.')}
          </Text>
        </Box>
        <Button variant="secondary" component={RouterLink} to="/dashboard/integrations/catalog?type=INTERNAL_HUNT">
          {t_i18n('Browse hunt connectors')}
        </Button>
      </Stack>
    </Card>
  );
};

interface HuntSuggestionListProps {
  onLaunched: () => void;
}

// What is worth hunting next, inside the New hunt dialog: recent reports the analyst has not hunted
// yet, each one click away. Once hunted, a report leaves the list, so the list can be finished.
export const HuntSuggestionList = ({ onLaunched }: HuntSuggestionListProps) => {
  const { t_i18n, rd } = useFormatter();
  const navigate = useNavigate();
  const { huntSuggestions } = useLazyLoadQuery<HuntSuggestionsQuery>(huntSuggestionsQuery, { first: SUGGESTIONS_COUNT }, { fetchPolicy: 'network-only' });
  const [commitLaunch] = useApiMutation<HuntSuggestionsLaunchMutation>(huntSuggestionsLaunchMutation);
  const [launchingId, setLaunchingId] = useState<string | null>(null);

  if (huntSuggestions.length === 0) return null;

  const hunt = (entityId: string) => {
    setLaunchingId(entityId);
    commitLaunch({
      variables: { input: { input_ids: [entityId], entry_point: 'suggestion' } },
      onCompleted: (response) => {
        setLaunchingId(null);
        onLaunched();
        if (response.huntLaunch?.id) navigate(`/dashboard/hunts/${response.huntLaunch.id}`);
      },
      onError: () => setLaunchingId(null),
    });
  };

  return (
    <Box>
      <Text variant="content-caption" as="h3" className="mb-1 text-default-secondary">
        {t_i18n('Worth hunting · recent reports you have not hunted')}
      </Text>
      <Box>
        {huntSuggestions.map((suggestion, index) => (
          <Stack
            key={suggestion.entity_id}
            direction="row"
            spacing={2}
            sx={{ alignItems: 'center', py: 1, borderTop: index === 0 ? 0 : ROW_BORDER }}
          >
            <Box sx={{ minWidth: 0, flex: 1 }}>
              <Text variant="content-compact-medium" as="p" className="truncate" title={suggestion.name}>{suggestion.name}</Text>
              <Text variant="content-caption" as="p" className="text-default-secondary">
                {[
                  t_i18n('{count, plural, one {# value} other {# values}}', { values: { count: suggestion.values_count } }),
                  kindsSummary(suggestion.kinds).map((label) => t_i18n(label)).join(', '),
                  rd(suggestion.created_at),
                ].join(' · ')}
              </Text>
            </Box>
            <Button
              size="small"
              variant="secondary"
              startIcon={<Icon name="locate-fixed" size={16} />}
              onClick={() => hunt(suggestion.entity_id)}
              disabled={launchingId !== null}
              aria-label={`${t_i18n('Hunt')} ${suggestion.name}`}
            >
              {launchingId === suggestion.entity_id ? t_i18n('Launching…') : t_i18n('Hunt')}
            </Button>
          </Stack>
        ))}
      </Box>
      <Text variant="content-caption" as="p" className="mt-1 text-default-secondary">
        {t_i18n('Hunt searches the last 7 days in every running source.')}
      </Text>
    </Box>
  );
};
