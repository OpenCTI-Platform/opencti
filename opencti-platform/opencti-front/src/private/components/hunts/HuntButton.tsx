import React, { Suspense, useState } from 'react';
import { graphql, useLazyLoadQuery } from 'react-relay';
import { Badge, Icon, IconButton, Tooltip, TooltipContent, TooltipTrigger } from '@filigran/design-system';
import { useFormatter } from '../../../components/i18n';
import useHelper from '../../../utils/hooks/useHelper';
import useGranted, { KNOWLEDGE } from '../../../utils/hooks/useGranted';
import HuntLaunchDialog from './HuntLaunchDialog';
import { THREAT_HUNTING_FEATURE_FLAG } from './Hunt.entries';
import { HuntButtonLastQuery } from './__generated__/HuntButtonLastQuery.graphql';

const huntButtonLastQuery = graphql`
  query HuntButtonLastQuery($entity_id: ID!) {
    huntLast(entity_id: $entity_id) {
      id
      created_at
      hunt_status
      hunt_matched_count
    }
  }
`;

interface HuntIconButtonProps {
  onClick: () => void;
  lastHunt?: HuntButtonLastQuery['response']['huntLast'];
}

// An icon among the other header actions. Its tooltip answers "have we already looked?",
// and a dot says the last hunt found something.
const HuntIconButton = ({ onClick, lastHunt }: HuntIconButtonProps) => {
  const { t_i18n, rd } = useFormatter();
  let lastLine: string | null = null;
  if (lastHunt) {
    let result = t_i18n('Searching…');
    if (lastHunt.hunt_status === 'failed') {
      result = t_i18n('Search failed');
    } else if (lastHunt.hunt_status !== 'running') {
      const matched = lastHunt.hunt_matched_count ?? 0;
      result = matched > 0 ? t_i18n('{count, plural, one {# match} other {# matches}}', { values: { count: matched } }) : t_i18n('No matches');
    }
    lastLine = `${t_i18n('Last hunted')} ${rd(lastHunt.created_at)} · ${result}`;
  }
  const hasMatches = !!lastHunt && lastHunt.hunt_status !== 'running' && (lastHunt.hunt_matched_count ?? 0) > 0;

  let control = (
    <TooltipTrigger asChild>
      <IconButton
        priority="secondary"
        aria-label={t_i18n('Hunt in your telemetry')}
        icon={<Icon name="locate-fixed" size={16} />}
        onClick={onClick}
      />
    </TooltipTrigger>
  );
  if (hasMatches) {
    // The badge wraps the trigger, never the reverse: it lets no pointer or focus event through.
    control = (
      <Badge tone="brand" dot circularAnchor accessibleText={t_i18n('The last hunt found matches')}>
        {control}
      </Badge>
    );
  }
  return (
    <Tooltip>
      {control}
      <TooltipContent side="bottom">
        {t_i18n('Hunt in your telemetry')}
        {lastLine && (
          <>
            <br />
            {lastLine}
          </>
        )}
      </TooltipContent>
    </Tooltip>
  );
};

const HuntIconButtonWithLast = ({ entityId, onClick }: { entityId: string; onClick: () => void }) => {
  const { huntLast } = useLazyLoadQuery<HuntButtonLastQuery>(huntButtonLastQuery, { entity_id: entityId }, { fetchPolicy: 'store-and-network' });
  return <HuntIconButton onClick={onClick} lastHunt={huntLast} />;
};

interface HuntButtonProps {
  entityId: string;
}

const HuntButton = ({ entityId }: HuntButtonProps) => {
  const { isFeatureEnable } = useHelper();
  const canHunt = useGranted([KNOWLEDGE]);
  const [open, setOpen] = useState(false);
  if (!isFeatureEnable(THREAT_HUNTING_FEATURE_FLAG) || !canHunt) return null;
  return (
    <>
      <Suspense fallback={<HuntIconButton onClick={() => setOpen(true)} />}>
        <HuntIconButtonWithLast entityId={entityId} onClick={() => setOpen(true)} />
      </Suspense>
      <HuntLaunchDialog open={open} inputIds={[entityId]} onClose={() => setOpen(false)} />
    </>
  );
};

export default HuntButton;
