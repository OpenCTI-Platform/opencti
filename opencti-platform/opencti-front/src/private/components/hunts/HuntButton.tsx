import React, { Suspense, useState } from 'react';
import { graphql, useLazyLoadQuery } from 'react-relay';
import { Link } from 'react-router';
import { Icon, Tooltip, TooltipContent, TooltipTrigger } from '@filigran/design-system';
import Button from '@common/button/Button';
import { useFormatter } from '../../../components/i18n';
import useHelper from '../../../utils/hooks/useHelper';
import useGranted, { KNOWLEDGE_KNHUNT } from '../../../utils/hooks/useGranted';
import HuntLaunchDialog from './HuntLaunchDialog';
import { huntResultOf, huntStatusLabel, isHuntWorking } from './huntUtils';
import { THREAT_HUNTING_FEATURE_FLAG } from './Hunt.entries';
import { HuntButtonLastQuery } from './__generated__/HuntButtonLastQuery.graphql';

const huntButtonLastQuery = graphql`
  query HuntButtonLastQuery($entity_id: ID!) {
    huntRunLast(entity_id: $entity_id) {
      id
      hunt_id
      created_at
      hunt_status
      hunt_matched_count
      hunt_input_ids
      saw(entity_id: $entity_id)
    }
  }
`;

interface HuntActionProps {
  entityId: string;
  onLaunch: () => void;
  lastHunt?: HuntButtonLastQuery['response']['huntRunLast'];
}

// Beside the tabs, like Security coverage: it invites to hunt, then gives the answer of the last hunt.
// Only a hunt that found something, or that is not over, takes the place of the invitation.
// The hunt may come from elsewhere, such as a report: then only what it says of this entity counts.
const HuntAction = ({ entityId, onLaunch, lastHunt }: HuntActionProps) => {
  const { t_i18n, rd } = useFormatter();
  // A report is not seen itself: its answer is what it holds.
  const answersAsWhole = !!lastHunt && !lastHunt.saw && lastHunt.hunt_input_ids.includes(entityId);
  const matched = answersAsWhole ? lastHunt?.hunt_matched_count : Number(!!lastHunt?.saw);
  const result = lastHunt ? huntResultOf(lastHunt.hunt_status, matched) : null;
  const icon = <Icon name="locate-fixed" size={16} />;
  let action = <Button variant="tertiary" size="small" startIcon={icon} onClick={onLaunch}>{t_i18n('Hunt')}</Button>;
  let hint = t_i18n('Hunt in your telemetry');
  if (lastHunt) {
    let answer = t_i18n(lastHunt.hunt_status === 'partial' ? 'Nothing seen in what could be searched' : 'No matches');
    if (result === 'seen') answer = lastHunt.saw ? t_i18n('Seen') : t_i18n('{count, plural, one {# match} other {# matches}}', { values: { count: matched ?? 0 } });
    if (result === 'no_result') answer = t_i18n(lastHunt.hunt_status === 'failed' ? 'Search failed' : 'Cancelled');
    if (result === 'pending') answer = t_i18n(isHuntWorking(lastHunt.hunt_status) ? 'Searching…' : huntStatusLabel(lastHunt.hunt_status));
    hint = `${t_i18n('Last hunted')} ${rd(lastHunt.created_at)} · ${answer}`;
    if (result === 'seen' || result === 'pending') {
      let label = lastHunt.saw ? t_i18n('Seen in last hunt') : t_i18n('{count} seen in last hunt', { values: { count: matched ?? 0 } });
      if (result === 'pending') label = t_i18n(isHuntWorking(lastHunt.hunt_status) ? 'Hunt running' : 'Hunt to approve');
      action = (
        <Button variant="tertiary" size="small" startIcon={icon} component={Link} to={`/dashboard/hunts/${lastHunt.hunt_id}/runs/${lastHunt.id}${lastHunt.saw ? `?entity=${entityId}` : ''}`}>
          {label}
        </Button>
      );
    }
  }
  return (
    <Tooltip>
      <TooltipTrigger asChild>{action}</TooltipTrigger>
      <TooltipContent side="bottom">{hint}</TooltipContent>
    </Tooltip>
  );
};

const HuntActionWithLast = ({ entityId, onLaunch }: { entityId: string; onLaunch: () => void }) => {
  const { huntRunLast } = useLazyLoadQuery<HuntButtonLastQuery>(huntButtonLastQuery, { entity_id: entityId }, { fetchPolicy: 'store-and-network' });
  return <HuntAction entityId={entityId} onLaunch={onLaunch} lastHunt={huntRunLast} />;
};

interface HuntButtonProps {
  entityId: string;
}

const HuntButton = ({ entityId }: HuntButtonProps) => {
  const { isFeatureEnable } = useHelper();
  const canHunt = useGranted([KNOWLEDGE_KNHUNT]);
  const [open, setOpen] = useState(false);
  if (!isFeatureEnable(THREAT_HUNTING_FEATURE_FLAG) || !canHunt) return null;
  return (
    <>
      <Suspense fallback={<HuntAction entityId={entityId} onLaunch={() => setOpen(true)} />}>
        <HuntActionWithLast entityId={entityId} onLaunch={() => setOpen(true)} />
      </Suspense>
      <HuntLaunchDialog open={open} inputIds={[entityId]} onClose={() => setOpen(false)} />
    </>
  );
};

export default HuntButton;
