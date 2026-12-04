/*
Copyright (c) 2021-2025 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is
licensed under the OpenCTI Enterprise Edition License (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

https://github.com/OpenCTI-Platform/opencti/blob/master/LICENSE

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
*/

import { graphql, useFragment } from 'react-relay';
import { useEffect, useRef, useState } from 'react';
import { interval } from 'rxjs';
import { Stack } from '@mui/material';
import { Alert, Button, Text, Tooltip, TooltipContent, TooltipTrigger } from '@filigran/design-system';
import FormAuthorizedMembersDialog from '@components/common/form/FormAuthorizedMembersDialog';
import PirPopover from './PirPopover';
import PirEdition from './pir_form/PirEdition';
import { PirHeaderFragment$key } from './__generated__/PirHeaderFragment.graphql';
import { useFormatter } from '../../../components/i18n';
import Breadcrumbs from '../../../components/Breadcrumbs';
import { PirEditionFragment$key } from './pir_form/__generated__/PirEditionFragment.graphql';
import { authorizedMembersToOptions, useGetCurrentUserAccessRight } from '../../../utils/authorizedMembers';
import { PIRAPI_PIRUPDATE, SETTINGS_SETACCESSES } from '../../../utils/hooks/useGranted';
import Security from '../../../utils/Security';
import TitleMainEntity from '../../../components/common/typography/TitleMainEntity';
import { fetchQuery } from '../../../relay/environment';
import { TEN_SECONDS } from '../../../utils/Time';
import { isPirCheckActive, pirCheckBannerText } from './pir-page-utils';
import { PirHeaderCheckQuery } from './__generated__/PirHeaderCheckQuery.graphql';

const headerFragment = graphql`
  fragment PirHeaderFragment on Pir {
    id
    name
    updated_at
    pir_rescan_days
    pir_rescan {
      status
      requested_at
      started_at
    }
    creators {
      id
      name
      entity_type
    }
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
    ...PirPopoverFragment
  }
`;

// Reads the PIR again while it checks its look-back period, so the banner and the Update button follow the check,
// and the decisions it left in the queue are known.
const pirHeaderCheckQuery = graphql`
  query PirHeaderCheckQuery($id: ID!) {
    pir(id: $id) {
      id
      queue_messages
      ...PirHeaderFragment
    }
  }
`;

// Once the check is over, the queue is read at most this many times before the page is refreshed anyway.
const QUEUE_DRAIN_MAX_TICKS = 30;

const pirHeaderEditAuthorizedMembersMutation = graphql`
  mutation PirHeaderEditAuthorizedMembersMutation($id: ID!, $input: [MemberAccessInput!]!) {
    pirEditAuthorizedMembers(id: $id, input: $input) {
      ...PirHeaderFragment
    }
  }
`;

interface PirHeaderProps {
  data: PirHeaderFragment$key;
  editionData: PirEditionFragment$key;
  // Called once a check is over and the decisions it queued are applied: the counts of the page can be read again.
  onCheckDone?: () => void;
}

const PirHeader = ({ data, editionData, onCheckDone }: PirHeaderProps) => {
  const { t_i18n, nsdt } = useFormatter();
  const pir = useFragment(headerFragment, data);
  const { name, id, authorizedMembers, creators, currentUserAccessRight } = pir;
  const { canManage, canEdit } = useGetCurrentUserAccessRight(currentUserAccessRight);

  const [isEditionOpen, setIsEditionOpen] = useState(false);

  // Updating the PIR waits for the end of its look-back check, read again every 10 seconds until then.
  const isChecking = isPirCheckActive(pir.pir_rescan?.status);
  const checkBanner = pirCheckBannerText(pir.pir_rescan, pir.pir_rescan_days, t_i18n, nsdt);
  // The check just ended: the reads go on until the queue holds no decision, then the page counts are refreshed.
  const [isDraining, setIsDraining] = useState(false);
  const wasChecking = useRef(isChecking);
  useEffect(() => {
    if (wasChecking.current && !isChecking) setIsDraining(true);
    wasChecking.current = isChecking;
  }, [isChecking]);
  const onCheckDoneRef = useRef(onCheckDone);
  onCheckDoneRef.current = onCheckDone;
  useEffect(() => {
    if (!isChecking && !isDraining) return undefined;
    // A tick is skipped while the previous read is still in flight; a failed read waits for the next tick.
    let inFlight = false;
    let drainTicks = 0;
    const read = () => {
      if (inFlight) return;
      inFlight = true;
      fetchQuery<PirHeaderCheckQuery>(pirHeaderCheckQuery, { id }, { fetchPolicy: 'network-only' }).toPromise()
        .then((result) => {
          if (!isDraining) return;
          drainTicks += 1;
          if ((result?.pir?.queue_messages ?? 0) === 0 || drainTicks >= QUEUE_DRAIN_MAX_TICKS) {
            setIsDraining(false);
            onCheckDoneRef.current?.();
          }
        })
        .catch(() => undefined)
        .finally(() => {
          inFlight = false;
        });
    };
    if (isDraining) read();
    const subscription = interval(TEN_SECONDS).subscribe(read);
    return () => subscription.unsubscribe();
  }, [isChecking, isDraining, id]);

  const breadcrumb = [
    { label: t_i18n('PIR'), link: '/dashboard/pirs' },
    { label: name, current: true },
  ];

  return (
    <>
      <Breadcrumbs elements={breadcrumb} />

      <Stack
        direction="row"
        sx={{
          alignItems: 'center',
          gap: 1,
          marginBottom: 1,
        }}
      >
        <TitleMainEntity sx={{ flex: 1 }}>
          {name}
        </TitleMainEntity>

        <Security needs={[PIRAPI_PIRUPDATE]} hasAccess={canEdit}>
          <>
            <div style={{ display: 'flex', gap: 8 }}>
              <Security matchAll needs={[PIRAPI_PIRUPDATE, SETTINGS_SETACCESSES]} hasAccess={canManage}>
                <FormAuthorizedMembersDialog
                  id={id}
                  owner={creators?.[0]}
                  mutation={pirHeaderEditAuthorizedMembersMutation}
                  authorizedMembers={authorizedMembersToOptions(authorizedMembers)}
                  canDeactivate={false}
                  // PIRs are viewable by everyone by default, the line must stay visible to remove it
                  showAllMembersLine
                  customInfoMessage={t_i18n('info_authorizedmembers_pir')}
                />
              </Security>

              <Security needs={[PIRAPI_PIRUPDATE]} hasAccess={canManage}>
                <PirPopover data={pir} />
              </Security>
            </div>

            {isChecking
              ? (
                  <Tooltip>
                    <TooltipTrigger asChild>
                      <span>
                        <Button disabled aria-label={t_i18n('Update')}>
                          {t_i18n('Update')}
                        </Button>
                      </span>
                    </TooltipTrigger>
                    <TooltipContent>
                      {t_i18n('You can update the PIR once the check finishes')}
                    </TooltipContent>
                  </Tooltip>
                )
              : (
                  <>
                    <Text as="span" variant="content-caption">
                      {t_i18n('Last updated {date}', { values: { date: nsdt(pir.updated_at) } })}
                    </Text>
                    <Button
                      onClick={() => setIsEditionOpen(true)}
                      aria-label={t_i18n('Update')}
                    >
                      {t_i18n('Update')}
                    </Button>
                  </>
                )}
          </>
        </Security>
      </Stack>

      {checkBanner && (
        <Alert severity="info" title={checkBanner} style={{ marginBottom: 16 }} />
      )}

      <PirEdition
        isOpen={isEditionOpen}
        onClose={() => setIsEditionOpen(false)}
        data={editionData}
      />
    </>
  );
};

export default PirHeader;
