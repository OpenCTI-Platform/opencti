import React, { Suspense, useState } from 'react';
import { graphql, useLazyLoadQuery } from 'react-relay';
import {
  Combobox,
  ComboboxChips,
  ComboboxClear,
  ComboboxContent,
  ComboboxControls,
  ComboboxField,
  ComboboxInput,
  ComboboxLabel,
  ComboboxTrigger,
  Text,
} from '@filigran/design-system';
import Button from '@common/button/Button';
import Card from '@common/card/Card';
import { ErrorBoundary } from '@components/Error';
import Loader, { LoaderVariant } from '../../../components/Loader';
import { useFormatter } from '../../../components/i18n';
import useApiMutation from '../../../utils/hooks/useApiMutation';
import { HuntSourceGroupsQuery } from './__generated__/HuntSourceGroupsQuery.graphql';
import { HuntSourceGroupsMutation } from './__generated__/HuntSourceGroupsMutation.graphql';

export const huntSourceGroupsQuery = graphql`
  query HuntSourceGroupsQuery($id: String!) {
    connector(id: $id) {
      id
      hunt_group_ids
    }
    members(entityTypes: [Group], first: 500) {
      edges {
        node {
          id
          name
        }
      }
    }
  }
`;

const huntSourceGroupsMutation = graphql`
  mutation HuntSourceGroupsMutation($id: ID!, $group_ids: [ID!]!) {
    huntSourceGroups(id: $id, group_ids: $group_ids) {
      id
      hunt_group_ids
    }
  }
`;

interface GroupOption {
  id: string;
  name: string;
}

const HuntSourceGroupsForm = ({ connectorId }: { connectorId: string }) => {
  const { t_i18n } = useFormatter();
  const { connector, members } = useLazyLoadQuery<HuntSourceGroupsQuery>(huntSourceGroupsQuery, { id: connectorId }, { fetchPolicy: 'network-only' });
  const options: GroupOption[] = (members?.edges ?? []).map(({ node }) => ({ id: node.id, name: node.name }));
  const saved = connector?.hunt_group_ids ?? [];
  const [selected, setSelected] = useState<string[]>([...saved]);
  const [commit, saving] = useApiMutation<HuntSourceGroupsMutation>(huntSourceGroupsMutation, undefined, {
    successMessage: t_i18n('Groups saved'),
  });
  const changed = JSON.stringify([...selected].sort()) !== JSON.stringify([...saved].sort());
  // A group that is not listed keeps its place: saving must not remove it silently.
  const optionOf = (id: string) => options.find((option) => option.id === id) ?? { id, name: id };

  return (
    <>
      <Combobox<GroupOption>
        multiple
        options={options}
        value={selected.map(optionOf)}
        getOptionLabel={(option) => option.name}
        isOptionEqualToValue={(a, b) => a.id === b.id}
        onValueChange={(value) => setSelected(((value ?? []) as GroupOption[]).map(({ id }) => id))}
        className="w-full"
      >
        <ComboboxLabel>{t_i18n('Groups allowed to hunt')}</ComboboxLabel>
        <ComboboxField>
          <ComboboxChips aria-label={t_i18n('Groups allowed to hunt')} />
          <ComboboxInput />
          <ComboboxControls>
            <ComboboxClear />
            <ComboboxTrigger />
          </ComboboxControls>
        </ComboboxField>
        <ComboboxContent listAriaLabel={t_i18n('Groups allowed to hunt')} />
      </Combobox>
      <Text variant="content-caption" as="p" className="my-2 text-default-secondary">
        {selected.length === 0
          ? t_i18n('No group chosen: everyone allowed to hunt can search this platform.')
          : t_i18n('Only members of these groups, among those allowed to hunt, can search this platform.')}
      </Text>
      <Button onClick={() => commit({ variables: { id: connectorId, group_ids: selected } })} disabled={!changed || saving}>
        {t_i18n('Save')}
      </Button>
    </>
  );
};

// Limits a hunt connector to some groups.
const HuntSourceGroups = ({ connectorId }: { connectorId: string }) => {
  const { t_i18n } = useFormatter();
  return (
    <div className="mb-5">
      <Card title={t_i18n('Who can hunt with this connector')}>
        <ErrorBoundary>
          <Suspense fallback={<Loader variant={LoaderVariant.inElement} />}>
            <HuntSourceGroupsForm connectorId={connectorId} />
          </Suspense>
        </ErrorBoundary>
      </Card>
    </div>
  );
};

export default HuntSourceGroups;
