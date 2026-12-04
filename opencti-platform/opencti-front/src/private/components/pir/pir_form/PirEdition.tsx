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

import React, { Suspense, useMemo } from 'react';
import { graphql, useFragment, useLazyLoadQuery } from 'react-relay';
import { FormikHelpers } from 'formik';
import Drawer from '@components/common/drawer/Drawer';
import { useFormatter } from '../../../../components/i18n';
import Loader, { LoaderVariant } from '../../../../components/Loader';
import useApiMutation from '../../../../utils/hooks/useApiMutation';
import { PirEditionUpdateMutation } from './__generated__/PirEditionUpdateMutation.graphql';
import { PirEditionFragment$data, PirEditionFragment$key } from './__generated__/PirEditionFragment.graphql';
import { PirEditionTargetsQuery } from './__generated__/PirEditionTargetsQuery.graphql';
import { PirCreationFormData, pirFormDataToUpdateInput, pirReferencedIds, type PirTargets, pirToFormData } from './pir-form-utils';
import PirCreationForm from './PirCreationForm';

const pirUpdateMutation = graphql`
  mutation PirEditionUpdateMutation($id: ID!, $input: PirUpdateInput!) {
    pirUpdate(id: $id, input: $input) {
      ...PirEditionFragment
      ...PirHeaderFragment
      ...PirOverviewDetailsFragment
    }
  }
`;

const editionFragment = graphql`
  fragment PirEditionFragment on Pir {
    id
    name
    description
    pir_type
    pir_rescan_days
    pir_filters
    pir_criteria {
      id
      name
      weight
      subject_types
      mode
      rules {
        name
        kind
        subject_side
        filters
      }
      scoring_rules {
        id
        points
        applies_to_type
        condition {
          kind
          filters
          relationship_type
          direction
          intermediate_type
          second_relationship_type
          target_ids
        }
      }
    }
    pir_rescan {
      status
    }
  }
`;

// The entities the PIR names by id (targeted sectors and locations, ends of the scoring rules), resolved at once.
const targetsQuery = graphql`
  query PirEditionTargetsQuery($filters: FilterGroup, $count: Int) {
    stixCoreObjects(filters: $filters, first: $count) {
      edges {
        node {
          id
          entity_type
          representative {
            main
          }
        }
      }
    }
  }
`;

interface PirEditionFormProps {
  pir: PirEditionFragment$data;
  onCancel: () => void;
  onSubmit: (initial: PirCreationFormData, data: PirCreationFormData, helpers: FormikHelpers<PirCreationFormData>) => void;
}

/**
 * The edit form, prefilled from the PIR with the names and types of the entities it names by id.
 *
 * @param props.pir The PIR.
 * @param props.targets The names and types of the entities the PIR names by id.
 * @param props.onCancel Closes the form without saving.
 * @param props.onSubmit Receives the loaded and the edited form data.
 */
const PirEditionFormWithTargets = ({ pir, targets, onCancel, onSubmit }: PirEditionFormProps & { targets: PirTargets }) => {
  const initialValues = useMemo(() => pirToFormData(pir, targets), [pir, targets]);
  return (
    <PirCreationForm
      mode="edit"
      initialValues={initialValues}
      onCancel={onCancel}
      onSubmit={(data, helpers) => onSubmit(initialValues, data, helpers)}
    />
  );
};

/**
 * Resolves the entities the PIR names by id in one query, then shows the edit form.
 *
 * @param props.ids The ids to resolve, at least one.
 */
const PirEditionTargetsLoader = ({ ids, ...props }: PirEditionFormProps & { ids: string[] }) => {
  const data = useLazyLoadQuery<PirEditionTargetsQuery>(targetsQuery, {
    filters: { mode: 'and', filterGroups: [], filters: [{ key: ['ids'], values: ids }] },
    count: ids.length,
  }, { fetchPolicy: 'network-only' });
  const targets = useMemo(() => Object.fromEntries((data.stixCoreObjects?.edges ?? [])
    .map(({ node }) => [node.id, { label: node.representative.main, type: node.entity_type }])), [data]);
  return <PirEditionFormWithTargets {...props} targets={targets} />;
};

interface PirEditionProps {
  isOpen: boolean;
  onClose: () => void;
  data: PirEditionFragment$key;
}

/**
 * Drawer editing a PIR with the steps of its creation, its type left out: general settings, criteria of a custom PIR,
 * scoring and review. Closing it without saving changes nothing; a failed save keeps it open with the input.
 *
 * @param props.isOpen The drawer is open.
 * @param props.onClose Closes the drawer.
 * @param props.data The PIR.
 */
const PirEdition = ({
  data,
  isOpen,
  onClose,
}: PirEditionProps) => {
  const { t_i18n } = useFormatter();
  const pir = useFragment(editionFragment, data);
  const ids = useMemo(() => pirReferencedIds(pir), [pir]);

  const [updateMutation] = useApiMutation<PirEditionUpdateMutation>(
    pirUpdateMutation,
    undefined,
    { successMessage: `${t_i18n('entity_Pir')} ${t_i18n('successfully updated')}` },
  );

  const submit = (initial: PirCreationFormData, values: PirCreationFormData, { setSubmitting }: FormikHelpers<PirCreationFormData>) => {
    updateMutation({
      variables: { id: pir.id, input: pirFormDataToUpdateInput(initial, values) },
      onCompleted: () => {
        setSubmitting(false);
        onClose();
      },
      // The error is notified by useApiMutation: the drawer stays open with the input, Save can be tried again.
      onError: () => {
        setSubmitting(false);
      },
    });
  };

  return (
    <Drawer
      title={t_i18n('Update a requirement')}
      open={isOpen}
      onClose={onClose}
      size="large"
      disableBackdropClose
    >
      {({ onClose: close }) => (
        <Suspense fallback={<Loader variant={LoaderVariant.inElement} />}>
          {ids.length > 0
            ? <PirEditionTargetsLoader pir={pir} ids={ids} onCancel={close} onSubmit={submit} />
            : <PirEditionFormWithTargets pir={pir} targets={{}} onCancel={close} onSubmit={submit} />}
        </Suspense>
      )}
    </Drawer>
  );
};

export default PirEdition;
