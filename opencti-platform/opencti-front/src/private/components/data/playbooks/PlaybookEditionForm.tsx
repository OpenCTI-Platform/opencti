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

import React, { FunctionComponent } from 'react';
import { graphql, PreloadedQuery, useFragment, usePreloadedQuery } from 'react-relay';
import { Field, Form, Formik } from 'formik';
import * as Yup from 'yup';
import { PlaybookEditionFormQuery } from '@components/data/playbooks/__generated__/PlaybookEditionFormQuery.graphql';
import { PlaybookEditionForm_playbook$key } from '@components/data/playbooks/__generated__/PlaybookEditionForm_playbook.graphql';
import { useFormatter } from '../../../../components/i18n';
import TextField from '../../../../components/TextField';
import SwitchField from '../../../../components/fields/SwitchField';
import useApiMutation from '../../../../utils/hooks/useApiMutation';

export const playbookEditionFormQuery = graphql`
  query PlaybookEditionFormQuery($id: String!) {
    playbook(id: $id) {
      id
      ...PlaybookEditionForm_playbook
    }
  }
`;

const playbookEditionFragment = graphql`
  fragment PlaybookEditionForm_playbook on Playbook {
    id
    name
    description
    playbook_running
    playbook_debug
    playbook_definition
  }
`;

export const playbookMutationFieldPatch = graphql`
  mutation PlaybookEditionFormFieldPatchMutation($id: ID!, $input: [EditInput!]!) {
    playbookFieldPatch(id: $id, input: $input) {
      ...PlaybookEditionForm_playbook
    }
  }
`;

interface PlaybookEditionFormData {
  name: string;
  description: string | null | undefined;
  playbook_debug: boolean;
}

interface PlaybookEditionFormProps {
  queryRef: PreloadedQuery<PlaybookEditionFormQuery>;
}

const PlaybookEditionForm: FunctionComponent<PlaybookEditionFormProps> = ({ queryRef }) => {
  const { playbook } = usePreloadedQuery<PlaybookEditionFormQuery>(playbookEditionFormQuery, queryRef);
  const playbookData = useFragment<PlaybookEditionForm_playbook$key>(playbookEditionFragment, playbook);
  if (!playbookData) return null;

  const { t_i18n } = useFormatter();
  const initialValues: PlaybookEditionFormData = {
    name: playbookData.name,
    description: playbookData.description,
    playbook_debug: playbookData.playbook_debug ?? false,
  };

  const playbookValidation = Yup.object().shape({
    name: Yup.string().required(t_i18n('This field is required')),
    description: Yup.string().nullable(),
  });

  const [commitUpdate] = useApiMutation(playbookMutationFieldPatch);

  const handleSubmitField = (name: string, value: string) => {
    playbookValidation
      .validateAt(name, { [name]: value })
      .then(() => {
        commitUpdate({
          variables: {
            id: playbookData.id,
            input: { key: name, value: value || '' },
          },
        });
      })
      .catch(() => false);
  };

  return (
    <Formik
      enableReinitialize={true}
      initialValues={initialValues}
      validationSchema={playbookValidation}
      onSubmit={() => {}}
    >
      {() => (
        <Form>
          <Field
            component={TextField}
            variant="outlined"
            name="name"
            label={t_i18n('Name')}
            fullWidth={true}
            onSubmit={handleSubmitField}
          />
          <Field
            component={TextField}
            variant="outlined"
            name="description"
            label={t_i18n('Description')}
            fullWidth={true}
            className="mt-5"
            onSubmit={handleSubmitField}
          />
          {/* Runtime debug logs of this playbook (no restart): every event it receives is logged with the match result */}
          <Field
            component={SwitchField}
            type="checkbox"
            name="playbook_debug"
            label={t_i18n('Debug logs')}
            tooltip="Log every event this playbook receives, with whether its entry matched and why, in the platform logs"
            containerstyle={{ marginTop: 20 }}
            onChange={(_: string, value: string) => {
              commitUpdate({
                variables: {
                  id: playbookData.id,
                  input: { key: 'playbook_debug', value: [value] },
                },
              });
            }}
          />
        </Form>
      )}
    </Formik>
  );
};

export default PlaybookEditionForm;
