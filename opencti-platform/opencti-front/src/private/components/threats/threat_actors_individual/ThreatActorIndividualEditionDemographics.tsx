import React from 'react';
import { Field, Form, Formik } from 'formik';
import { graphql, useFragment } from 'react-relay';
import * as Yup from 'yup';
import CountryField from '@components/common/form/CountryField';
import {
  ThreatActorIndividualEditionOverviewFocus,
  ThreatActorIndividualMutationRelationDelete,
  threatActorIndividualRelationAddMutation,
} from '@components/threats/threat_actors_individual/ThreatActorIndividualEditionOverview';
import { GenericContext } from '../../common/model/GenericContextModel';
import { useFormatter } from '../../../../components/i18n';
import { FieldOption, fieldSpacingContainerStyle } from '../../../../utils/field';
import { commitMutation, defaultCommitMutation } from '../../../../relay/environment';
import { SubscriptionFocus } from '../../../../components/Subscription';
import MarkdownField from '../../../../components/fields/markdownField/MarkdownField';
import CommitMessage from '../../common/form/CommitMessage';
import { buildCalendarDate } from '../../../../utils/Time';
import { ThreatActorIndividualEditionDemographics_ThreatActorIndividual$key } from './__generated__/ThreatActorIndividualEditionDemographics_ThreatActorIndividual.graphql';
import { EditOperation } from './__generated__/ThreatActorIndividualEditionDetailsFieldPatchMutation.graphql';
import OpenVocabField from '../../common/form/OpenVocabField';
import { isEmptyField } from '../../../../utils/utils';
import DatePickerField from '../../../../components/DatePickerField';
import useFormEditor, { GenericData } from '../../../../utils/hooks/useFormEditor';
import { useDynamicSchemaEditionValidation, useIsMandatoryAttribute, yupShapeConditionalRequired } from '../../../../utils/hooks/useEntitySettings';
import AlertConfidenceForEntity from '../../../../components/AlertConfidenceForEntity';

const threatActorIndividualEditionDemographicsFocus = graphql`
  mutation ThreatActorIndividualEditionDemographicsFocusMutation(
    $id: ID!
    $input: EditContext!
  ) {
    threatActorIndividualContextPatch(id: $id, input: $input) {
      id
    }
  }
`;

const threatActorIndividualMutationFieldPatch = graphql`
  mutation ThreatActorIndividualEditionDemographicsFieldPatchMutation(
    $id: ID!
    $input: [EditInput]!
  ) {
    threatActorIndividualFieldPatch(id: $id, input: $input) {
      ...ThreatActorIndividualEditionDemographics_ThreatActorIndividual
      ...ThreatActorIndividual_ThreatActorIndividual
    }
  }
`;

const threatActorIndividualEditionDemographicsFragment = graphql`
  fragment ThreatActorIndividualEditionDemographics_ThreatActorIndividual on ThreatActorIndividual {
    id
    date_of_birth
    gender
    marital_status
    job_title
    confidence
    entity_type
    bornIn {
      id
      name
    }
    ethnicity {
      id
      name
    }
    objectMarking {
      id
      definition_type
      definition
      x_opencti_order
      x_opencti_color
    }
  }
`;

const THREAT_ACTOR_INDIVIDUAL_TYPE = 'Threat-Actor-Individual';

interface ThreatActorIndividualEditionDemographicsComponentProps {
  threatActorIndividualRef: ThreatActorIndividualEditionDemographics_ThreatActorIndividual$key;
  enableReferences: boolean;
  context?: readonly (GenericContext | null)[] | null;
}

const ThreatActorIndividualEditionDemographicsComponent = ({
  threatActorIndividualRef,
  enableReferences,
  context,
}: ThreatActorIndividualEditionDemographicsComponentProps) => {
  const { t_i18n } = useFormatter();
  const threatActorIndividual = useFragment(
    threatActorIndividualEditionDemographicsFragment,
    threatActorIndividualRef,
  );

  const { mandatoryAttributes } = useIsMandatoryAttribute(THREAT_ACTOR_INDIVIDUAL_TYPE);
  const basicShape = yupShapeConditionalRequired({
    date_of_birth: Yup.date()
      .nullable()
      .typeError(t_i18n('The value must be a date (yyyy-MM-dd)')),
    gender: Yup.string().nullable().typeError(t_i18n('The value must be a string')),
    marital_status: Yup.string()
      .nullable()
      .typeError(t_i18n('The value must be a string')),
    job_title: Yup.string().nullable().max(250, t_i18n('The value is too long')),
    bornIn: Yup.object().nullable(),
    ethnicity: Yup.object().nullable(),
  }, mandatoryAttributes);
  const threatActorIndividualValidator = useDynamicSchemaEditionValidation(
    mandatoryAttributes,
    basicShape,
  );

  const queries = {
    fieldPatch: threatActorIndividualMutationFieldPatch,
    relationAdd: threatActorIndividualRelationAddMutation,
    relationDelete: ThreatActorIndividualMutationRelationDelete,
    editionFocus: ThreatActorIndividualEditionOverviewFocus,
  };

  const editor = useFormEditor(
    threatActorIndividual as GenericData,
    enableReferences,
    queries,
    threatActorIndividualValidator,
  );

  const handleChangeFocus = (name: string) => commitMutation({
    ...defaultCommitMutation,
    mutation: threatActorIndividualEditionDemographicsFocus,
    variables: {
      id: threatActorIndividual.id,
      input: {
        focusOn: name,
      },
    },
  });

  const handleSubmitField = (
    name: string,
    value: string | string[] | FieldOption | null,
    operation: EditOperation = 'replace',
  ) => {
    threatActorIndividualValidator
      .validateAt(name, { [name]: value })
      .then(() => {
        let finalValue = value;
        if (name === 'bornIn' || name === 'ethnicity') {
          // A cleared country is sent as null, as the createdBy ref is, so the
          // backend removes the relation instead of resolving an empty id.
          finalValue = (value as FieldOption | null)?.value || null;
        }
        editor.fieldPatch({
          variables: {
            id: threatActorIndividual.id,
            input: {
              key: name,
              value: Array.isArray(finalValue) ? finalValue : [finalValue],
              operation,
            },
          },
        });
      })
      .catch(() => false);
  };

  const initialValues = {
    date_of_birth: buildCalendarDate(threatActorIndividual.date_of_birth),
    gender: threatActorIndividual.gender,
    marital_status: threatActorIndividual.marital_status,
    job_title: threatActorIndividual.job_title,
    bornIn: threatActorIndividual.bornIn
      ? { label: threatActorIndividual.bornIn.name, value: threatActorIndividual.bornIn.id }
      : null,
    ethnicity: threatActorIndividual.ethnicity
      ? { label: threatActorIndividual.ethnicity.name, value: threatActorIndividual.ethnicity.id }
      : null,
  };

  return (
    <div>
      <Formik
        enableReinitialize={true}
        initialValues={initialValues}
        validationSchema={threatActorIndividualValidator}
        validateOnChange={true}
        validateOnBlur={true}
        onSubmit={() => { }}
      >
        {({ submitForm, isSubmitting, setFieldValue, isValid, dirty }) => (
          <div>
            <Form>
              <AlertConfidenceForEntity entity={threatActorIndividual} />
              <CountryField
                id="PlaceOfBirth"
                name="bornIn"
                label={t_i18n('Place of Birth')}
                required={(mandatoryAttributes.includes('bornIn'))}
                containerStyle={fieldSpacingContainerStyle}
                onChange={(name, value) => {
                  setFieldValue(name, value);
                  handleSubmitField(name, isEmptyField(value) ? null : value);
                }}
              />
              <CountryField
                id="Ethnicity"
                name="ethnicity"
                label={t_i18n('Ethnicity')}
                required={(mandatoryAttributes.includes('ethnicity'))}
                containerStyle={fieldSpacingContainerStyle}
                onChange={(name, value) => {
                  setFieldValue(name, value);
                  handleSubmitField(name, isEmptyField(value) ? null : value);
                }}
              />
              <Field
                component={DatePickerField}
                name="date_of_birth"
                id="DateOfBirth"
                onFocus={handleChangeFocus}
                onSubmit={handleSubmitField}
                textFieldProps={{
                  label: t_i18n('Date of Birth'),
                  variant: 'outlined',
                  fullWidth: true,
                  style: { marginTop: 20 },
                  helperText: (
                    <SubscriptionFocus
                      context={context}
                      fieldName="date_of_birth"
                    />
                  ),
                }}
              />
              <OpenVocabField
                name="marital_status"
                label={t_i18n('Marital Status')}
                required={(mandatoryAttributes.includes('marital_status'))}
                type="marital_status_ov"
                variant="edit"
                onChange={(name, value) => setFieldValue(name, value)}
                onFocus={handleChangeFocus}
                onSubmit={handleSubmitField}
                containerStyle={fieldSpacingContainerStyle}
                multiple={false}
                editContext={context}
              />
              <OpenVocabField
                name="gender"
                label={t_i18n('Gender')}
                required={(mandatoryAttributes.includes('gender'))}
                type="gender_ov"
                variant="edit"
                onChange={(name, value) => setFieldValue(name, value)}
                onFocus={handleChangeFocus}
                onSubmit={handleSubmitField}
                containerStyle={fieldSpacingContainerStyle}
                multiple={false}
                editContext={context}
              />
              <Field
                component={MarkdownField}
                name="job_title"
                id="job_title"
                label={t_i18n('Job Title')}
                required={(mandatoryAttributes.includes('job_title'))}
                fullWidth={true}
                multiline={false}
                rows="1"
                uploadEntityId={threatActorIndividual.id}
                style={{ marginTop: 20 }}
                onFocus={handleChangeFocus}
                onSubmit={handleSubmitField}
                helperText={
                  <SubscriptionFocus context={context} fieldName="Job Title" />
                }
              />
              {enableReferences && (
                <CommitMessage
                  submitForm={submitForm}
                  disabled={isSubmitting || !isValid || !dirty}
                  setFieldValue={setFieldValue}
                  open={false}
                  values={[]}
                  id={threatActorIndividual.id}
                />
              )}
            </Form>
          </div>
        )}
      </Formik>
    </div>
  );
};

export default ThreatActorIndividualEditionDemographicsComponent;
