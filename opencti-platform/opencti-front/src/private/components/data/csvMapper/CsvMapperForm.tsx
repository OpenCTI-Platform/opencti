import React, { FunctionComponent, useEffect, useState } from 'react';
import { IconButton, Radio, RadioGroup, Tooltip, TooltipContent } from '@filigran/design-system';
import TooltipTrigger from '../../../../components/common/tooltip/TooltipTrigger';
import { Field, FieldArray, Form, Formik } from 'formik';
import Button from '@common/button/Button';
import * as Yup from 'yup';
import { Typography } from '@mui/material';
import { Add } from '@mui/icons-material';
import { InformationOutline } from 'mdi-material-ui';
import { styled, useTheme } from '@mui/material/styles';
import { FormikHelpers } from 'formik/dist/types';
import CsvMapperRepresentationForm, { RepresentationFormEntityOption } from '@components/data/csvMapper/representations/CsvMapperRepresentationForm';
import { CsvMapperFormData } from '@components/data/csvMapper/CsvMapper';
import { formDataToCsvMapper } from '@components/data/csvMapper/CsvMapperUtils';
import { CsvMapperProvider } from '@components/data/csvMapper/CsvMapperContext';
import { useFormatter } from '../../../../components/i18n';
import type { Theme } from '../../../../components/Theme';
import TextField from '../../../../components/TextField';
import SwitchField from '../../../../components/fields/SwitchField';
import useAuth from '../../../../utils/hooks/useAuth';
import { representationInitialization } from './representations/RepresentationUtils';
import CsvMapperTestDialog from './CsvMapperTestDialog';
import FormButtonContainer from '@common/form/FormButtonContainer';

const Centered = styled('div')({
  display: 'flex',
  alignItems: 'center',
});

const Section = styled('div')({
  marginTop: 20,
});

const CenteredSection = styled('div')({
  display: 'flex',
  alignItems: 'center',
  marginTop: 20,
});

const RepresentationContainer = styled('div')({
  marginTop: 20,
  display: 'flex',
});

const csvMapperValidation = (t_i18n: (s: string) => string) => Yup.object().shape({
  name: Yup.string().trim().required(t_i18n('This field is required')),
  has_header: Yup.boolean().required(t_i18n('This field is required')),
  separator: Yup.string().trim().required(t_i18n('This field is required')),
  skipLineChar: Yup.string().max(1),
});

interface CsvMapperFormProps {
  csvMapper: CsvMapperFormData;
  onSubmit: (
    values: CsvMapperFormData,
    formikHelpers: FormikHelpers<CsvMapperFormData>,
  ) => void;
  isDuplicated?: boolean;
}

const CsvMapperForm: FunctionComponent<CsvMapperFormProps> = ({ csvMapper, onSubmit, isDuplicated }) => {
  const { t_i18n } = useFormatter();
  const theme = useTheme<Theme>();

  // accordion state
  const [open, setOpen] = useState(false);

  // extracting available entities and relationships types from schema
  const { schema } = useAuth();
  const [availableEntityTypes, setAvailableEntityTypes] = useState<
    RepresentationFormEntityOption[]
  >([]);
  const [availableRelationshipTypes, setAvailableRelationshipTypes] = useState<
    RepresentationFormEntityOption[]
  >([]);

  // load the available types once in state
  useEffect(() => {
    const { sdos, scos, smos, scrs } = schema;
    const entityTypes = sdos
      .map((sdo) => ({
        ...sdo,
        value: sdo.id,
        type: 'entity_Stix-Domain-Objects',
      }))
      .concat(
        scos.map((sco) => ({
          ...sco,
          value: sco.id,
          type: 'entity_Stix-Cyber-Observables',
        })),
      )
      .concat(
        smos.map((smo) => ({
          ...smo,
          value: smo.id,
          type: 'entity_Stix-Meta-Objects',
        })),
      );
    const relationshipTypes = scrs
      .map((scr) => ({
        ...scr,
        value: scr.id,
        type: 'entity_Stix-Core-Relationship',
      })).concat({
        id: 'stix-sighting-relationship',
        label: 'stix-sighting-relationship',
        value: 'stix-sighting-relationship',
        type: 'entity_stix-sighting-relationship',
      });

    setAvailableEntityTypes(entityTypes);
    setAvailableRelationshipTypes(relationshipTypes);
  }, [schema]);

  // -- EVENTS --

  const onAddEntityRepresentation = (
    setFieldValue: FormikHelpers<CsvMapperFormData>['setFieldValue'],
    values: CsvMapperFormData,
  ) => {
    setFieldValue('entity_representations', [
      ...values.entity_representations,
      representationInitialization('entity'),
    ]);
  };
  const onAddRelationshipRepresentation = (
    setFieldValue: FormikHelpers<CsvMapperFormData>['setFieldValue'],
    values: CsvMapperFormData,
  ) => {
    // always added at the end
    setFieldValue('relationship_representations', [
      ...values.relationship_representations,
      representationInitialization('relationship'),
    ]);
  };

  const getButtonText = () => {
    if (isDuplicated) {
      return t_i18n('Duplicate');
    }
    if (csvMapper.id) {
      return t_i18n('Update');
    }
    return t_i18n('Create');
  };

  // -- ERRORS --
  // on edit mode, csvMapper.errors might be set; on create mode backend validation is not done yet so error is null
  const [hasError, setHasError] = useState<boolean>(
    !!csvMapper.errors?.length
    || (csvMapper.entity_representations.length === 0 && csvMapper.relationship_representations.length === 0),
  );
  let errors: Map<string, string> = new Map();
  const handleRepresentationErrors = (key: string, value: boolean) => {
    errors = { ...errors, [key]: value };
    setHasError(Object.values(errors).filter((v) => v).length > 0);
  };
  return (
    <CsvMapperProvider>
      <Formik<CsvMapperFormData>
        enableReinitialize
        initialValues={csvMapper}
        validationSchema={csvMapperValidation(t_i18n)}
        onSubmit={onSubmit}
      >
        {({ submitForm, isSubmitting, setFieldValue, values }) => {
          return (
            <Form>
              <Field
                component={TextField}
                variant="outlined"
                name="name"
                label={t_i18n('Name')}
                fullWidth
              />
              <CenteredSection style={{ gap: theme.spacing(0.5) }}>
                <Field
                  component={SwitchField}
                  type="checkbox"
                  name="has_header"
                  label={t_i18n('My CSV file contains headers')}
                />
                <Tooltip>
                  <TooltipTrigger asChild>
                    <InformationOutline
                      fontSize="small"
                      color="primary"
                      style={{ cursor: 'default' }}
                      sx={{ position: 'relative', top: '-2px' }}
                    />
                  </TooltipTrigger>
                  <TooltipContent>
                    {t_i18n(
                      'If this option is selected, we will skip the first line of your CSV file',
                    )}
                  </TooltipContent>
                </Tooltip>
              </CenteredSection>
              <Section>
                <Typography>{t_i18n('CSV separator')}</Typography>
                <Centered style={{ marginTop: theme.spacing(1) }}>
                  <RadioGroup
                    aria-label="CSV separator"
                    name="separator"
                    orientation="horizontal"
                    value={values.separator}
                    onValueChange={(value) => setFieldValue('separator', value)}
                  >
                    <Radio value="," label={t_i18n('Comma')} />
                    <Radio value=";" label={t_i18n('Semicolon')} />
                    <Radio value="|" label={t_i18n('Pipe')} />
                  </RadioGroup>
                </Centered>
              </Section>
              <Section>
                <Field
                  component={TextField}
                  name="skip_line_char"
                  label={t_i18n('Char to escape line')}
                  infoTooltip={(
                    <Tooltip>
                      <TooltipTrigger asChild>
                        <InformationOutline
                          fontSize="small"
                          color="primary"
                          style={{ cursor: 'default' }}
                        />
                      </TooltipTrigger>
                      <TooltipContent>
                        {t_i18n(
                          'Every line that begins with this character will be skipped during parsing (for example: #).',
                        )}
                      </TooltipContent>
                    </Tooltip>
                  )}
                />
              </Section>

              <CenteredSection>
                <Typography variant="h3" sx={{ m: 0 }}>
                  {t_i18n('Representations for entity')}
                </Typography>
                <IconButton
                  variant="default"
                  priority="tertiary"
                  aria-label="Add"
                  onClick={() => onAddEntityRepresentation(setFieldValue, values)
                  }
                  icon={<Add fontSize="small" />}
                />
              </CenteredSection>
              <FieldArray
                name="entity_representations"
                render={(arrayHelpers) => (
                  <>
                    {values.entity_representations.map((_, idx) => (
                      <RepresentationContainer
                        key={`entity-${idx}`}
                      >
                        <Field
                          component={CsvMapperRepresentationForm}
                          name={`entity_representations[${idx}]`}
                          index={idx}
                          availableTypes={availableEntityTypes}
                          handleRepresentationErrors={handleRepresentationErrors}
                          prefixLabel="entity_"
                          onDelete={() => arrayHelpers.remove(idx)}
                        />
                      </RepresentationContainer>
                    ))}
                  </>
                )}
              />

              <CenteredSection>
                <Typography variant="h3" sx={{ m: 0 }}>
                  {t_i18n('Representations for relationship')}
                </Typography>
                <IconButton
                  variant="default"
                  priority="tertiary"
                  aria-label="Add"
                  onClick={() => onAddRelationshipRepresentation(setFieldValue, values)
                  }
                  icon={<Add fontSize="small" />}
                />
              </CenteredSection>
              <FieldArray
                name="relationship_representations"
                render={(arrayHelpers) => (
                  <>
                    {values.relationship_representations.map((_, idx) => (
                      <RepresentationContainer
                        key={`relationship-${idx}`}
                      >
                        <Field
                          component={CsvMapperRepresentationForm}
                          name={`relationship_representations[${idx}]`}
                          index={idx}
                          availableTypes={availableRelationshipTypes}
                          handleRepresentationErrors={handleRepresentationErrors}
                          prefixLabel="relationship_"
                          onDelete={() => arrayHelpers.remove(idx)}
                        />
                      </RepresentationContainer>
                    ))}
                  </>
                )}
              />

              <FormButtonContainer>
                <Button
                  variant="secondary"
                  onClick={() => setOpen(true)}
                  disabled={hasError}
                >
                  {t_i18n('Test')}
                </Button>
                <Button
                  onClick={submitForm}
                  disabled={isSubmitting}
                >
                  {getButtonText()}
                </Button>
              </FormButtonContainer>

              <CsvMapperTestDialog
                open={open}
                onClose={() => setOpen(false)}
                configuration={JSON.stringify(formDataToCsvMapper(values))}
              />
            </Form>
          );
        }}
      </Formik>
    </CsvMapperProvider>
  );
};

export default CsvMapperForm;
