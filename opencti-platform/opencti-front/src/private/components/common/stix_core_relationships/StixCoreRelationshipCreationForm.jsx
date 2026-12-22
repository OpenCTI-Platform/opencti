import React from 'react';
import { Field, Form } from 'formik';
import { ArrowRightAlt } from '@mui/icons-material';
import { styled } from '@mui/material/styles';
import Button from '@common/button/Button';
import * as Yup from 'yup';
import * as R from 'ramda';
import SelectFieldFds, { SelectItem } from '../../../../components/fields/SelectFieldFds';
import ConfidenceField from '../form/ConfidenceField';
import { fieldSpacingContainerStyle } from '../../../../utils/field';
import DatePickerField from '../../../../components/fields/DatePickerField';
import MarkdownField from '../../../../components/fields/markdownField/MarkdownField';
import { hasKillChainPhase } from '../../../../utils/Relation';
import KillChainPhasesField from '../form/KillChainPhasesField';
import CreatedByField from '../form/CreatedByField';
import ObjectMarkingField from '../form/ObjectMarkingField';
import { isNone, useFormatter } from '../../../../components/i18n';
import { ExternalReferencesField } from '../form/ExternalReferencesField';
import { itemColor } from '../../../../utils/Colors';
import ItemIcon from '../../../../components/ItemIcon';
import { useSchemaCreationValidation } from '../../../../utils/hooks/useEntitySettings';
import useDefaultValues from '../../../../utils/hooks/useDefaultValues';
import { getMainRepresentative } from '../../../../utils/defaultRepresentatives';
import { minutesBefore, now } from '../../../../utils/Time';
import CoverageInformationField from '../form/CoverageInformationField';
import FormButtonContainer from '../../../../components/common/form/FormButtonContainer';
import CustomFieldsFormik from '../custom_fields/CustomFieldsFormik';
import CustomFieldValuesCreation from '../custom_fields/CustomFieldValuesCreation';

const ContainerRelation = styled('div')({
  padding: '10px 20px 20px 20px',
});

const Item = styled('div')({
  position: 'absolute',
  width: 180,
  height: 80,
  borderRadius: 10,
});

const ItemHeader = styled('div')({
  padding: '10px 0',
});

const ItemIconContainer = styled('div')({
  position: 'absolute',
  top: 8,
  left: 5,
  fontSize: 8,
});

const ItemType = styled('div')(({ theme }) => ({
  width: '100%',
  textAlign: 'center',
  color: theme.palette.text.primary,
  fontSize: 11,
}));

const ItemContent = styled('div')(({ theme }) => ({
  width: '100%',
  height: 40,
  maxHeight: 40,
  lineHeight: '40px',
  color: theme.palette.text.primary,
  textAlign: 'center',
}));

const ItemName = styled('span')({
  display: 'inline-block',
  lineHeight: 1,
  fontSize: 12,
  verticalAlign: 'middle',
  textOverflow: 'ellipsis',
  maxWidth: 180,
  whiteSpace: 'nowrap',
  overflow: 'hidden',
  padding: 8,
});

const RelationCreate = styled('div')({
  position: 'relative',
  height: 100,
});

const Middle = styled('div')(({ theme }) => ({
  margin: '0 auto',
  width: 200,
  textAlign: 'center',
  padding: 0,
  color: theme.palette.text.primary,
}));

export const stixCoreRelationshipBasicShape = (t, isCoverage = false) => {
  const baseSchema = {
    relationship_type: Yup.string().required(t('This field is required')),
    confidence: Yup.number().nullable(),
    start_time: Yup.date()
      .typeError(t('The value must be a datetime (yyyy-MM-dd hh:mm (a|p)m)'))
      .nullable(),
    stop_time: Yup.date()
      .min(Yup.ref('start_time'), "The end date can't be before start date")
      .typeError(t('The value must be a datetime (yyyy-MM-dd hh:mm (a|p)m)'))
      .nullable(),
    description: Yup.string().nullable(),
  };

  if (isCoverage) {
    return {
      ...baseSchema,
      coverage_last_result: Yup.date()
        .typeError(t('The value must be a datetime (yyyy-MM-dd hh:mm (a|p)m)'))
        .nullable(),
      coverage_information: Yup.array().of(
        Yup.object().shape({
          coverage_name: Yup.string().required(t('This field is required')),
          coverage_score: Yup.number()
            .required(t('This field is required'))
            .min(0, t('Score must be at least 0'))
            .max(100, t('Score must be at most 100')),
        }),
      ).nullable(),
    };
  }

  return baseSchema;
};

const STIX_CORE_RELATIONSHIP_TYPE = 'stix-core-relationship';

const StixCoreRelationshipCreationForm = ({
  fromEntities,
  // Can be empty if the targets are resolved later (ex: in backend by filters).
  toEntities,
  // Type displayed when toEntities is empty.
  toEntityType = 'Stix-Core-Object',
  relationshipTypes,
  handleReverseRelation,
  handleResetSelection,
  onSubmit,
  handleClose,
  defaultConfidence,
  defaultStartTime,
  defaultStopTime,
  defaultCreatedBy,
  defaultMarkingDefinitions,
  isCoverage = false,
}) => {
  const { t_i18n } = useFormatter();
  const stixCoreRelationshipValidator = useSchemaCreationValidation(STIX_CORE_RELATIONSHIP_TYPE, stixCoreRelationshipBasicShape(t_i18n, isCoverage));

  const fromEntity = fromEntities[0];
  const isToUnresolved = !toEntities || toEntities.length === 0;
  const toEntity = isToUnresolved ? { entity_type: toEntityType } : toEntities[0];
  const isMultipleFrom = fromEntities.length > 1;
  const isMultipleTo = isToUnresolved || toEntities.length > 1;

  const defaultRelationshipType = R.head(relationshipTypes)
    ? R.head(relationshipTypes)
    : relationshipTypes.includes('related-to')
      ? 'related-to'
      : '';

  const defaultTime = now();

  const initialValues = useDefaultValues(
    STIX_CORE_RELATIONSHIP_TYPE,
    {
      relationship_type: defaultRelationshipType,
      confidence: defaultConfidence,
      start_time: !isNone(defaultStartTime) ? defaultStartTime : minutesBefore(1, defaultTime),
      stop_time: !isNone(defaultStopTime) ? defaultStopTime : defaultTime,
      description: '',
      killChainPhases: [],
      externalReferences: [],
      objectMarking: defaultMarkingDefinitions ?? [],
      createdBy: defaultCreatedBy ?? '',
      ...(isCoverage && { coverage_information: [], coverage_last_result: defaultTime }),
    },
  );

  return (
    <CustomFieldsFormik
      entityType={STIX_CORE_RELATIONSHIP_TYPE}
      enableReinitialize={true}
      initialValues={initialValues}
      validationSchema={stixCoreRelationshipValidator}
      onSubmit={onSubmit}
    >
      {({ submitForm, isSubmitting, setFieldValue, values }) => (
        <Form style={{ paddingBottom: 50 }}>
          <ContainerRelation>
            <RelationCreate>
              <Item
                style={{
                  border: `2px solid ${itemColor(fromEntity.entity_type)}`,
                  top: 10,
                  left: 0,
                }}
              >
                <ItemHeader
                  style={{
                    borderBottom: `1px solid ${itemColor(fromEntity.entity_type)}`,
                  }}
                >
                  <ItemIconContainer>
                    <ItemIcon
                      type={fromEntity.entity_type}
                      color={itemColor(fromEntity.entity_type)}
                      size="small"
                    />
                  </ItemIconContainer>
                  <ItemType>
                    {fromEntity.relationship_type
                      ? t_i18n(`relationship_${fromEntity.entity_type}`)
                      : t_i18n(`entity_${fromEntity.entity_type}`)}
                  </ItemType>
                </ItemHeader>
                <ItemContent>
                  <ItemName>
                    {isMultipleFrom
                      ? (<em>{t_i18n('Multiple entities selected')}</em>)
                      : (getMainRepresentative(fromEntity))}
                  </ItemName>
                </ItemContent>
              </Item>
              <Middle style={{ paddingTop: 25 }}>
                <ArrowRightAlt fontSize="large" />
                <br />
                {typeof handleReverseRelation === 'function' && (
                  <Button
                    variant="secondary"
                    onClick={handleReverseRelation}
                    size="small"
                  >
                    {t_i18n('Reverse')}
                  </Button>
                )}
              </Middle>
              <Item
                style={{
                  border: `2px solid ${itemColor(toEntity.entity_type)}`,
                  top: 10,
                  right: 0,
                }}
              >
                <ItemHeader
                  style={{
                    borderBottom: `1px solid ${itemColor(toEntity.entity_type)}`,
                  }}
                >
                  <ItemIconContainer>
                    <ItemIcon
                      type={toEntity.entity_type}
                      color={itemColor(toEntity.entity_type)}
                      size="small"
                    />
                  </ItemIconContainer>
                  <ItemType>
                    {toEntity.relationship_type
                      ? t_i18n(`relationship_${toEntity.entity_type}`)
                      : t_i18n(`entity_${toEntity.entity_type}`)}
                  </ItemType>
                </ItemHeader>
                <ItemContent>
                  <ItemName>
                    {isMultipleTo
                      ? (<em>{t_i18n('Multiple entities selected')}</em>)
                      : (getMainRepresentative(toEntity))}
                  </ItemName>
                </ItemContent>
              </Item>
            </RelationCreate>
            <Field
              component={SelectFieldFds}
              variant="outlined"
              name="relationship_type"
              label={t_i18n('Relationship type')}
              fullWidth={true}
              containerstyle={fieldSpacingContainerStyle}
            >
              {relationshipTypes.map(
                (type) => (
                  <SelectItem key={type} value={type}>
                    {t_i18n(`relationship_${type}`)}
                  </SelectItem>
                ),
              )}
            </Field>
            <ConfidenceField
              entityType="stix-core-relationship"
              containerStyle={fieldSpacingContainerStyle}
            />
            <Field
              component={DatePickerField}
              name="start_time"
              label={t_i18n('Start time')}
              style={fieldSpacingContainerStyle}
            />
            <Field
              component={DatePickerField}
              name="stop_time"
              label={t_i18n('Stop time')}
              style={fieldSpacingContainerStyle}
            />
            <Field
              component={MarkdownField}
              name="description"
              label={t_i18n('Description')}
              fullWidth={true}
              multiline={true}
              rows="4"
              style={fieldSpacingContainerStyle}
            />
            {isCoverage && (
              <>
                <Field
                  component={CoverageInformationField}
                  name="coverage_information"
                />
                <Field
                  component={DatePickerField}
                  name="coverage_last_result"
                  label={t_i18n('Last result')}
                  style={fieldSpacingContainerStyle}
                />
              </>
            )}
            {hasKillChainPhase(values.relationship_type) ? (
              <KillChainPhasesField
                name="killChainPhases"
                style={fieldSpacingContainerStyle}
              />
            ) : (
              ''
            )}
            <CreatedByField
              name="createdBy"
              style={fieldSpacingContainerStyle}
              setFieldValue={setFieldValue}
            />
            <ObjectMarkingField
              name="objectMarking"
              style={fieldSpacingContainerStyle}
              setFieldValue={setFieldValue}
            />
            <ExternalReferencesField
              name="externalReferences"
              style={fieldSpacingContainerStyle}
              setFieldValue={setFieldValue}
            />
            <CustomFieldValuesCreation />

            <FormButtonContainer>
              {typeof handleResetSelection === 'function' && (
                <Button
                  variant="secondary"
                  onClick={handleResetSelection}
                  disabled={isSubmitting}
                >
                  {t_i18n('Back')}
                </Button>
              )}
              <Button
                variant="secondary"
                onClick={handleClose}
                disabled={isSubmitting}
              >
                {t_i18n('Cancel')}
              </Button>
              <Button
                onClick={submitForm}
                disabled={isSubmitting}
              >
                {t_i18n('Create')}
              </Button>
            </FormButtonContainer>
          </ContainerRelation>
        </Form>
      )}
    </CustomFieldsFormik>
  );
};

export default StixCoreRelationshipCreationForm;
