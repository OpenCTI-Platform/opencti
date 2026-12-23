import { Field, FieldArray, FieldProps, getIn, setIn } from 'formik';
import Button from '@common/button/Button';
import { IconButton } from '@filigran/design-system';
import { DeleteOutlined } from '@mui/icons-material';
import { graphql } from 'react-relay';
import OpenVocabField from '@components/common/form/OpenVocabField';
import { useFormatter } from '../../../../components/i18n';
import TextField from '../../../../components/TextField';
import { fieldSpacingContainerStyle } from '../../../../utils/field';
import { GenericContext } from '../model/GenericContextModel';
import { SubscriptionFocus } from '../../../../components/Subscription';
import { CoverageInformation } from '@components/analyses/security_coverages/SecurityCoverage-types';
import { FormGroup, FormLabel, Typography } from '@mui/material';
import { useTheme } from '@mui/material/styles';
import { Theme } from '../../../../components/Theme';
import useApiMutation from '../../../../utils/hooks/useApiMutation';
import { CoverageInformationFieldRelationMutation } from './__generated__/CoverageInformationFieldRelationMutation.graphql';

export const coverageRelationInformationMutation = graphql`
  mutation CoverageInformationFieldRelationMutation($id: ID!, $input: [EditInput]!) {
    stixCoreRelationshipEdit(id: $id) {
      fieldPatch(input: $input) {
        coverage_information {
          coverage_name
          coverage_score
        }
      }
    }
  }
`;

interface CoverageInformationFieldProps extends FieldProps<CoverageInformation[]> {
  id?: string;
  editContext?: readonly (GenericContext | null)[] | null;
  required?: boolean;
}

const CoverageInformationField = ({
  form: { getFieldMeta, submitCount, setFieldTouched, setFieldValue, validateForm, values },
  field: { value, name },
  editContext,
  id,
  required = false,
}: CoverageInformationFieldProps) => {
  const theme = useTheme<Theme>();
  const { t_i18n } = useFormatter();
  const { error, touched } = getFieldMeta(name);
  const [coverageInformationMutation] = useApiMutation<CoverageInformationFieldRelationMutation>(coverageRelationInformationMutation);

  const inEdition = !!id;
  const showError = !!error && typeof error === 'string' && (touched || submitCount > 0);

  const disabledOptions = value
    ?.map((v) => v.coverage_name)
    .filter((coverageName) => coverageName !== '');

  // In edition, the scores are saved once a change is complete: a coverage name picked, a row removed,
  // or a score submitted (blur or Enter). Saving on each keystroke would store and stream the partial
  // scores (5 then 58), and so trigger playbooks, triggers and live streams with a wrong value.
  // The new list is given explicitly and validated before sending, as the form state is not updated yet.
  const submitUpdate = async (newValue: CoverageInformation[]) => {
    if (!inEdition) return;
    const errors = await validateForm(setIn(values, name, newValue));
    if (getIn(errors, name)) return;
    coverageInformationMutation({
      variables: {
        id,
        input: [{
          key: 'coverage_information',
          value: newValue,
          operation: 'replace',
        }],
      },
    });
  };

  return (
    <div style={{ ...fieldSpacingContainerStyle }}>
      <FormGroup>
        <FormLabel
          required={required}
          error={showError}
          sx={{ mb: showError ? 0 : 1 }}
        >
          {t_i18n('Coverage Information')}
        </FormLabel>
        {showError && (
          <Typography
            variant="body2"
            sx={{
              color: theme.palette.error.main,
              mb: 1,
            }}
          >
            {error}
          </Typography>
        )}
        <FieldArray
          name={name}
          render={(arrayHelpers) => (
            <div>
              {value?.map((_, index) => (
                <div
                  key={index}
                  style={{
                    marginBottom: 8,
                    width: '100%',
                    position: 'relative',
                    display: 'flex',
                    gap: 8,
                  }}
                >
                  <div
                    style={{
                      display: 'grid',
                      gap: 12,
                      gridTemplateColumns: '1fr 1fr',
                      flex: 1,
                    }}
                  >
                    <OpenVocabField
                      label={t_i18n('Coverage name')}
                      type="coverage_ov"
                      name={`${name}.${index}.coverage_name`}
                      required={true}
                      variant={inEdition ? 'edit' : undefined}
                      onFocus={() => setFieldTouched(name, true)}
                      onChange={async (__, vocab) => {
                        const coverage = { ...value[index], coverage_name: vocab?.toString() };
                        arrayHelpers.replace(index, coverage);
                        await submitUpdate(value.map((c, i) => (i === index ? coverage : c)));
                      }}
                      disabledOptions={disabledOptions}
                    />
                    <Field
                      component={TextField}
                      variant="outlined"
                      name={`${name}.${index}.coverage_score`}
                      label={t_i18n('Coverage score (0-100)')}
                      type="number"
                      fullWidth
                      min={0}
                      max={100}
                      onChange={(_: string, v: string) => setFieldValue(`${name}.${index}.coverage_score`, parseInt(v, 10))}
                      onSubmit={(_: string, v: string) => submitUpdate(
                        value.map((c, i) => (i === index ? { ...c, coverage_score: parseInt(v, 10) } : c)),
                      )}
                      onFocus={() => setFieldTouched(name, true)}
                      helperText={editContext ? (
                        <SubscriptionFocus
                          context={editContext}
                          fieldName={`${name}.${index}.coverage_score`}
                        />
                      ) : undefined}
                    />
                  </div>
                  <IconButton
                    variant="default"
                    priority="tertiary"
                    style={{ marginTop: 28 }}
                    id={`deleteCoverageInfo_${index}`}
                    aria-label="Delete"
                    onClick={async () => {
                      setFieldTouched(name, true);
                      arrayHelpers.remove(index);
                      await submitUpdate(value.filter((_c, i) => i !== index));
                    }}
                    icon={<DeleteOutlined fontSize="small" />}
                  />
                </div>
              ))}
              <Button
                id="addCoverageInfo"
                variant="secondary"
                aria-label={t_i18n('Add coverage score')}
                onClick={() => {
                  setFieldTouched(name, true);
                  arrayHelpers.push({ coverage_name: null, coverage_score: null });
                }}
              >
                {t_i18n('Add coverage score')}
              </Button>
            </div>
          )}
        />
      </FormGroup>
    </div>
  );
};

export default CoverageInformationField;
