import { Field, Form, Formik, FormikErrors } from 'formik';
import React, { FunctionComponent } from 'react';
import { ColorPicker } from '@filigran/design-system';
import { DeleteOutlined } from '@mui/icons-material';
import Box from '@mui/material/Box';
import Grid from '@mui/material/Grid';
import IconButton from '@common/button/IconButton';
import { ObjectSchema } from 'yup';
import TextField from '../../../../../components/TextField';
import { useFormatter } from '../../../../../components/i18n';
import type { Tick, UndefinedTick } from './scale';

interface EntitySettingScaleTickLineProps {
  tick: Tick | UndefinedTick;
  tickLabel: string;
  deleteEnabled?: boolean;
  validation: (t: (v: string) => string, min: number, max: number) => ObjectSchema<{ [p: string]: unknown }>;
  handleUpdate: (validateForm: (values?: Tick | UndefinedTick) => Promise<FormikErrors<Tick | UndefinedTick>>, name: keyof Tick, value: number | string) => void;
  handleDelete?: () => void;
}

const ScaleConfigurationLine: FunctionComponent<
  EntitySettingScaleTickLineProps
> = ({
  tick,
  tickLabel,
  deleteEnabled,
  validation,
  handleUpdate,
  handleDelete,
}) => {
  const { t_i18n } = useFormatter();

  return (
    <Formik
      enableReinitialize={true}
      initialValues={tick}
      validationSchema={validation}
      onSubmit={() => {}}
    >
      {({ validateForm, values, errors, touched, submitCount, setFieldValue, setFieldTouched }) => {
        const colorError = (touched.color || submitCount > 0) && typeof errors.color === 'string' ? errors.color : undefined;
        return (
          <Form style={{ marginTop: 16 }}>
            <Grid container spacing={3} columns={13} sx={{ alignItems: 'flex-start' }}>
              <Grid size={4}>
                <Field
                  component={TextField}
                  type="number"
                  variant="outlined"
                  name="value"
                  label={tickLabel}
                  fullWidth={true}
                  onSubmit={(name: keyof Tick, value: string) => handleUpdate(validateForm, name, value !== '' ? Number.parseInt(value, 10) : '')}
                />
              </Grid>
              <Grid size={4}>
                {/* The design-system picker shares the label row of the design-system inputs beside it */}
                <ColorPicker
                  name="color"
                  label={t_i18n('Color')}
                  value={(values.color as string) ?? ''}
                  error={colorError}
                  onValueChange={(color) => {
                    setFieldValue('color', color);
                    setFieldTouched('color', true, false);
                    // Validate the new colour, not the Formik state the update has not reached yet
                    handleUpdate(() => validateForm({ ...values, color }), 'color', color);
                  }}
                />
              </Grid>
              <Grid size={4}>
                <Field
                  component={TextField}
                  variant="outlined"
                  name="label"
                  label={t_i18n('Label')}
                  fullWidth={true}
                  onSubmit={(name: keyof Tick, value: string) => handleUpdate(validateForm, name, value)}
                />
              </Grid>
              {deleteEnabled && (
                // At the bottom of the row, centred on the 36px design-system inputs beside it, and right after
                // the label field rather than at the far end of its column
                <Grid size={1} sx={{ alignSelf: 'flex-end' }}>
                  <Box
                    sx={{
                      display: 'flex',
                      justifyContent: 'flex-start',
                      marginLeft: -1,
                      alignItems: 'center',
                      height: 36,
                    }}
                  >
                    {handleDelete && (
                      <IconButton aria-label={t_i18n('Delete')} onClick={() => handleDelete()}>
                        <DeleteOutlined fontSize="small" style={{ color: '#00b1ff' }} />
                      </IconButton>
                    )}
                  </Box>
                </Grid>
              )}
            </Grid>
          </Form>
        );
      }}
    </Formik>
  );
};

export default ScaleConfigurationLine;
