import { Field, Form, Formik, FormikErrors, useFormikContext } from 'formik';
import React, { FunctionComponent, useEffect, useRef } from 'react';
import { ColorPicker } from '@filigran/design-system';
import { DeleteOutlined } from '@mui/icons-material';
import Box from '@mui/material/Box';
import Grid from '@mui/material/Grid';
import IconButton from '@common/button/IconButton';
import { ObjectSchema } from 'yup';
import TextField from '../../../../../components/TextField';
import { useFormatter } from '../../../../../components/i18n';
import type { Tick, UndefinedTick } from './scale';

type ValidateTick = (values?: Tick | UndefinedTick) => Promise<FormikErrors<Tick | UndefinedTick>>;

// How long the colour must rest before it goes up to the scale: the picker reports every drag frame and keystroke
export const COLOR_COMMIT_DELAY_MS = 300;

// The design-system picker keeps its panel's open state to itself (no onOpenChange, see
// fds-migration/LIBRARY-FEEDBACK.md), so the colour cannot go up "on close" as the former field did. It is kept in
// the row's own Formik on every change and goes up to the scale once it rests, or at once when the hex field
// loses focus.
const ScaleColorField: FunctionComponent<{
  label: string;
  onCommit: (validateForm: ValidateTick, color: string) => void;
}> = ({ label, onCommit }) => {
  const { values, errors, touched, submitCount, setFieldValue, setFieldTouched, validateForm } = useFormikContext<Tick | UndefinedTick>();
  const pending = useRef<string | null>(null);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const latest = useRef({ values, onCommit, validateForm });
  latest.current = { values, onCommit, validateForm };

  const commit = () => {
    if (timer.current) clearTimeout(timer.current);
    timer.current = null;
    const color = pending.current;
    if (color === null) return;
    pending.current = null;
    const { values: current, onCommit: commitColor, validateForm: validate } = latest.current;
    // Validate the new colour, not the Formik state the update has not reached yet
    commitColor(() => validate({ ...current, color }), color);
  };
  // A row that goes away (deleted, drawer closed) drops a colour still resting: its index may now be another row's
  useEffect(() => () => {
    if (timer.current) clearTimeout(timer.current);
  }, []);

  const colorError = (touched.color || submitCount > 0) && typeof errors.color === 'string' ? errors.color : undefined;
  return (
    <ColorPicker
      name="color"
      label={label}
      value={(values.color as string) ?? ''}
      error={colorError}
      onValueChange={(color) => {
        setFieldValue('color', color);
        setFieldTouched('color', true, false);
        pending.current = color;
        if (timer.current) clearTimeout(timer.current);
        timer.current = setTimeout(commit, COLOR_COMMIT_DELAY_MS);
      }}
      onBlur={commit}
    />
  );
};

interface EntitySettingScaleTickLineProps {
  tick: Tick | UndefinedTick;
  tickLabel: string;
  deleteEnabled?: boolean;
  validation: (t: (v: string) => string, min: number, max: number) => ObjectSchema<{ [p: string]: unknown }>;
  handleUpdate: (validateForm: ValidateTick, name: keyof Tick, value: number | string) => void;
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
      {({ validateForm }) => {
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
                <ScaleColorField
                  label={t_i18n('Color')}
                  onCommit={(validate, color) => handleUpdate(validate, 'color', color)}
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
