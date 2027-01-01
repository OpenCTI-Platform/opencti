import React from 'react';
import { FieldProps } from 'formik';
import FormControl from '@mui/material/FormControl';
import { FormLabel, Stack } from '@mui/material';
import FormGroup from '@mui/material/FormGroup';
import FormControlLabel from '@mui/material/FormControlLabel';
import Button from '@common/button/Button';
import { useFormatter } from './i18n';
import { FieldOption } from '../utils/field';
import { Checkbox } from '@filigran/design-system';

interface CheckboxesProps {
  name: string;
  label: string;
  items: FieldOption[];
  value: FieldOption[];
  onChange: (value: FieldOption[]) => void;
  disabled?: boolean;
}

type CheckboxesFieldProps = FieldProps<FieldOption[]> & {
  label: string;
  items: FieldOption[];
  disabled?: boolean;
};

export const Checkboxes = ({
  name,
  label,
  items,
  value,
  onChange,
  disabled,
}: CheckboxesProps) => {
  const { t_i18n } = useFormatter();

  const isChecked = (val: FieldOption) => value.some((option) => option.value === val.value);

  const toggle = (val: FieldOption) => {
    if (isChecked(val)) {
      onChange(value.filter((option) => option.value !== val.value));
    } else {
      onChange([...value, val]);
    }
  };

  const checkAll = () => onChange([...items]);

  const checkNone = () => onChange([]);

  return (
    <FormControl component="fieldset" name={name}>
      <FormLabel component="legend">{label}</FormLabel>

      <Stack direction="row" spacing={1} sx={{ marginY: 1.5 }}>
        <Button
          disabled={items.length === 0 || disabled}
          variant={(items.length > 0 && value.length === items.length) ? 'primary' : 'secondary'}
          onClick={checkAll}
        >
          {t_i18n('All')}
        </Button>
        <Button
          disabled={items.length === 0 || disabled}
          variant={(items.length > 0 && value.length === 0) ? 'primary' : 'secondary'}
          onClick={checkNone}
        >
          {t_i18n('None')}
        </Button>
      </Stack>

      <FormGroup sx={{
        maxHeight: '300px',
        flexWrap: 'nowrap',
        overflowY: 'auto',
        pl: '11px',
      }}
      >
        {items.map((item) => (
          <FormControlLabel
            key={item.label}
            label={item.label}
            control={(
              <Checkbox
                disabled={disabled}
                checked={isChecked(item)}
                name={item.value}
                onCheckedChange={() => toggle(item)}
              />
            )}
            sx={{
              '& .MuiFormControlLabel-label': {
                ml: 1,
              },
            }}
          />
        ))}
      </FormGroup>
    </FormControl>
  );
};

const CheckboxesField = ({
  form,
  field,
  label,
  items,
  disabled,
}: CheckboxesFieldProps) => (
  <Checkboxes
    name={field.name}
    label={label}
    items={items}
    value={field.value}
    onChange={(value) => form.setFieldValue(field.name, value)}
    disabled={disabled}
  />
);

export default CheckboxesField;
