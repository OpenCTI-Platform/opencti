import Button from '@common/button/Button';
import { Stack, Typography } from '@mui/material';
import { useTheme } from '@mui/material/styles';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@filigran/design-system';
import { Field, Form, useFormikContext } from 'formik';
import { FunctionComponent, useRef, useState } from 'react';
import ColorPickerField from '../../../../components/ColorPickerField';
import FormButtonContainer from '../../../../components/common/form/FormButtonContainer';
import Label from '../../../../components/common/label/Label';
import { useFormatter } from '../../../../components/i18n';
import TextField from '../../../../components/TextField';
import { Theme } from '../../../../components/Theme';
import ThemeDetectDuplicate from './ThemeDetectDuplicate';
import DashboardColorsSection from '../../../../components/dashboard/DashboardColorsSection';
import { parseChartJson, useDashboardColorsEnabled } from '../../../../utils/hooks/useWidgetValueColors';
import type { ColorGradient, WidgetColorPalette } from '../../../../utils/chartPalettes';
import ThemeType from './ThemeType';

interface ThemeFormProps {
  values: {
    name: string;
    theme_background: string;
    theme_paper: string;
    theme_nav: string;
    theme_primary: string;
    theme_secondary: string;
    theme_accent: string;
    theme_text_color: string;
    theme_logo?: string | null;
    theme_logo_collapsed?: string | null;
    theme_logo_login?: string | null;
    theme_login_aside_color?: string | null;
    theme_login_aside_gradient_start?: string | null;
    theme_login_aside_gradient_end?: string | null;
    theme_login_aside_image?: string | null;
    theme_chart_palette?: string | null;
    theme_chart_gradient?: string | null;
  };
  errors?: Record<string, string>;
  isSubmitting: boolean;
  isDefaultTheme?: boolean;
  themeId?: string;
  onSubmit: () => void;
  onCancel: () => void;
  onChange?: (values?: ThemeType) => void;
  submitLabel?: string;
  withButtons?: boolean;
}
const loginAsideFields = [
  'theme_login_aside_type',
  'theme_login_aside_color',
  'theme_login_aside_gradient_start',
  'theme_login_aside_gradient_end',
  'theme_login_aside_image',
] as const;

const ThemeForm: FunctionComponent<ThemeFormProps> = ({
  values,
  errors = {},
  isSubmitting,
  isDefaultTheme = false,
  themeId,
  onSubmit,
  onCancel,
  onChange,
  submitLabel = 'Create',
  withButtons = true,
}) => {
  const { t_i18n } = useFormatter();
  const isDashboardColors = useDashboardColorsEnabled();
  const theme = useTheme<Theme>();

  const fieldRef = useRef<HTMLDivElement>(null);
  const { setFieldValue, initialValues, values: formikValues } = useFormikContext<ThemeType>();

  const [loginAsideType, setLoginAsideType] = useState(
    formikValues.theme_login_aside_type || '',
  );

  const handleFieldSubmit = () => {
    onChange?.(formikValues);
  };

  const getAsideTypeLabel = (value: string) => {
    if (value === 'color') return t_i18n('Add background color');
    if (value === 'gradient') return t_i18n('Add background gradient');
    if (value === 'image') return t_i18n('Add background image');
    return null;
  };

  const handleLoginAsideTypeChange = (type: '' | 'color' | 'gradient' | 'image') => {
    setLoginAsideType(type);

    const clearedValues: ThemeType = {
      ...formikValues,
      theme_login_aside_type: type,
      theme_login_aside_color: '',
      theme_login_aside_gradient_start: '',
      theme_login_aside_gradient_end: '',
      theme_login_aside_image: '',
    };

    loginAsideFields.forEach((field) => setFieldValue(field, clearedValues[field]));

    const hadSavedValues = loginAsideFields.some((field) => !!initialValues[field])
      || !!initialValues.theme_login_aside_type;

    if (type || hadSavedValues) {
      onChange?.(clearedValues);
    }

    setTimeout(() => {
      fieldRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }, 50);
  };

  return (
    <Form
      style={{
        display: 'flex',
        flexDirection: 'column',
        gap: theme.spacing(4),
      }}
    >
      <Stack sx={{
        gap: 2.5,
      }}
      >
        <Field
          component={TextField}
          variant="outlined"
          name="name"
          label={t_i18n('Name')}
          error={!!errors.name}
          helperText={
            errors.name || (
              <ThemeDetectDuplicate
                themeName={values.name}
                themeId={themeId}
              />
            )
          }
          fullWidth
          disabled={isDefaultTheme}
          required
          onSubmit={handleFieldSubmit}
        />

        {/* COLORS */}
        <Field
          component={ColorPickerField}
          name="theme_background"
          label={t_i18n('Background color')}
          fullWidth
          variant="outlined"
          required
          onSubmit={handleFieldSubmit}
          disabled={isDefaultTheme}
        />

        <Field
          component={ColorPickerField}
          name="theme_paper"
          label={t_i18n('Paper color')}
          fullWidth
          variant="outlined"
          required
          onSubmit={handleFieldSubmit}
          disabled={isDefaultTheme}
        />

        <Field
          component={ColorPickerField}
          name="theme_nav"
          label={t_i18n('Navigation color')}
          fullWidth
          variant="outlined"
          required
          onSubmit={handleFieldSubmit}
          disabled={isDefaultTheme}
        />

        <Field
          component={ColorPickerField}
          name="theme_primary"
          label={t_i18n('Primary color')}
          fullWidth
          variant="outlined"
          required
          onSubmit={handleFieldSubmit}
          disabled={isDefaultTheme}
        />

        <Field
          component={ColorPickerField}
          name="theme_secondary"
          label={t_i18n('Secondary color')}
          fullWidth
          variant="outlined"
          required
          onSubmit={handleFieldSubmit}
          disabled={isDefaultTheme}
        />

        <Field
          component={ColorPickerField}
          name="theme_accent"
          label={t_i18n('Accent color')}
          fullWidth
          variant="outlined"
          required
          onSubmit={handleFieldSubmit}
          disabled={isDefaultTheme}
        />

        <Field
          component={ColorPickerField}
          name="theme_text_color"
          label={t_i18n('Text color')}
          fullWidth
          variant="outlined"
          required
          onSubmit={handleFieldSubmit}
          disabled={isDefaultTheme}
        />

        {/* LOGOS */}
        <Field
          component={TextField}
          variant="outlined"
          name="theme_logo"
          label={t_i18n('Logo URL')}
          fullWidth
          onSubmit={handleFieldSubmit}
          disabled={isDefaultTheme}
        />

        <Field
          component={TextField}
          variant="outlined"
          name="theme_logo_collapsed"
          label={t_i18n('Logo URL (collapsed)')}
          fullWidth
          onSubmit={handleFieldSubmit}
          disabled={isDefaultTheme}
        />

        <Field
          component={TextField}
          variant="outlined"
          name="theme_logo_login"
          label={t_i18n('Logo URL (login)')}
          fullWidth
          onSubmit={handleFieldSubmit}
          disabled={isDefaultTheme}
        />
      </Stack>

      {/* LOGIN ASIDE TYPE */}
      <Stack sx={{
        gap: 1,
      }}
      >
        <Typography variant="h5" gutterBottom sx={{ fontWeight: 400 }}>
          {t_i18n('Login Page Customisation')}
        </Typography>

        <Label>
          {t_i18n('Right panel customisation')}
        </Label>

        <Stack sx={{
          gap: 2.5,
        }}
        >
          {/* FDS-WORKAROUND #45 retired in library #190; the empty string is still a real
              product state — see fds-migration/MIGRATION-DECISIONS.md#theme-background-select */}
          <Select
            disabled={isDefaultTheme}
            value={loginAsideType}
            onValueChange={(value) => handleLoginAsideTypeChange(value as '' | 'color' | 'gradient' | 'image')}
            clearable
            clearLabel={t_i18n('Clear')}
          >
            <SelectTrigger
              className="w-full"
              aria-label={t_i18n('Right panel customisation')}
              style={{ textTransform: 'capitalize' }}
            >
              <SelectValue placeholder={t_i18n('Select a background type')}>
                {getAsideTypeLabel(loginAsideType)}
              </SelectValue>
            </SelectTrigger>
            <SelectContent aria-label={t_i18n('Right panel customisation')}>
              <SelectItem value="color" style={{ textTransform: 'capitalize' }}>{t_i18n('Add background color')}</SelectItem>
              <SelectItem value="gradient" style={{ textTransform: 'capitalize' }}>{t_i18n('Add background gradient')}</SelectItem>
              <SelectItem value="image" style={{ textTransform: 'capitalize' }}>{t_i18n('Image URL')}</SelectItem>
            </SelectContent>
          </Select>

          <div ref={fieldRef}>
            {loginAsideType === 'color' && (
              <Field
                component={ColorPickerField}
                name="theme_login_aside_color"
                label={t_i18n('Background color')}
                fullWidth
                variant="outlined"
                onSubmit={handleFieldSubmit}
                sx={{ textTransform: 'capitalize' }}
                disabled={isDefaultTheme}
              />
            )}

            {loginAsideType === 'gradient' && (
              <Stack direction="row" spacing={2}>
                <Field
                  component={ColorPickerField}
                  name="theme_login_aside_gradient_start"
                  label={t_i18n('First color')}
                  fullWidth
                  variant="outlined"
                  onSubmit={handleFieldSubmit}
                  sx={{ textTransform: 'capitalize' }}
                  disabled={isDefaultTheme}
                />

                <Field
                  component={ColorPickerField}
                  name="theme_login_aside_gradient_end"
                  label={t_i18n('Second color')}
                  fullWidth
                  variant="outlined"
                  onSubmit={handleFieldSubmit}
                  sx={{ textTransform: 'capitalize' }}
                  disabled={isDefaultTheme}
                />
              </Stack>
            )}

            {loginAsideType === 'image' && (
              <Field
                component={TextField}
                variant="outlined"
                name="theme_login_aside_image"
                label={t_i18n('Add image URL')}
                fullWidth
                onSubmit={handleFieldSubmit}
                sx={{ textTransform: 'capitalize' }}
                disabled={isDefaultTheme}
              />
            )}
          </div>
        </Stack>
      </Stack>

      {/* TAS-1466 US.7: default chart palette and gradient of the dashboards for the users of this theme */}
      {isDashboardColors && (
        <DashboardColorsSection
          title="Charts"
          paletteLabel="Default color palette"
          gradientLabel="Default color gradient (heatmap, map)"
          withInherit={false}
          disabled={isDefaultTheme}
          config={{
            colorPalette: parseChartJson<WidgetColorPalette>(formikValues.theme_chart_palette),
            colorGradient: parseChartJson<ColorGradient>(formikValues.theme_chart_gradient),
          }}
          onChange={(patch) => {
            const next: ThemeType = { ...formikValues };
            if ('colorPalette' in patch) next.theme_chart_palette = patch.colorPalette ? JSON.stringify(patch.colorPalette) : '';
            if ('colorGradient' in patch) next.theme_chart_gradient = patch.colorGradient ? JSON.stringify(patch.colorGradient) : '';
            setFieldValue('theme_chart_palette', next.theme_chart_palette);
            setFieldValue('theme_chart_gradient', next.theme_chart_gradient);
            onChange?.(next);
          }}
        />
      )}

      {withButtons && (
        <FormButtonContainer>
          <Button
            variant="secondary"
            onClick={onCancel}
            disabled={isSubmitting}
          >
            {t_i18n('Cancel')}
          </Button>

          <Button onClick={onSubmit} disabled={isSubmitting}>
            {t_i18n(submitLabel)}
          </Button>
        </FormButtonContainer>
      )}
    </Form>
  );
};

export default ThemeForm;
