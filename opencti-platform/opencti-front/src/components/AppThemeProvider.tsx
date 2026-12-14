import React, { FunctionComponent, useMemo } from 'react';
import { createFragmentContainer, graphql } from 'react-relay';
import { createTheme, ThemeOptions, ThemeProvider } from '@mui/material/styles';
import themeDark, {
  THEME_DARK_DEFAULT_ACCENT,
  THEME_DARK_DEFAULT_BACKGROUND,
  THEME_DARK_DEFAULT_PAPER,
  THEME_DARK_DEFAULT_PRIMARY,
  THEME_DARK_DEFAULT_SECONDARY,
  THEME_DARK_DEFAULT_TEXT,
} from './ThemeDark';
import themeLight from './ThemeLight';
import { useDocumentFaviconModifier, useDocumentThemeModifier } from '../utils/hooks/useDocumentModifier';
import useFdsThemeScope from '../utils/hooks/useFdsThemeScope';
import { isLightThemeName } from '../utils/themeName';
import { AppThemeProvider_settings$data } from './__generated__/AppThemeProvider_settings.graphql';
import { parseChartJson, ThemeChartColorsContext } from '../utils/hooks/useWidgetValueColors';
import type { ColorGradient, WidgetColorPalette } from '../utils/chartPalettes';
import { useExportTheme } from '../utils/ExportThemeContext';

interface AppThemeProviderProps {
  children: React.ReactNode;
  settings: AppThemeProvider_settings$data;
  activeTheme?: { id: string } & AppThemeType | null;
}

interface AppThemeType {
  name: string;
  theme_background: string;
  theme_paper: string;
  theme_nav: string;
  theme_primary: string;
  theme_secondary: string;
  theme_accent: string;
  theme_logo?: string | null;
  theme_logo_collapsed?: string | null;
  theme_logo_login?: string | null;
  theme_text_color: string;
  // TAS-1466 US.7: default chart palette and gradient, as JSON
  theme_chart_palette?: string | null;
  theme_chart_gradient?: string | null;
}

const themeBuilder = (
  theme: AppThemeType,
) => {
  const platformThemeLogo = theme?.theme_logo ?? null;
  const platformThemeLogoCollapsed = theme?.theme_logo_collapsed ?? null;
  const platformThemeBackground = theme?.theme_background ?? null;
  const platformThemePaper = theme?.theme_paper ?? null;
  const platformThemeNav = theme?.theme_nav ?? null;
  const platformThemePrimary = theme?.theme_primary ?? null;
  const platformThemeSecondary = theme?.theme_secondary ?? null;
  const platformThemeAccent = theme?.theme_accent ?? null;
  const platformThemeTextColor = theme?.theme_text_color ?? 'rgba(255, 255, 255, 0.7)';
  if (isLightThemeName(theme?.name)) {
    // needed until everything is customizable, like text colors
    return themeLight(
      platformThemeLogo,
      platformThemeLogoCollapsed,
      platformThemeBackground,
      platformThemePaper,
      platformThemeNav,
      platformThemePrimary,
      platformThemeSecondary,
      platformThemeAccent,
      platformThemeTextColor,
    );
  }
  return themeDark(
    platformThemeLogo,
    platformThemeLogoCollapsed,
    platformThemeBackground,
    platformThemePaper,
    platformThemeNav,
    platformThemePrimary,
    platformThemeSecondary,
    platformThemeAccent,
    platformThemeTextColor,
  );
};

const defaultTheme: AppThemeType = {
  name: 'Filigran Dark',
  theme_accent: THEME_DARK_DEFAULT_ACCENT,
  theme_background: THEME_DARK_DEFAULT_BACKGROUND,
  theme_logo: '',
  theme_logo_collapsed: '',
  theme_logo_login: '',
  theme_nav: THEME_DARK_DEFAULT_BACKGROUND,
  theme_paper: THEME_DARK_DEFAULT_PAPER,
  theme_primary: THEME_DARK_DEFAULT_PRIMARY,
  theme_secondary: THEME_DARK_DEFAULT_SECONDARY,
  theme_text_color: THEME_DARK_DEFAULT_TEXT,
};

const AppThemeProvider: FunctionComponent<AppThemeProviderProps> = ({
  children,
  settings,
  activeTheme,
}) => {
  useDocumentFaviconModifier(settings?.platform_favicon);

  const { exportTheme } = useExportTheme();
  const themeToUse = exportTheme ?? activeTheme ?? settings.platform_theme;

  const muiTheme = useMemo(() => {
    const appTheme: AppThemeType = {
      name: themeToUse?.name ?? defaultTheme.name,
      theme_accent: themeToUse?.theme_accent ?? defaultTheme.theme_accent,
      theme_background: themeToUse?.theme_background ?? defaultTheme.theme_background,
      theme_logo: themeToUse?.theme_logo ?? defaultTheme.theme_logo,
      theme_logo_collapsed: themeToUse?.theme_logo_collapsed ?? defaultTheme.theme_logo_collapsed,
      theme_logo_login: themeToUse?.theme_logo_login ?? defaultTheme.theme_logo_login,
      theme_nav: themeToUse?.theme_nav ?? defaultTheme.theme_nav,
      theme_paper: themeToUse?.theme_paper ?? defaultTheme.theme_paper,
      theme_primary: themeToUse?.theme_primary ?? defaultTheme.theme_primary,
      theme_secondary: themeToUse?.theme_secondary ?? defaultTheme.theme_secondary,
      theme_text_color: themeToUse?.theme_text_color ?? defaultTheme.theme_text_color,
    };
    return createTheme(themeBuilder(appTheme) as ThemeOptions);
  }, [themeToUse]);

  const resolvedName = themeToUse?.name ?? defaultTheme.name;
  const themeMode = useFdsThemeScope(resolvedName, {
    background: themeToUse?.theme_background ?? defaultTheme.theme_background,
    paper: themeToUse?.theme_paper ?? defaultTheme.theme_paper,
    nav: themeToUse?.theme_nav ?? defaultTheme.theme_nav,
    primary: themeToUse?.theme_primary ?? defaultTheme.theme_primary,
    secondary: themeToUse?.theme_secondary ?? defaultTheme.theme_secondary,
    accent: themeToUse?.theme_accent ?? defaultTheme.theme_accent,
    text: themeToUse?.theme_text_color ?? defaultTheme.theme_text_color,
  });
  useDocumentThemeModifier(themeMode);

  // TAS-1466 US.7: the chart palette and gradient of the theme, followed by the dashboards without their own
  const chartPaletteJson = (themeToUse as AppThemeType | null | undefined)?.theme_chart_palette;
  const chartGradientJson = (themeToUse as AppThemeType | null | undefined)?.theme_chart_gradient;
  const chartColors = useMemo(() => ({
    palette: parseChartJson<WidgetColorPalette>(chartPaletteJson),
    gradient: parseChartJson<ColorGradient>(chartGradientJson),
  }), [chartPaletteJson, chartGradientJson]);

  return (
    <ThemeProvider theme={muiTheme}>
      <ThemeChartColorsContext.Provider value={chartColors}>{children}</ThemeChartColorsContext.Provider>
    </ThemeProvider>
  );
};

export const ConnectedThemeProvider = createFragmentContainer(
  AppThemeProvider,
  {
    settings: graphql`
      fragment AppThemeProvider_settings on ThemeSettings {
        platform_title
        platform_favicon
        platform_theme {
          name
          theme_logo
          theme_logo_login
          theme_logo_collapsed
          theme_text_color
          id
          built_in
          theme_nav
          theme_primary
          theme_secondary
          theme_text_color
          theme_accent
          theme_background
          theme_paper
          theme_chart_palette
          theme_chart_gradient
        }
      }
    `,
  },
);

export default AppThemeProvider;
