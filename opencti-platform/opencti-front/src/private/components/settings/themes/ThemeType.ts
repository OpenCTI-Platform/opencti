interface ThemeType {
  id: string;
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
  theme_login_aside_color?: string | null;
  theme_login_aside_gradient_end?: string | null;
  theme_login_aside_gradient_start?: string | null;
  theme_login_aside_image?: string | null;
  // TAS-1466 US.7: default chart palette and gradient, as JSON
  theme_chart_palette?: string | null;
  theme_chart_gradient?: string | null;
  built_in?: boolean | null;
  // UI only, but single source of truth for formik
  theme_login_aside_type: LoginAsideType;
}

export type ThemeCreationInput = Omit<ThemeType, 'id' | 'built_in'>;

export type LoginAsideType = '' | 'color' | 'gradient' | 'image';

export default ThemeType;
