import { describe, expect, it } from 'vitest';
import { createTheme, ThemeOptions } from '@mui/material/styles';
import ThemeDark from './ThemeDark';
import ThemeLight from './ThemeLight';

describe('MUI tooltip theme', () => {
  it.each([
    ['dark', ThemeDark],
    ['light', ThemeLight],
  ])('keeps the original letter case of tooltip text (%s theme)', (_name, theme) => {
    const muiTheme = createTheme(theme() as ThemeOptions);
    const popper = muiTheme.components?.MuiTooltip?.styleOverrides?.popper as Record<string, unknown> | undefined;
    expect(popper?.textTransform).toBeUndefined();
  });
});
