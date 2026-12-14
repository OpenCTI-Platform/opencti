// TAS-1466 (US.4, US.8): saved color palettes, their rights, their unique name, their usage and their feature flag
import { afterAll, describe, expect, it } from 'vitest';
import gql from 'graphql-tag';
import { queryAsAdmin, queryAsAdminWithSuccess, queryAsUser, queryAsUserIsExpectedForbidden, queryAsUserWithSuccess } from '../../utils/testQueryHelper';
import { USER_CONNECTOR, USER_DISINFORMATION_ANALYST, USER_EDITOR, USER_PARTICIPATE } from '../../utils/testQuery';
import { ENABLED_FEATURE_FLAGS } from '../../../src/config/conf';
import { toB64 } from '../../../src/utils/base64';

const PALETTE_FIELDS = `
  id
  entity_type
  name
  description
  colors
  canManage
  creators { id }
`;

const ADD_PALETTE = gql`
  mutation ColorPaletteAdd($input: ColorPaletteAddInput!) {
    colorPaletteAdd(input: $input) { ${PALETTE_FIELDS} }
  }
`;

const PATCH_PALETTE = gql`
  mutation ColorPaletteFieldPatch($id: ID!, $input: [EditInput!]!) {
    colorPaletteFieldPatch(id: $id, input: $input) { ${PALETTE_FIELDS} }
  }
`;

const DELETE_PALETTE = gql`
  mutation ColorPaletteDelete($id: ID!) {
    colorPaletteDelete(id: $id)
  }
`;

const READ_PALETTE = gql`
  query ColorPalette($id: String!) {
    colorPalette(id: $id) { ${PALETTE_FIELDS} }
  }
`;

const LIST_PALETTES = gql`
  query ColorPalettes($search: String) {
    colorPalettes(search: $search, orderBy: name, orderMode: asc) {
      edges { node { id name colors } }
    }
  }
`;

const PALETTE_USAGE = gql`
  query ColorPaletteUsage($id: String!) {
    colorPalette(id: $id) {
      id
      usage {
        widgets_count
        dashboards_count
        themes_count
        dashboards { id name widgets dashboard_palette }
        hidden_dashboards_count
        themes { id name }
      }
    }
  }
`;

const ADD_WORKSPACE = gql`
  mutation WorkspaceAdd($input: WorkspaceAddInput!) {
    workspaceAdd(input: $input) { id name }
  }
`;

const PATCH_WORKSPACE = gql`
  mutation WorkspaceEdit($id: ID!, $input: [EditInput!]!) {
    workspaceFieldPatch(id: $id, input: $input) { id }
  }
`;

const DELETE_WORKSPACE = gql`
  mutation WorkspaceDelete($id: ID!) {
    workspaceDelete(id: $id)
  }
`;

const ADD_THEME = gql`
  mutation ThemeAdd($input: ThemeAddInput!) {
    themeAdd(input: $input) { id name theme_chart_palette }
  }
`;

const DELETE_THEME = gql`
  mutation ThemeDelete($id: ID!) {
    themeDelete(id: $id)
  }
`;

const THEME_INPUT = {
  theme_background: '#1a1a1a',
  theme_paper: '#2a2a2a',
  theme_nav: '#1a1a1a',
  theme_primary: '#ff6b6b',
  theme_secondary: '#4ecdc4',
  theme_accent: '#45b7d1',
  theme_text_color: '#ffffff',
};

// Runs a block with every feature flag off, as on a platform without DASHBOARD_COLORS
const withoutFeatureFlags = async (run: () => Promise<void>) => {
  const enabledFlags = ENABLED_FEATURE_FLAGS.splice(0, ENABLED_FEATURE_FLAGS.length);
  try {
    await run();
  } finally {
    ENABLED_FEATURE_FLAGS.push(...enabledFlags);
  }
};

const savedPalette = (paletteId: string) => ({ id: 'saved', paletteId, colors: ['#aa0000'] });

describe('Color palette resolvers (TAS-1466)', () => {
  const createdPaletteIds: string[] = [];
  const createdWorkspaceIds: string[] = [];
  const createdThemeIds: string[] = [];
  let adminPaletteId = '';
  let editorPaletteId = '';

  afterAll(async () => {
    await Promise.all(createdWorkspaceIds.map((id) => queryAsAdmin({ query: DELETE_WORKSPACE, variables: { id } })));
    await Promise.all(createdThemeIds.map((id) => queryAsAdmin({ query: DELETE_THEME, variables: { id } })));
    await Promise.all(createdPaletteIds.map((id) => queryAsAdmin({ query: DELETE_PALETTE, variables: { id } })));
  });

  describe('creation', () => {
    it('should create a palette and normalize its colors', async () => {
      const result = await queryAsAdminWithSuccess({
        query: ADD_PALETTE,
        variables: { input: { name: '  Integration palette  ', description: 'For the tests', colors: ['#AA0000', ' #00bb00 '] } },
      });
      const palette = result.data.colorPaletteAdd;
      expect(palette.entity_type).toEqual('ColorPalette');
      expect(palette.name).toEqual('Integration palette');
      expect(palette.description).toEqual('For the tests');
      expect(palette.colors).toEqual(['#aa0000', '#00bb00']);
      expect(palette.canManage).toBe(true);
      adminPaletteId = palette.id;
      createdPaletteIds.push(palette.id);
    });

    it('should refuse a name already taken, whatever its case', async () => {
      const result = await queryAsAdmin({
        query: ADD_PALETTE,
        variables: { input: { name: 'INTEGRATION PALETTE', colors: ['#123456'] } },
      });
      expect(result.errors?.[0].message).toEqual('A color palette with this name already exists');
    });

    it('should refuse colors that are not #rrggbb', async () => {
      const result = await queryAsAdmin({
        query: ADD_PALETTE,
        variables: { input: { name: 'Bad colors', colors: ['#aa0000', 'red', '#abc'] } },
      });
      expect(result.errors?.[0].message).toEqual('The colors of a palette are written #rrggbb');
    });

    it('should refuse no color or more than 20', async () => {
      const empty = await queryAsAdmin({ query: ADD_PALETTE, variables: { input: { name: 'No color', colors: [] } } });
      expect(empty.errors?.[0].message).toEqual('A color palette holds 1 to 20 colors');
      const tooMany = Array.from({ length: 21 }, (_, index) => `#0000${index.toString(16).padStart(2, '0')}`);
      const full = await queryAsAdmin({ query: ADD_PALETTE, variables: { input: { name: 'Too many', colors: tooMany } } });
      expect(full.errors?.[0].message).toEqual('A color palette holds 1 to 20 colors');
    });

    it('should let a user who can edit a dashboard create a palette', async () => {
      const result = await queryAsUserWithSuccess(USER_EDITOR, {
        query: ADD_PALETTE,
        variables: { input: { name: 'Editor palette', colors: ['#111111', '#222222'] } },
      });
      editorPaletteId = result.data.colorPaletteAdd.id;
      createdPaletteIds.push(editorPaletteId);
      expect(result.data.colorPaletteAdd.canManage).toBe(true);
    });

    it('should forbid a user who can neither edit a dashboard nor manage the customization to create one', async () => {
      await queryAsUserIsExpectedForbidden(USER_CONNECTOR, {
        query: ADD_PALETTE,
        variables: { input: { name: 'Connector palette', colors: ['#333333'] } },
      });
    });
  });

  describe('reading', () => {
    it('should let every user read and list the saved palettes', async () => {
      const read = await queryAsUserWithSuccess(USER_PARTICIPATE, { query: READ_PALETTE, variables: { id: adminPaletteId } });
      expect(read.data.colorPalette.name).toEqual('Integration palette');
      // Only the creator or a user who can manage the customization may change it
      expect(read.data.colorPalette.canManage).toBe(false);
      const list = await queryAsUserWithSuccess(USER_PARTICIPATE, { query: LIST_PALETTES, variables: {} });
      const names = list.data.colorPalettes.edges.map(({ node }: { node: { name: string } }) => node.name);
      expect(names).toEqual(expect.arrayContaining(['Editor palette', 'Integration palette']));
    });
  });

  describe('update and deletion rights', () => {
    it('should let its creator change a palette', async () => {
      const result = await queryAsUserWithSuccess(USER_EDITOR, {
        query: PATCH_PALETTE,
        variables: { id: editorPaletteId, input: [{ key: 'colors', value: ['#444444', '#555555', '#666666'] }] },
      });
      expect(result.data.colorPaletteFieldPatch.colors).toEqual(['#444444', '#555555', '#666666']);
    });

    it('should forbid another user who cannot manage the customization to change or delete it', async () => {
      await queryAsUserIsExpectedForbidden(USER_DISINFORMATION_ANALYST, {
        query: PATCH_PALETTE,
        variables: { id: editorPaletteId, input: [{ key: 'name', value: ['Taken over'] }] },
      });
      await queryAsUserIsExpectedForbidden(USER_DISINFORMATION_ANALYST, { query: DELETE_PALETTE, variables: { id: editorPaletteId } });
    });

    it('should let a user who can manage the customization change the palette of another', async () => {
      const result = await queryAsAdminWithSuccess({
        query: PATCH_PALETTE,
        variables: { id: editorPaletteId, input: [{ key: 'description', value: ['Reviewed by an admin'] }] },
      });
      expect(result.data.colorPaletteFieldPatch.description).toEqual('Reviewed by an admin');
    });

    it('should refuse a rename to a name already taken, but accept its own name', async () => {
      const taken = await queryAsAdmin({
        query: PATCH_PALETTE,
        variables: { id: editorPaletteId, input: [{ key: 'name', value: ['integration palette'] }] },
      });
      expect(taken.errors?.[0].message).toEqual('A color palette with this name already exists');
      const same = await queryAsAdminWithSuccess({
        query: PATCH_PALETTE,
        variables: { id: editorPaletteId, input: [{ key: 'name', value: ['EDITOR palette'] }] },
      });
      expect(same.data.colorPaletteFieldPatch.name).toEqual('EDITOR palette');
    });

    it('should refuse to change anything but the name, description and colors', async () => {
      const result = await queryAsAdmin({
        query: PATCH_PALETTE,
        variables: { id: editorPaletteId, input: [{ key: 'creator_id', value: ['someone'] }] },
      });
      expect(result.errors?.[0].message).toEqual('Only the name, description and colors of a palette can be changed');
    });
  });

  describe('usage', () => {
    it('should count nothing for a palette nobody uses', async () => {
      const result = await queryAsAdminWithSuccess({ query: PALETTE_USAGE, variables: { id: editorPaletteId } });
      expect(result.data.colorPalette.usage).toEqual({
        widgets_count: 0,
        dashboards_count: 0,
        themes_count: 0,
        dashboards: [],
        hidden_dashboards_count: 0,
        themes: [],
      });
    });

    it('should count the widgets, dashboards and themes using a palette', async () => {
      const workspace = await queryAsAdminWithSuccess({
        query: ADD_WORKSPACE,
        variables: { input: { type: 'dashboard', name: 'Palette usage dashboard' } },
      });
      const dashboardId = workspace.data.workspaceAdd.id;
      createdWorkspaceIds.push(dashboardId);
      const manifest = toB64({
        config: { colorPalette: savedPalette(adminPaletteId) },
        widgets: {
          first: { id: 'first', parameters: { colorPalette: savedPalette(adminPaletteId) } },
          second: { id: 'second', parameters: { colorPalette: savedPalette(adminPaletteId) } },
          other: { id: 'other', parameters: { colorPalette: { id: 'default' } } },
        },
      });
      await queryAsAdminWithSuccess({ query: PATCH_WORKSPACE, variables: { id: dashboardId, input: [{ key: 'manifest', value: [manifest] }] } });

      const theme = await queryAsAdminWithSuccess({
        query: ADD_THEME,
        variables: { input: { ...THEME_INPUT, name: 'Palette usage theme', theme_chart_palette: JSON.stringify(savedPalette(adminPaletteId)) } },
      });
      createdThemeIds.push(theme.data.themeAdd.id);

      const result = await queryAsAdminWithSuccess({ query: PALETTE_USAGE, variables: { id: adminPaletteId } });
      expect(result.data.colorPalette.usage).toEqual({
        widgets_count: 2,
        dashboards_count: 1,
        themes_count: 1,
        dashboards: [{ id: dashboardId, name: 'Palette usage dashboard', widgets: 2, dashboard_palette: true }],
        hidden_dashboards_count: 0,
        themes: [{ id: theme.data.themeAdd.id, name: 'Palette usage theme' }],
      });
    });

    it('should only count the dashboards a user cannot open', async () => {
      const result = await queryAsUserWithSuccess(USER_EDITOR, { query: PALETTE_USAGE, variables: { id: adminPaletteId } });
      const { usage } = result.data.colorPalette;
      expect(usage.widgets_count).toEqual(2);
      expect(usage.dashboards_count).toEqual(1);
      expect(usage.dashboards).toEqual([]);
      expect(usage.hidden_dashboards_count).toEqual(1);
    });
  });

  describe('without the DASHBOARD_COLORS feature flag', () => {
    it('should refuse to read, create, change or delete a palette', async () => {
      await withoutFeatureFlags(async () => {
        const read = await queryAsAdmin({ query: READ_PALETTE, variables: { id: adminPaletteId } });
        expect(read.errors?.[0].message).toEqual('Feature is disabled');
        const list = await queryAsAdmin({ query: LIST_PALETTES, variables: {} });
        expect(list.errors?.[0].message).toEqual('Feature is disabled');
        const add = await queryAsAdmin({ query: ADD_PALETTE, variables: { input: { name: 'Flag off', colors: ['#777777'] } } });
        expect(add.errors?.[0].message).toEqual('Feature is disabled');
        const patch = await queryAsAdmin({
          query: PATCH_PALETTE,
          variables: { id: adminPaletteId, input: [{ key: 'description', value: ['Flag off'] }] },
        });
        expect(patch.errors?.[0].message).toEqual('Feature is disabled');
        const remove = await queryAsAdmin({ query: DELETE_PALETTE, variables: { id: adminPaletteId } });
        expect(remove.errors?.[0].message).toEqual('Feature is disabled');
      });
    });

    it('should neither store nor return the chart palette of a theme', async () => {
      await withoutFeatureFlags(async () => {
        const theme = await queryAsAdminWithSuccess({
          query: ADD_THEME,
          variables: { input: { ...THEME_INPUT, name: 'Theme without flag', theme_chart_palette: JSON.stringify(savedPalette(adminPaletteId)) } },
        });
        createdThemeIds.push(theme.data.themeAdd.id);
        expect(theme.data.themeAdd.theme_chart_palette).toBeNull();
      });
      // Back with the flag: the palette was not stored, the theme does not use it
      const result = await queryAsAdminWithSuccess({ query: PALETTE_USAGE, variables: { id: adminPaletteId } });
      expect(result.data.colorPalette.usage.themes_count).toEqual(1);
    });
  });

  describe('deletion', () => {
    it('should let its creator delete a palette', async () => {
      const result = await queryAsUserWithSuccess(USER_EDITOR, { query: DELETE_PALETTE, variables: { id: editorPaletteId } });
      expect(result.data.colorPaletteDelete).toEqual(editorPaletteId);
      const read = await queryAsUser(USER_EDITOR, { query: READ_PALETTE, variables: { id: editorPaletteId } });
      expect(read.data?.colorPalette).toBeNull();
      createdPaletteIds.splice(createdPaletteIds.indexOf(editorPaletteId), 1);
    });
  });
});
