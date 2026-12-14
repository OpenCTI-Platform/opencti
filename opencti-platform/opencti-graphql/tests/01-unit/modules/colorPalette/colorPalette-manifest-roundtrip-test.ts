import { beforeEach, describe, expect, it, vi } from 'vitest';

// TAS-1466 (US.3 to US.6): the palette and the gradient of a widget and of a dashboard live in its manifest, a saved palette as a reference
// with a snapshot of its colors. Every path that copies a manifest elsewhere must keep them untouched: the file export and import of a
// dashboard, the configuration bundle, the export and import of a widget, and the public dashboard. The reads and writes of the platform
// are replaced, as in workspace-legacy-export-import-test.
vi.mock('../../../../src/database/middleware', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/database/middleware')>()),
  createEntity: vi.fn(),
  updateAttribute: vi.fn(),
}));
vi.mock('../../../../src/database/redis', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/database/redis')>()),
  notify: vi.fn(async (_topic: string, element: unknown) => element),
}));
vi.mock('../../../../src/listener/UserActionListener', () => ({ publishUserAction: vi.fn() }));
vi.mock('../../../../src/utils/fileToContent', () => ({ extractContentFrom: vi.fn() }));
vi.mock('../../../../src/modules/workspace/workspace-utils', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/modules/workspace/workspace-utils')>()),
  convertWidgetsIds: vi.fn(),
  convertDashboardIds: vi.fn(),
}));
vi.mock('../../../../src/modules/savedFilter/savedFilter-domain', () => ({ findSavedFilter: vi.fn() }));

import { createEntity } from '../../../../src/database/middleware';
import { extractContentFrom } from '../../../../src/utils/fileToContent';
import { exportDashboard, generateWidgetExportConfiguration, generateWorkspaceExportConfiguration } from '../../../../src/modules/workspace/workspace-export';
import { workspaceImportConfiguration } from '../../../../src/modules/workspace/workspace-import';
import { importDashboardWidgetConfiguration } from '../../../../src/modules/dashboard/dashboard-utils';
import { createPublicManifest } from '../../../../src/modules/publicDashboard/publicDashboard-domain';
import type { BasicStoreEntityWorkspace } from '../../../../src/modules/workspace/workspace-types';
import { fromB64, toB64 } from '../../../../src/utils/base64';
import type { AuthContext, AuthUser } from '../../../../src/types/user';

const context = { source: 'test' } as AuthContext;
const user = { id: 'user-id' } as AuthUser;

// A saved palette is a reference and the snapshot of its colors, which a widget draws when the palette is gone (other platform, deleted)
const savedPalette = { id: 'saved', paletteId: '6f1c2b3a-4d5e-4f60-8a71-92b3c4d5e6f7', name: 'Client A brand', colors: ['#0a3d62', '#e58e26', '#38ada9'] };
const customPalette = { id: 'custom', colors: ['#aa0000', '#00bb00'] };
const customGradient = { id: 'custom', start: '#fff3e0', end: '#bf360c' };
const dashboardConfig = { relativeDate: 'days-30', colorPalette: savedPalette, colorGradient: { id: 'default' } };
const filters = { mode: 'and', filters: [{ key: ['entity_type'], values: ['Incident'], operator: 'eq', mode: 'or' }], filterGroups: [] };
const widgets = {
  donut: {
    id: 'donut',
    type: 'donut',
    perspective: 'entities',
    dataSelection: [{ label: 'Incidents', attribute: 'severity', filters }],
    parameters: { title: 'By severity', colorPalette: customPalette },
    layout: { i: 'donut', x: 0, y: 0, w: 4, h: 4 },
  },
  heatmap: {
    id: 'heatmap',
    type: 'heatmap',
    perspective: 'entities',
    dataSelection: [{ label: 'Incidents', date_attribute: 'created_at', filters }],
    parameters: { colorGradient: customGradient, colorPalette: savedPalette },
    layout: { i: 'heatmap', x: 4, y: 0, w: 4, h: 4 },
  },
};
const manifest = toB64({ config: dashboardConfig, widgets }) as string;
const workspace = { id: 'workspace-id', type: 'dashboard', name: 'Client A', manifest } as unknown as BasicStoreEntityWorkspace;

type ManifestShape = {
  config: Record<string, unknown>;
  widgets: Record<string, { parameters: Record<string, unknown> }>;
};
// What the colors of a manifest are, whatever the rest became
const colorsOf = (encoded: string) => {
  const { config, widgets: parsedWidgets } = fromB64(encoded) as ManifestShape;
  return {
    config: { colorPalette: config.colorPalette, colorGradient: config.colorGradient },
    widgets: Object.fromEntries(Object.entries(parsedWidgets).map(([id, widget]) => [
      id,
      { colorPalette: widget.parameters.colorPalette, colorGradient: widget.parameters.colorGradient },
    ])),
  };
};
const expectedColors = {
  config: { colorPalette: savedPalette, colorGradient: { id: 'default' } },
  widgets: {
    donut: { colorPalette: customPalette, colorGradient: undefined },
    heatmap: { colorPalette: savedPalette, colorGradient: customGradient },
  },
};

beforeEach(() => {
  vi.clearAllMocks();
});

describe('Colors of a dashboard through its exports (TAS-1466)', () => {
  it('keeps the palette and the gradient of the dashboard and of its widgets in the file export', async () => {
    const file = JSON.parse(await generateWorkspaceExportConfiguration(context, user, workspace));
    expect(colorsOf(file.configuration.manifest)).toEqual(expectedColors);
  });

  it('keeps them in the configuration bundle', async () => {
    const exported = await exportDashboard(context, user, workspace);
    expect(colorsOf(exported.manifest as string)).toEqual(expectedColors);
  });

  it('keeps the palette, its snapshot included, and the gradient of an exported widget', async () => {
    const file = JSON.parse(await generateWidgetExportConfiguration(context, user, workspace, 'heatmap'));
    expect(fromB64(file.configuration).parameters).toEqual({ colorGradient: customGradient, colorPalette: savedPalette });
  });
});

describe('Colors of a dashboard through its imports (TAS-1466)', () => {
  it('writes the palette and the gradient of an imported dashboard as they are in the file', async () => {
    vi.mocked(extractContentFrom).mockResolvedValue({ openCTI_version: '7.0.0', type: 'dashboard', configuration: { name: 'Client A', manifest } } as never);
    vi.mocked(createEntity).mockResolvedValue({ id: 'created-id', name: 'Client A', entity_type: 'Workspace' } as never);
    await workspaceImportConfiguration(context, user, Promise.resolve({}) as never);
    const written = vi.mocked(createEntity).mock.calls[0][2] as { manifest: string };
    // On another platform the saved palette is unknown: the widget then draws its snapshot, no palette is created
    expect(colorsOf(written.manifest)).toEqual(expectedColors);
  });

  it('adds an imported widget with its palette and its gradient', async () => {
    const { id: _, ...exportedWidget } = widgets.heatmap;
    vi.mocked(extractContentFrom).mockResolvedValue({ openCTI_version: '7.0.0', type: 'widget', configuration: toB64(exportedWidget) } as never);
    const { updatedManifest, importedWidgetId } = await importDashboardWidgetConfiguration(context, user, Promise.resolve({}) as never, manifest);
    const imported = (fromB64(updatedManifest as string) as ManifestShape).widgets[importedWidgetId];
    expect(imported.parameters).toEqual({ colorGradient: customGradient, colorPalette: savedPalette });
  });
});

describe('Colors of a public dashboard (TAS-1466)', () => {
  it('serves the palette and the gradient of the dashboard and of its widgets to the visitors, without the filters', () => {
    const publicManifest = createPublicManifest(fromB64(manifest));
    expect(colorsOf(publicManifest as string)).toEqual(expectedColors);
    const served = fromB64(publicManifest as string) as { widgets: Record<string, { dataSelection: Record<string, unknown>[] }> };
    expect(served.widgets.donut.dataSelection[0].filters).toBeUndefined();
  });
});
