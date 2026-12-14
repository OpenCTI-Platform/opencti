import { afterEach, assert, describe, it, expect, vi } from 'vitest';
import { act, renderHook } from '@testing-library/react';
import fileDownload from 'js-file-download';
import { emptyFilterGroup } from 'src/utils/filters/filtersUtils';
import { Widget } from 'src/utils/widget/widget';
import { dayAgo, formatDate } from '../../utils/Time';
import { DashboardLike, DashboardManifest, DashboardWidget } from './dashboard-types';
import useDashboard from './useDashboard';

// Bypass JSON & B64 serilization from the process to make it
// easier (and faster) to run & debug tests
vi.mock(import('./dashboard-utils'), async (importOriginal) => {
  const mockedSerialize = (manifest: DashboardManifest) => manifest as unknown as string;
  const mockedDeserialize = (manifest: string | null | undefined) => manifest as unknown as DashboardManifest;
  const originalModule = await importOriginal();
  return {
    ...originalModule,
    serializeDashboardManifestForBackend: mockedSerialize,
    deserializeDashboardManifestForFrontend: mockedDeserialize,
  };
});
const fakeSerialize = (manifest: DashboardManifest) => manifest as unknown as string;
// A save that succeeds at once: the dashboard sends its next write only once the previous one is done.
const completingSaveSpy = () => vi.fn((_id: string, _manifest: string, _noRefresh: boolean, onCompleted: () => void) => onCompleted());

vi.mock('js-file-download');

describe('useDashboard', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  describe('reading an empty dashboard', () => {
    it('returns empty data structures', () => {
      const entity = {
        id: '8b5aa367-3ed7-40ca-a3ff-3dc326327b49',
        manifest: fakeSerialize({
          config: {},
          widgets: {},
        }),
      };
      const { result } = renderHook(() => useDashboard({ entity }));
      const { widgetsArray, widgetsLayouts } = result.current;
      expect(widgetsArray).toStrictEqual([]);
      expect(widgetsLayouts).toStrictEqual({});
    });
  });

  describe('reading dashboard variables', () => {
    it('exposes the manifest variables, or an empty list without any', () => {
      const variables: DashboardManifest['variables'] = [{ id: 'v1', name: 'Sector', type: 'text', restriction: { mode: 'none' }, defaultValue: 'x' }];
      const entityWithVariables = { id: 'with', manifest: fakeSerialize({ config: {}, widgets: {}, variables }) };
      const entityWithout = { id: 'without', manifest: fakeSerialize({ config: {}, widgets: {} }) };
      const withVariables = renderHook(() => useDashboard({ entity: entityWithVariables }));
      expect(withVariables.result.current.variables).toStrictEqual(variables);
      const without = renderHook(() => useDashboard({ entity: entityWithout }));
      expect(without.result.current.variables).toStrictEqual([]);
    });
  });

  describe('using handleAddWidget to insert a widget', () => {
    const widget = {
      id: 'cf12d6b4-2884-4c68-9afa-79b2242651f3',
      type: 'text',
      perspective: 'entities',
      parameters: {
        title: 'Some title',
        interval: null,
        stacked: false,
        legend: true,
        distributed: false,
        content: 'Some content',
      },
      dataSelection: [{
        label: 'Some data',
        number: 10,
        sort_by: 'created_at',
        sort_mode: 'desc',
        attribute: 'entity_type',
        date_attribute: 'created_at',
        perspective: null,
        isTo: true,
        filters: emptyFilterGroup,
        dynamicFrom: emptyFilterGroup,
        dynamicTo: emptyFilterGroup,
      }],
    } satisfies Widget;

    it('adds a first widget to the layout', () => {
      const entity = {
        id: '802cbd27-7af4-4eb8-a5d2-3eee65f7049f',
        manifest: fakeSerialize({
          config: {},
          widgets: {},
        }),
      };
      const saveSpy = completingSaveSpy();
      const { result, rerender } = renderHook((entity: DashboardLike) => useDashboard({
        entity,
        onSave: saveSpy,
      }), { initialProps: entity });

      // Act: add widget to the dashboard
      act(() => result.current.handleAddWidget(widget));

      const addedWidget = {
        ...widget,
        layout: {
          i: widget.id,
          x: 0,
          y: 0,
          w: 4,
          h: 2,
          moved: false,
          static: false,
        },
      };
      const expectedSerializedManifest = fakeSerialize({
        config: {},
        widgets: { [addedWidget.id]: addedWidget },
      });
      expect(saveSpy).toHaveBeenCalledExactlyOnceWith(
        entity.id,
        expectedSerializedManifest,
        false,
        expect.any(Function),
        expect.any(Function),
      );

      // Re-render to mimick entity getting updated in the store
      rerender({ ...entity, manifest: expectedSerializedManifest });
      expect(result.current.widgetsArray).toContainEqual(addedWidget);
      expect(result.current.widgetsLayouts).toStrictEqual({
        [addedWidget.id]: addedWidget.layout,
      });
    });

    it('adds a widget at the bottom of the layout', () => {
      const existingWidget = {
        id: '474752bc-4a56-4b05-8230-633b0ca97cb2',
        type: 'text',
        perspective: 'entities',
        dataSelection: [],
        layout: {
          i: '474752bc-4a56-4b05-8230-633b0ca97cb2',
          x: 0,
          y: 7,
          w: 4,
          h: 4,
          moved: false,
          static: false,
        },
      } as DashboardWidget;
      const entity = {
        id: '802cbd27-7af4-4eb8-a5d2-3eee65f7049f',
        manifest: fakeSerialize({
          config: {},
          widgets: {
            [existingWidget.id]: existingWidget,
          },
        }),
      };
      const saveSpy = completingSaveSpy();
      const { result, rerender } = renderHook((entity: DashboardLike) => useDashboard({
        entity,
        onSave: saveSpy,
      }), { initialProps: entity });

      // Act: add widget to the dashboard
      act(() => result.current.handleAddWidget(widget));

      const addedWidget = {
        ...widget,
        layout: {
          i: widget.id,
          x: 0,
          y: 11, // Added at the bottom of the dashboard
          w: 4,
          h: 2,
          moved: false,
          static: false,
        },
      };
      const expectedSerializedManifest = fakeSerialize({
        config: {},
        widgets: {
          [existingWidget.id]: existingWidget,
          [addedWidget.id]: addedWidget,
        },
      });
      expect(saveSpy).toHaveBeenCalledExactlyOnceWith(
        entity.id,
        expectedSerializedManifest,
        false,
        expect.any(Function),
        expect.any(Function),
      );

      // Re-render to mimick entity getting updated in the store
      rerender({ ...entity, manifest: expectedSerializedManifest });
      expect(result.current.widgetsArray).toContainEqual(existingWidget);
      expect(result.current.widgetsArray).toContainEqual(addedWidget);
      expect(result.current.widgetsLayouts).toStrictEqual({
        [existingWidget.id]: existingWidget.layout,
        [addedWidget.id]: addedWidget.layout,
      });
    });
  });

  describe('using handleDateChange to configure the date range of the dashboard', () => {
    it('applies absolute date range and relative range', () => {
      const entity = {
        id: '802cbd27-7af4-4eb8-a5d2-3eee65f7049f',
        manifest: fakeSerialize({
          config: {},
          widgets: {},
        }),
      };
      const saveSpy = completingSaveSpy();
      const { result, rerender } = renderHook((entity: DashboardLike) => useDashboard({
        entity,
        onSave: saveSpy,
      }), { initialProps: entity });

      // Act: change date range
      const startDate = formatDate('2026-04-27 22:39');
      act(() => result.current.handleDateChange('startDate', startDate));

      let expectedSerializedManifest = fakeSerialize({
        config: {
          startDate,
        },
        widgets: {},
      });
      expect(saveSpy).toHaveBeenCalledWith(
        entity.id,
        expectedSerializedManifest,
        false,
        expect.any(Function),
        expect.any(Function),
      );

      // Re-render to mimick entity getting updated in the store
      rerender({ ...entity, manifest: expectedSerializedManifest });
      expect(result.current.config).toMatchObject({ startDate });

      // Act: change endDate
      const endDate = formatDate('2026-04-27 23:39');
      act(() => result.current.handleDateChange('endDate', endDate));

      expectedSerializedManifest = fakeSerialize({
        config: {
          startDate,
          endDate,
        },
        widgets: {},
      });
      expect(saveSpy).toHaveBeenCalledWith(
        entity.id,
        expectedSerializedManifest,
        false,
        expect.any(Function),
        expect.any(Function),
      );

      // Re-render to mimick entity getting updated in the store
      rerender({ ...entity, manifest: expectedSerializedManifest });
      expect(result.current.config).toMatchObject({
        startDate,
        endDate,
      });

      // Act: apply relativeDate
      const relativeDate = dayAgo();
      act(() => result.current.handleDateChange('relativeDate', relativeDate));

      expectedSerializedManifest = fakeSerialize({
        config: {
          startDate: null,
          endDate: null,
          relativeDate,
        },
        widgets: {},
      });
      expect(saveSpy).toHaveBeenCalledWith(
        entity.id,
        expectedSerializedManifest,
        false,
        expect.any(Function),
        expect.any(Function),
      );

      // Re-render to mimick entity getting updated in the store
      rerender({ ...entity, manifest: expectedSerializedManifest });
      expect(result.current.config).toMatchObject({
        startDate: null,
        endDate: null,
        relativeDate,
      });
    });
  });

  describe('using handleUpdateWidget to update a widget in the dashboard', () => {
    it('applies the updated config', () => {
      const existingWidget = {
        id: '474752bc-4a56-4b05-8230-633b0ca97cb2',
        type: 'text',
        perspective: 'entities',
        dataSelection: [],
        layout: {
          i: '474752bc-4a56-4b05-8230-633b0ca97cb2',
          x: 0,
          y: 7,
          w: 4,
          h: 4,
          moved: false,
          static: false,
        },
        parameters: {
          title: 'Initial title',
        },
      } as DashboardWidget;
      const entity = {
        id: '802cbd27-7af4-4eb8-a5d2-3eee65f7049f',
        manifest: fakeSerialize({
          config: {},
          widgets: {
            [existingWidget.id]: existingWidget,
          },
        }),
      };
      const saveSpy = completingSaveSpy();
      const { result, rerender } = renderHook((entity: DashboardLike) => useDashboard({
        entity,
        onSave: saveSpy,
      }), { initialProps: entity });

      // Act: update widget
      const updatedWidget = {
        ...existingWidget,
        parameters: {
          title: 'Modified title',
        },
      };
      act(() => result.current.handleUpdateWidget(updatedWidget));

      const expectedSerializedManifest = fakeSerialize({
        config: {},
        widgets: {
          [existingWidget.id]: updatedWidget,
        },
      });
      expect(saveSpy).toHaveBeenCalledExactlyOnceWith(
        entity.id,
        expectedSerializedManifest,
        false,
        expect.any(Function),
        expect.any(Function),
      );

      // Re-render to mimick entity getting updated in the store
      rerender({ ...entity, manifest: expectedSerializedManifest });
      expect(result.current.widgetsArray).not.toContainEqual(existingWidget);
      expect(result.current.widgetsArray).toContainEqual(updatedWidget);
    });
  });

  describe('using handleDeleteWidget to delete a widget in the dashboard', () => {
    it('applies the deletion', () => {
      const existingWidget = {
        id: '474752bc-4a56-4b05-8230-633b0ca97cb2',
        type: 'text',
        perspective: 'entities',
        dataSelection: [],
        layout: {
          i: '474752bc-4a56-4b05-8230-633b0ca97cb2',
          x: 0,
          y: 7,
          w: 4,
          h: 4,
          moved: false,
          static: false,
        },
      } as DashboardWidget;
      const entity = {
        id: '802cbd27-7af4-4eb8-a5d2-3eee65f7049f',
        manifest: fakeSerialize({
          config: {},
          widgets: {
            [existingWidget.id]: existingWidget,
          },
        }),
      };
      const saveSpy = completingSaveSpy();
      const { result, rerender } = renderHook((entity: DashboardLike) => useDashboard({
        entity,
        onSave: saveSpy,
      }), { initialProps: entity });

      // Act: delete widget
      act(() => result.current.handleDeleteWidget(existingWidget.id));

      const expectedSerializedManifest = fakeSerialize({
        config: {},
        widgets: {},
      });
      expect(saveSpy).toHaveBeenCalledExactlyOnceWith(
        entity.id,
        expectedSerializedManifest,
        false,
        expect.any(Function),
        expect.any(Function),
      );

      // Re-render to mimick entity getting updated in the store
      rerender({ ...entity, manifest: expectedSerializedManifest });
      expect(result.current.widgetsArray).toStrictEqual([]);
      expect(result.current.widgetsLayouts).toStrictEqual({});
    });
  });

  describe('using handleDuplicateWidget to duplicate a widget in the dashboard', () => {
    it('applies the duplication', () => {
      const existingWidget = {
        id: '474752bc-4a56-4b05-8230-633b0ca97cb2',
        type: 'text',
        perspective: 'entities',
        dataSelection: [],
        layout: {
          i: '474752bc-4a56-4b05-8230-633b0ca97cb2',
          x: 0,
          y: 7,
          w: 4,
          h: 4,
          moved: false,
          static: false,
        },
      } as DashboardWidget;
      const entity = {
        id: '802cbd27-7af4-4eb8-a5d2-3eee65f7049f',
        manifest: fakeSerialize({
          config: {},
          widgets: {
            [existingWidget.id]: existingWidget,
          },
        }),
      };
      const saveSpy = completingSaveSpy();
      const { result, rerender } = renderHook((entity: DashboardLike) => useDashboard({
        entity,
        onSave: saveSpy,
      }), { initialProps: entity });

      // Act: duplicate widget
      act(() => result.current.handleDuplicateWidget(existingWidget));

      const duplicatedWidget = {
        ...existingWidget,
        id: '9d6dfe5d-0471-4f6c-a578-9468d83ccfca',
        layout: {
          i: '9d6dfe5d-0471-4f6c-a578-9468d83ccfca',
          x: 0,
          y: 11, // Added at the bottom of the dashboard
          w: 4,
          h: 2,
          moved: false,
          static: false,
        },
      };
      const expectedSerializedManifest = fakeSerialize({
        config: {},
        widgets: {
          [existingWidget.id]: existingWidget,
          [duplicatedWidget.id]: {
            ...duplicatedWidget,
          },
        },
      });

      // Re-render to mimick entity getting updated in the store
      rerender({ ...entity, manifest: expectedSerializedManifest });
      expect(result.current.widgetsArray).toContainEqual(existingWidget);
      expect(result.current.widgetsArray).toContainEqual(duplicatedWidget);
      expect(result.current.widgetsLayouts).toStrictEqual({
        [existingWidget.id]: existingWidget.layout,
        [duplicatedWidget.id]: duplicatedWidget.layout,
      });
    });
  });

  describe('using handleLayoutChange to edit the layout of the dashboard', () => {
    it('applies the layout change and calls onSave with noRefresh=true', () => {
      vi.useFakeTimers();
      const existingWidget = {
        id: '474752bc-4a56-4b05-8230-633b0ca97cb2',
        type: 'text',
        perspective: 'entities',
        dataSelection: [],
        layout: {
          i: '474752bc-4a56-4b05-8230-633b0ca97cb2',
          x: 0,
          y: 7,
          w: 4,
          h: 4,
          moved: false,
          static: false,
        },
      } as DashboardWidget;
      const entity = {
        id: '802cbd27-7af4-4eb8-a5d2-3eee65f7049f',
        manifest: fakeSerialize({
          config: {},
          widgets: {
            [existingWidget.id]: existingWidget,
          },
        }),
      };
      const saveSpy = completingSaveSpy();
      const { result } = renderHook((entity: DashboardLike) => useDashboard({
        entity,
        onSave: saveSpy,
      }), { initialProps: entity });

      expect(result.current.widgetsLayouts).toStrictEqual({
        [existingWidget.id]: existingWidget.layout,
      });

      // Act: change layout
      act(() => result.current.handleLayoutChange([{
        ...existingWidget.layout,
        x: 2,
        w: 7,
      }]));

      act(() => {
        vi.advanceTimersByTime(300);
      });
      // Call twice to check noop when layouts are equal
      act(() => result.current.handleLayoutChange([{
        ...existingWidget.layout,
        x: 2,
        w: 7,
      }]));

      const expectedSerializedManifest = fakeSerialize({
        config: {},
        widgets: {
          [existingWidget.id]: {
            ...existingWidget,
            layout: {
              ...existingWidget.layout,
              x: 2,
              w: 7,
            },
          },
        },
      });
      expect(saveSpy).toHaveBeenCalledExactlyOnceWith(
        entity.id,
        expectedSerializedManifest,
        true,
        expect.any(Function),
        expect.any(Function),
      );
      expect(result.current.widgetsLayouts).toStrictEqual({
        [existingWidget.id]: {
          ...existingWidget.layout,
          x: 2,
          w: 7,
        },
      });
    });
  });

  describe('using handleImportWidget to import a widget into the dashboard', () => {
    it('calls onImportWidget prop if provided with synced widget layouts', () => {
      const existingWidget = {
        id: '474752bc-4a56-4b05-8230-633b0ca97cb2',
        type: 'text',
        perspective: 'entities',
        dataSelection: [],
        layout: {
          i: '474752bc-4a56-4b05-8230-633b0ca97cb2',
          x: 0,
          y: 7,
          w: 4,
          h: 4,
          moved: false,
          static: false,
        },
      } as DashboardWidget;
      const entity = {
        id: '802cbd27-7af4-4eb8-a5d2-3eee65f7049f',
        manifest: fakeSerialize({
          config: {},
          widgets: {
            [existingWidget.id]: existingWidget,
          },
        }),
      };
      const importWidgetSpy = vi.fn();
      const { result } = renderHook((entity: DashboardLike) => useDashboard({
        entity,
        onImportWidget: importWidgetSpy,
      }), { initialProps: entity });

      // Act: change layout
      act(() => result.current.handleLayoutChange([{
        ...existingWidget.layout,
        x: 2,
        w: 7,
      }]));

      const fakeFile = {} as unknown as File;

      // Act: import widget
      act(() => result.current.handleImportWidget(fakeFile));

      const expectedSerializedManifest = fakeSerialize({
        config: {},
        widgets: {
          [existingWidget.id]: {
            ...existingWidget,
            layout: {
              ...existingWidget.layout,
              x: 2,
              w: 7,
            },
          },
        },
      });
      expect(importWidgetSpy).toHaveBeenCalledExactlyOnceWith(
        entity.id,
        fakeFile,
        expectedSerializedManifest,
      );
    });
  });

  describe('using handleExportWidget to export a widget from the dashboard', () => {
    it('does not crash when onExportWidget is not provided', async () => {
      const existingWidget = {
        id: '474752bc-4a56-4b05-8230-633b0ca97cb2',
        type: 'text',
        perspective: 'entities',
        dataSelection: [],
        layout: {
          i: '474752bc-4a56-4b05-8230-633b0ca97cb2',
          x: 0,
          y: 7,
          w: 4,
          h: 4,
          moved: false,
          static: false,
        },
      } as DashboardWidget;
      const entity = {
        id: '802cbd27-7af4-4eb8-a5d2-3eee65f7049f',
        manifest: fakeSerialize({
          config: {},
          widgets: {
            [existingWidget.id]: existingWidget,
          },
        }),
      };
      const { result } = renderHook((entity: DashboardLike) => useDashboard({
        entity,
        onExportWidget: undefined, // Intentionally not provided
      }), { initialProps: entity });

      // Act: export widget
      assert.doesNotThrow(async () => {
        await act(async () => result.current.handleExportWidget(entity.id, {
          id: existingWidget.id,
          type: existingWidget.type,
        }));
      });
    });

    it('triggers a file download with a correctly formatted name', async () => {
      const existingWidget = {
        id: '474752bc-4a56-4b05-8230-633b0ca97cb2',
        type: 'text',
        perspective: 'entities',
        dataSelection: [],
        layout: {
          i: '474752bc-4a56-4b05-8230-633b0ca97cb2',
          x: 0,
          y: 7,
          w: 4,
          h: 4,
          moved: false,
          static: false,
        },
      } as DashboardWidget;
      const entity = {
        id: '802cbd27-7af4-4eb8-a5d2-3eee65f7049f',
        manifest: fakeSerialize({
          config: {},
          widgets: {
            [existingWidget.id]: existingWidget,
          },
        }),
      };
      const exportWidgetStub = vi.fn().mockResolvedValue('some-string');
      const { result } = renderHook((entity: DashboardLike) => useDashboard({
        entity,
        onExportWidget: exportWidgetStub,
      }), { initialProps: entity });

      // Act: export widget
      await act(async () => result.current.handleExportWidget(entity.id, {
        id: existingWidget.id,
        type: existingWidget.type,
      }));

      expect(vi.mocked(fileDownload)).toHaveBeenCalledExactlyOnceWith(
        expect.any(Blob),
        expect.stringMatching(new RegExp(`^[0-9]{8}_octi_widget_${existingWidget.type}.json$`, 'i')),
      );
    });
  });

  describe('using handleResize to notify a resize is occurring', () => {
    it('mutates the idToResize value', () => {
      const existingWidget = {
        id: '474752bc-4a56-4b05-8230-633b0ca97cb2',
        type: 'text',
        perspective: 'entities',
        dataSelection: [],
        layout: {
          i: '474752bc-4a56-4b05-8230-633b0ca97cb2',
          x: 0,
          y: 7,
          w: 4,
          h: 4,
          moved: false,
          static: false,
        },
      } as DashboardWidget;
      const entity = {
        id: '802cbd27-7af4-4eb8-a5d2-3eee65f7049f',
        manifest: fakeSerialize({
          config: {},
          widgets: {
            [existingWidget.id]: existingWidget,
          },
        }),
      };
      const saveSpy = completingSaveSpy();
      const { result } = renderHook((entity: DashboardLike) => useDashboard({
        entity,
        onSave: saveSpy,
      }), { initialProps: entity });

      expect(result.current.idToResize).toBe(null);

      // Act: resize
      act(() => result.current.handleResize(existingWidget.id));

      expect(result.current.idToResize).toBe(existingWidget.id);
    });
  });

  describe('using handleConfigChange to change the dashboard config', () => {
    const widget = {
      id: '474752bc-4a56-4b05-8230-633b0ca97cb2',
      type: 'text',
      perspective: 'entities',
      dataSelection: [],
      layout: { i: '474752bc-4a56-4b05-8230-633b0ca97cb2', x: 0, y: 0, w: 4, h: 4, moved: false, static: false },
    } as DashboardWidget;
    const entity = {
      id: '802cbd27-7af4-4eb8-a5d2-3eee65f7049f',
      manifest: fakeSerialize({ config: { relativeDate: 'days-7' }, widgets: { [widget.id]: widget } }),
    };

    it('saves a config patch with the current widget layouts, without touching the other keys', async () => {
      vi.useFakeTimers();
      const saveSpy = vi.fn((_id, _manifest, _noRefresh, onCompleted: () => void) => onCompleted());
      const { result } = renderHook(() => useDashboard({ entity, onSave: saveSpy }));
      act(() => result.current.handleLayoutChange([{ ...widget.layout, x: 4 }]));
      // Before the layout save delay: the pending layout save is replaced by this one.
      await act(() => result.current.handleConfigChange({ allowViewersToEditTimeFilters: true }));
      act(() => {
        vi.advanceTimersByTime(300);
      });
      expect(saveSpy).toHaveBeenCalledTimes(1);
      const saved = saveSpy.mock.calls[0][1] as unknown as DashboardManifest;
      expect(saved.config).toStrictEqual({ relativeDate: 'days-7', allowViewersToEditTimeFilters: true });
      expect(saved.widgets[widget.id].layout.x).toBe(4);
    });

    it('sends one write at a time, each one built on the previous one', async () => {
      const completions: (() => void)[] = [];
      const saveSpy = vi.fn((_id: string, _manifest: string, _noRefresh: boolean, onCompleted: () => void) => {
        completions.push(onCompleted);
      });
      const { result } = renderHook(() => useDashboard({ entity, onSave: saveSpy }));
      const first = result.current.handleConfigChange({ allowViewersToEditTimeFilters: true });
      const second = result.current.handleConfigChange({ allowViewersToChangeVariables: true });
      // The second one waits: sent now, it would be built on the manifest the first one is replacing.
      expect(saveSpy).toHaveBeenCalledTimes(1);
      act(() => completions[0]());
      expect(saveSpy).toHaveBeenCalledTimes(2);
      expect((saveSpy.mock.calls[1][1] as unknown as DashboardManifest).config)
        .toStrictEqual({ relativeDate: 'days-7', allowViewersToEditTimeFilters: true, allowViewersToChangeVariables: true });
      act(() => completions[1]());
      await Promise.all([first, second]);
    });

    it('keeps a config change in a layout save made while it is being saved', async () => {
      vi.useFakeTimers();
      const completions: (() => void)[] = [];
      const saveSpy = vi.fn((_id: string, _manifest: string, _noRefresh: boolean, onCompleted: () => void) => {
        completions.push(onCompleted);
      });
      const { result } = renderHook(() => useDashboard({ entity, onSave: saveSpy }));
      const saving = result.current.handleConfigChange({ relativeDate: 'months-1' });
      act(() => result.current.handleLayoutChange([{ ...widget.layout, x: 4 }]));
      act(() => {
        vi.advanceTimersByTime(300);
      });
      act(() => completions[0]());
      await saving;
      expect(saveSpy).toHaveBeenCalledTimes(2);
      const [, layoutManifest, noRefresh] = saveSpy.mock.calls[1];
      expect(noRefresh).toBe(true);
      expect((layoutManifest as unknown as DashboardManifest).config).toStrictEqual({ relativeDate: 'months-1' });
      expect((layoutManifest as unknown as DashboardManifest).widgets[widget.id].layout.x).toBe(4);
    });

    it('does not carry a failed change into the next write', async () => {
      const callbacks: { onCompleted: () => void; onError: (error: Error) => void }[] = [];
      const saveSpy = vi.fn((_id: string, _manifest: string, _noRefresh: boolean, onCompleted: () => void, onError: (error: Error) => void) => {
        callbacks.push({ onCompleted, onError });
      });
      const { result } = renderHook(() => useDashboard({ entity, onSave: saveSpy }));
      const failing = result.current.handleConfigChange({ allowViewersToEditTimeFilters: true });
      const next = result.current.handleConfigChange({ allowViewersToChangeVariables: true });
      act(() => callbacks[0].onError(new Error('denied')));
      await expect(failing).rejects.toThrow('denied');
      expect((saveSpy.mock.calls[1][1] as unknown as DashboardManifest).config)
        .toStrictEqual({ relativeDate: 'days-7', allowViewersToChangeVariables: true });
      act(() => callbacks[1].onCompleted());
      await next;
    });

    it('rejects when the save fails', async () => {
      const saveSpy = vi.fn((_id, _manifest, _noRefresh, _onCompleted, onError?: (error: Error) => void) => onError?.(new Error('boom')));
      const { result } = renderHook(() => useDashboard({ entity, onSave: saveSpy }));
      await expect(result.current.handleConfigChange({ allowViewersToChangeVariables: true })).rejects.toThrow('boom');
    });
  });

  describe('the base of a write', () => {
    const widget = {
      id: '474752bc-4a56-4b05-8230-633b0ca97cb2',
      type: 'text',
      perspective: 'entities',
      dataSelection: [],
      layout: { i: '474752bc-4a56-4b05-8230-633b0ca97cb2', x: 0, y: 0, w: 4, h: 4, moved: false, static: false },
    } as DashboardWidget;
    const otherWidget = { ...widget, id: 'added-by-someone-else', layout: { ...widget.layout, i: 'added-by-someone-else', y: 4 } } as DashboardWidget;
    const entity = {
      id: '802cbd27-7af4-4eb8-a5d2-3eee65f7049f',
      manifest: fakeSerialize({ config: { relativeDate: 'days-7' }, widgets: { [widget.id]: widget } }),
    };
    // A save that completes when the test says so.
    const pendingSaveSpy = (completions: (() => void)[]) => vi.fn((_id: string, _manifest: string, _noRefresh: boolean, onCompleted: () => void) => {
      completions.push(onCompleted);
    });

    it('takes a change received from the store during a layout save into account in the next write', async () => {
      vi.useFakeTimers();
      const completions: (() => void)[] = [];
      const saveSpy = pendingSaveSpy(completions);
      const { result, rerender } = renderHook((props: DashboardLike) => useDashboard({ entity: props, onSave: saveSpy }), { initialProps: entity });
      act(() => result.current.handleLayoutChange([{ ...widget.layout, x: 4 }]));
      act(() => {
        vi.advanceTimersByTime(300);
      });
      expect(saveSpy).toHaveBeenCalledTimes(1);
      expect(saveSpy.mock.calls[0][2]).toBe(true);
      // Another editor adds a widget while the layout save is in flight: the subscription updates the store.
      const fromStore = fakeSerialize({ config: { relativeDate: 'days-7' }, widgets: { [widget.id]: widget, [otherWidget.id]: otherWidget } });
      rerender({ ...entity, manifest: fromStore });
      // The layout save completes without refreshing the store.
      act(() => completions[0]());
      act(() => result.current.handleDateChange('relativeDate', 'months-1'));
      expect(saveSpy).toHaveBeenCalledTimes(2);
      const saved = saveSpy.mock.calls[1][1] as unknown as DashboardManifest;
      expect(saved.config.relativeDate).toBe('months-1');
      expect(Object.keys(saved.widgets)).toStrictEqual([widget.id, otherWidget.id]);
    });

    it('starts from the manifest of another dashboard at once, without waiting for a write of the previous one', () => {
      const completions: (() => void)[] = [];
      const saveSpy = pendingSaveSpy(completions);
      const { result, rerender } = renderHook((props: DashboardLike) => useDashboard({ entity: props, onSave: saveSpy }), { initialProps: entity });
      act(() => result.current.handleDateChange('relativeDate', 'months-1'));
      expect(saveSpy).toHaveBeenCalledTimes(1);
      const other = { id: 'other-dashboard', manifest: fakeSerialize({ config: { relativeDate: 'years-1' }, widgets: {} }) };
      rerender(other);
      act(() => result.current.handleDateChange('relativeDate', 'days-1'));
      expect(saveSpy).toHaveBeenCalledTimes(2);
      expect(saveSpy.mock.calls[1][0]).toBe(other.id);
      expect((saveSpy.mock.calls[1][1] as unknown as DashboardManifest).config.relativeDate).toBe('days-1');
      // The write of the previous dashboard completes: nothing more is sent.
      act(() => completions[0]());
      expect(saveSpy).toHaveBeenCalledTimes(2);
    });

    it('drops a layout save of the previous dashboard still pending when another one is shown', () => {
      vi.useFakeTimers();
      const saveSpy = completingSaveSpy();
      const { result, rerender } = renderHook((props: DashboardLike) => useDashboard({ entity: props, onSave: saveSpy }), { initialProps: entity });
      act(() => result.current.handleLayoutChange([{ ...widget.layout, x: 4 }]));
      rerender({ id: 'other-dashboard', manifest: fakeSerialize({ config: {}, widgets: {} }) });
      act(() => {
        vi.advanceTimersByTime(300);
      });
      expect(saveSpy).not.toHaveBeenCalled();
    });
  });

  // TAS-1466: the palette and the gradient of the dashboard (config) and of a widget (parameters) live in the manifest
  describe('keeping the colors of the dashboard and of its widgets', () => {
    const savedPalette = { id: 'saved' as const, paletteId: 'palette-id', name: 'Client A brand', colors: ['#0a3d62', '#e58e26'] };
    const colorGradient = { id: 'custom' as const, start: '#fff3e0', end: '#bf360c' };
    const coloredWidget = {
      id: '474752bc-4a56-4b05-8230-633b0ca97cb2',
      type: 'donut',
      perspective: 'entities',
      dataSelection: [],
      parameters: { colorPalette: { id: 'custom', colors: ['#aa0000'] }, colorGradient },
      layout: { i: '474752bc-4a56-4b05-8230-633b0ca97cb2', x: 0, y: 0, w: 4, h: 4, moved: false, static: false },
    } as unknown as DashboardWidget;
    const coloredEntity = {
      id: '802cbd27-7af4-4eb8-a5d2-3eee65f7049f',
      manifest: fakeSerialize({
        config: { relativeDate: 'days-7', colorPalette: savedPalette, colorGradient } as DashboardManifest['config'],
        widgets: { [coloredWidget.id]: coloredWidget },
      }),
    };
    const lastSaved = (saveSpy: ReturnType<typeof completingSaveSpy>) => saveSpy.mock.calls.at(-1)?.[1] as unknown as DashboardManifest;

    it('keeps the dashboard palette and gradient when the date range changes', () => {
      const saveSpy = completingSaveSpy();
      const { result } = renderHook(() => useDashboard({ entity: coloredEntity, onSave: saveSpy }));
      act(() => result.current.handleDateChange('relativeDate', 'days-30'));
      expect(lastSaved(saveSpy).config).toMatchObject({ relativeDate: 'days-30', colorPalette: savedPalette, colorGradient });
    });

    it('gives a duplicated widget the palette and the gradient of the original', () => {
      const saveSpy = completingSaveSpy();
      const { result } = renderHook(() => useDashboard({ entity: coloredEntity, onSave: saveSpy }));
      act(() => result.current.handleDuplicateWidget(coloredWidget));
      const saved = Object.values(lastSaved(saveSpy).widgets);
      expect(saved).toHaveLength(2);
      saved.forEach((widget) => expect(widget.parameters).toEqual(coloredWidget.parameters));
    });
  });
});
