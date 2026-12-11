import type { DataTableViewNode } from '../../model/dataTableViewTypes';
import { DEFAULT_VIEW_ID } from '../../model/dataTableViewState';
import type { DataTableViewsController } from '../../state/useDataTableViewsController';

export const CREATE_VIEW_TAB = '__create-view__';
export const TAB_NAME_MAX_WIDTH = 180;
export const DESTRUCTIVE_COLOR = 'var(--color-feedback-error-primary)';
// What a tab keeps when the row is narrow: the tabs shrink (their names end with an ellipsis) so that the "+" always shows
export const TAB_MIN_WIDTH = 96;

// A view of somebody else is shared with the user. The members of a view are only given to the ones who manage it: the creator knows
// it is shared when it has members other than the creator.
export const isShared = (view: DataTableViewNode, meId: string) => (
  view.creator_id !== meId || (view.authorizedMembers ?? []).some((member) => member.member_id !== view.creator_id)
);

/**
 * Whether the tab of a view has actions. The default view of the platform has one only when the user opens another view first
 * (to open the default view first again): without it, there is no menu to open.
 */
export const hasViewActions = (views: DataTableViewsController, viewId: string) => viewId !== DEFAULT_VIEW_ID || !!views.defaultViewId;
