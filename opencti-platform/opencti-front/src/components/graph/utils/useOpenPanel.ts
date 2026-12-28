import { useCallback, useEffect, useState } from 'react';
import type { OpenPanel } from './graphToolbarOverflow';

interface PanelCandidate {
  id: string;
  panel?: unknown;
  disabledReason?: string;
}

/**
 * The panel action whose panel is open, in the row or as a submenu of "More actions".
 * The toolbar keeps that action where it is while the panel is open (see `keepOpenPanelInPlace`).
 * An action that becomes disabled closes its panel, which stays closed once the action is available again.
 */
const useOpenPanel = (actions: readonly PanelCandidate[]) => {
  const [openPanel, setOpenPanel] = useState<OpenPanel | null>(null);
  const action = openPanel ? actions.find(({ id }) => id === openPanel.id) : undefined;
  const closed = !!openPanel && (!action?.panel || !!action.disabledReason);
  useEffect(() => {
    if (closed) setOpenPanel(null);
  }, [closed]);

  const onPanelOpenChange = useCallback((id: string, inRow: boolean, open: boolean) => {
    // A submenu reports its close when it unmounts: it must not close another panel opened since.
    setOpenPanel((current) => {
      if (open) return { id, inRow };
      return current?.id === id ? null : current;
    });
  }, []);

  return { openPanel: closed ? null : openPanel, onPanelOpenChange };
};

export default useOpenPanel;
