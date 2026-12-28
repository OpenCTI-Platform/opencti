import React, { useEffect, useId, useState } from 'react';
import { Alert, ProgressBar } from '@filigran/design-system';
import { useFormatter } from '../../i18n';
import { useGraphContext } from '../GraphContext';

// A quick expansion shows no counter: the line under the toolbar, then its message, are enough.
export const SHOW_AFTER_MS = 1000;

const GraphExpandProgress = () => {
  const { t_i18n } = useFormatter();
  const labelId = useId();
  const { expandProgress } = useGraphContext();
  const running = expandProgress !== undefined;
  const [delayOver, setDelayOver] = useState(false);

  useEffect(() => {
    if (!running) {
      return undefined;
    }
    const timer = setTimeout(() => setDelayOver(true), SHOW_AFTER_MS);
    return () => {
      clearTimeout(timer);
      setDelayOver(false);
    };
  }, [running]);

  if (!running || !delayOver) {
    return null;
  }

  return (
    // Floats over the canvas like the loading alert of the graph, and leaves on its own when done.
    <Alert
      severity="info"
      // Each percent would be read aloud: the message at the end is enough.
      aria-live="off"
      style={{
        position: 'absolute',
        zIndex: 99,
        top: 'calc(var(--spacing) * 8)',
        left: '50%',
        transform: 'translateX(-50%)',
        width: 'calc(var(--spacing) * 80)',
      }}
      title={<span id={labelId}>{t_i18n('Adding neighbors: {percent}%', { values: { percent: expandProgress } })}</span>}
      description={<ProgressBar value={expandProgress} aria-labelledby={labelId} />}
    />
  );
};

export default GraphExpandProgress;
