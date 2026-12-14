import React, { useEffect, useState } from 'react';
import { Icon } from '@filigran/design-system';
import Button from '@common/button/Button';
import { useFormatter } from '../../../components/i18n';
import { isEditable, isOverlayOpen } from '../../../utils/keyboard';
import { isImeComposing } from '../../../utils/domEvent';
import HuntLaunchDialog from './HuntLaunchDialog';

const SHORTCUT = 'h';

// The one primary action of the hunting page. "H" opens it from anywhere on the page, as long as
// the analyst is not typing and no dialog, drawer or menu already owns the keyboard.
const HuntNewButton = () => {
  const { t_i18n } = useFormatter();
  const [open, setOpen] = useState(false);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.defaultPrevented || isImeComposing(event)) return;
      if (event.key.toLowerCase() !== SHORTCUT || event.ctrlKey || event.metaKey || event.altKey) return;
      if (isEditable(event.target) || isOverlayOpen()) return;
      event.preventDefault();
      setOpen(true);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  return (
    <>
      <Button
        startIcon={<Icon name="plus" size={16} />}
        onClick={() => setOpen(true)}
        aria-keyshortcuts="H"
        title={`${t_i18n('New hunt')} (H)`}
      >
        {t_i18n('New hunt')}
      </Button>
      <HuntLaunchDialog open={open} onClose={() => setOpen(false)} />
    </>
  );
};

export default HuntNewButton;
