import { BaseSyntheticEvent, useRef } from 'react';
import { MESSAGING$ } from '../../../relay/environment';

const useDashboardImport = ({ onImport }: {
  onImport: (file: File) => Promise<void>;
}) => {
  const inputRef = useRef<HTMLInputElement | null>(null);

  const onChange = (event: BaseSyntheticEvent) => {
    const importedFile = event.target.files[0];
    onImport(importedFile)
      .catch((error) => {
        // The imports notify their own errors, then reject without one
        if (error?.res) {
          MESSAGING$.notifyCustomRelayError(error, {
            name: 'An unknown error has occurred! Please try again later.',
          });
        }
      })
      .finally(() => {
        if (inputRef.current) {
          inputRef.current.value = '';
        }
      });
  };

  const handleImport = () => inputRef.current?.click();
  return { onChange, handleImport, inputRef };
};

export default useDashboardImport;
