import { createContext, ReactNode } from 'react';

// The feedback form a non-admin gets from an EE gate, provided by private/Root: importing it would close a cycle through the markdown fields
export type EERequest = (open: boolean, onClose: () => void, feature?: string) => ReactNode;

const EERequestContext = createContext<EERequest | undefined>(undefined);

export default EERequestContext;
