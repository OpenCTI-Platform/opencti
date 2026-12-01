import { createContext, ReactNode } from 'react';

// What a non-admin gets when activating an Enterprise Edition gate (the feedback form).
// Provided by the app instead of imported by the gate: that form renders a markdown field,
// whose AI button uses the gate. Every root rendering text or markdown fields must provide it
// (private/Index does): without it, non-admins get the "ask your administrator" dialog
// instead, and the gate warns in dev.
export type EERequest = (open: boolean, onClose: () => void, feature?: string) => ReactNode;

const EERequestContext = createContext<EERequest | undefined>(undefined);

export default EERequestContext;
