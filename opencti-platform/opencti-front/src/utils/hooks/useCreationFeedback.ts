import { createContext } from 'react';

/**
 * Lets a bulk creation (several objects created from one form) and the surrounding view share their feedback:
 * the bulk result dialog already confirms the creation, so the view adds its own line to it instead of a message.
 */
export interface BulkCreationFeedback {
  // A bulk creation starts: called only when several objects are created at once
  onBulkStart: () => void;
  // All its creations are done, successfully or not
  onBulkCompleted: () => void;
  // Its result dialog is closed
  onBulkEnd: () => void;
  // Translated name of the container the objects are added to, e.g. "Report"
  containerType: string;
  // Progress of the objects' add to the container: the result dialog cannot be closed while it is in progress
  progress: { done: number; total: number; inProgress: boolean } | null;
  // The line the view adds to the bulk result once done, e.g. "3 entities added to the Report"
  resultMessage: string | null;
  // The line added once Undo removed all the objects added, e.g. "Removed from the Report": they were added, then removed
  undoMessage: string | null;
  // Removes from the container the objects the bulk creation added; null when there is nothing to undo
  onUndo: (() => void) | null;
  // The removal runs: its button is disabled
  undoInProgress: boolean;
  // Progress of the removal by Undo, from its first request; kept once done, until the next Undo or the dialog is closed
  undoProgress: { done: number; total: number; inProgress: boolean } | null;
}

export interface CreationFeedback {
  bulkCreation?: BulkCreationFeedback;
  /**
   * Whether the view confirms the creation of this object with its own message (e.g. "Channel created and added to the Grouping"),
   * which then replaces the success message of the creation. Asked once per created object, after the creation gave it to the view.
   */
  confirmsCreation?: (id: string) => boolean;
}

export const CreationFeedbackContext = createContext<CreationFeedback>({});
