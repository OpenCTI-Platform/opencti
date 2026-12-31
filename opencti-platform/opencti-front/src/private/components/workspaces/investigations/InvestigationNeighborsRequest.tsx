import { createContext, MutableRefObject, ReactNode, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { useLocation, useNavigate } from 'react-router';
import { useFormatter } from '../../../../components/i18n';
import { MESSAGING$ } from '../../../../relay/environment';

export interface InvestigationExpandNeighbors {
  // The elements the neighbors are searched around.
  sourceIds: string[];
  entityTypes: string[];
  relationshipTypes: string[];
}

export interface InvestigationLocationState {
  expandNeighbors?: InvestigationExpandNeighbors;
}

interface InvestigationNeighborsRequest {
  // The neighbors to add, until their expansion starts.
  pending: MutableRefObject<InvestigationExpandNeighbors | undefined>;
  // The save of the neighbors, once it starts.
  save: MutableRefObject<Promise<void> | undefined>;
  finish: () => void;
}

const InvestigationNeighborsRequestContext = createContext<InvestigationNeighborsRequest>({
  pending: { current: undefined },
  save: { current: undefined },
  finish: () => {},
});

export const useInvestigationNeighborsRequest = () => useContext(InvestigationNeighborsRequestContext);

// Holds the neighbors chosen when the investigation was started, from the opening of the page: leaving while it loads loses them too.
export const InvestigationNeighborsRequestProvider = ({ children }: { children: ReactNode }) => {
  const { t_i18n } = useFormatter();
  const location = useLocation();
  const navigate = useNavigate();
  const requested = (location.state as InvestigationLocationState | null)?.expandNeighbors;
  const pending = useRef(requested);
  const save = useRef<Promise<void>>(undefined);
  const [unfinished, setUnfinished] = useState(!!requested);
  const unfinishedRef = useRef(unfinished);

  const request = useMemo(() => ({
    pending,
    save,
    finish: () => {
      unfinishedRef.current = false;
      setUnfinished(false);
    },
  }), []);

  useEffect(() => {
    if (!requested) return;
    // Consume the original entry before a view switch can leave it in the Back stack.
    navigate({ pathname: location.pathname, search: location.search, hash: location.hash }, { replace: true, state: null });
  }, []);

  // Leaving the page asks first; leaving the investigation inside the platform stops the expansion and says so.
  useEffect(() => {
    if (!unfinished) return undefined;
    const warn = (event: BeforeUnloadEvent) => event.preventDefault();
    window.addEventListener('beforeunload', warn);
    return () => window.removeEventListener('beforeunload', warn);
  }, [unfinished]);

  useEffect(() => () => {
    if (!unfinishedRef.current) return;
    const warn = () => MESSAGING$.notifyWarning(t_i18n('The neighbors were not added: the investigation was left before the end'));
    // A save already sent goes on without the page: only its result tells whether they were added.
    if (save.current) {
      save.current.catch(warn);
    } else {
      warn();
    }
  }, []);

  return (
    <InvestigationNeighborsRequestContext.Provider value={request}>
      {children}
    </InvestigationNeighborsRequestContext.Provider>
  );
};
