import { useRef, useState } from 'react';
import * as R from 'ramda';

// The mapping view gives standard_id instead of id
export type ContainerStixCoreObjects = ReadonlyArray<{ readonly node: { readonly id?: string } } | null | undefined>;

// The objects in the container, indexed by id, or by standard_id for the mapping view
export type AddedStixCoreObjects = Record<string, { id?: string }>;

export interface MarkableObject {
  id: string;
  standard_id?: string;
}

const indexContainerObjects = (containerStixCoreObjects: ContainerStixCoreObjects | undefined): AddedStixCoreObjects => R.indexBy(
  (n) => n.id ?? '',
  (containerStixCoreObjects ?? []).flatMap((n) => (n?.node.id ? [n.node] : [])),
);

/**
 * Tracks which objects the "Add entities" drawer shows as already in the container.
 *
 * The drawer's host stays mounted across openings, because it still adds the objects created from the drawer
 * after it closes. So the list is rebuilt from `containerStixCoreObjects` each time the drawer opens. An object
 * removed elsewhere in the meantime, such as a deleted mapping or a row removed from the container, no longer
 * shows as added. While the drawer stays open, the toggles made in it are kept even if the container refreshes.
 *
 * @param containerStixCoreObjects The objects in the container, by `id` (by `standard_id` in the mapping view).
 * @param drawerOpen Whether the drawer is open. Each change from closed to open rebuilds the list.
 * @returns
 * - `addedStixCoreObjects`: the objects shown as added, indexed by id.
 * - `addedStixCoreObjectsRef`: the same list, for callbacks that run later, such as adding the created objects
 *   after a delay.
 * - `markAsAdded` / `markAsRemoved`: record a toggle made in the drawer. `markAsRemoved` drops both the `id` and
 *   the `standard_id` keys.
 */
const useAddedContainerObjects = (containerStixCoreObjects: ContainerStixCoreObjects | undefined, drawerOpen: boolean) => {
  const [addedStixCoreObjects, setAddedStixCoreObjects] = useState<AddedStixCoreObjects>(() => indexContainerObjects(containerStixCoreObjects));
  // Adjusted while rendering, not in an effect: the drawer never shows the state of the previous opening
  const [wasOpen, setWasOpen] = useState(drawerOpen);
  if (drawerOpen !== wasOpen) {
    setWasOpen(drawerOpen);
    if (drawerOpen) setAddedStixCoreObjects(indexContainerObjects(containerStixCoreObjects));
  }
  // Read when the objects created from the panel are added, after a delay
  const addedStixCoreObjectsRef = useRef(addedStixCoreObjects);
  addedStixCoreObjectsRef.current = addedStixCoreObjects;

  const markAsAdded = (stixCoreObject: MarkableObject) => setAddedStixCoreObjects((current) => ({
    ...current,
    [stixCoreObject.id]: stixCoreObject,
  }));
  const markAsRemoved = (stixCoreObject: MarkableObject) => setAddedStixCoreObjects((current) => R.omit(
    [stixCoreObject.id, stixCoreObject.standard_id ?? stixCoreObject.id],
    current,
  ));

  return { addedStixCoreObjects, addedStixCoreObjectsRef, markAsAdded, markAsRemoved };
};

export default useAddedContainerObjects;
