import { meterManager } from '../config/tracing';

export interface SubscriptionSocketMetrics {
  wsSocketOpened: () => void;
  wsSocketClosed: (maxSubscriptions: number, maxPendingSubscribe: number) => void;
  wsSubscriptionsChanged: (delta: number) => void;
}

export interface SubscriptionCeilings {
  // Active subscriptions and pending subscribe messages of one socket
  maxSubscriptions: number;
  // Subscribe messages of one socket still building their context
  maxPendingSubscribe: number;
}

// The subscriptions of one GraphQL WebSocket.
// Every method is synchronous: a check of the counters and a reservation made in the same tick
// cannot interleave with another subscribe message of the socket.
export class SubscriptionSocket {
  private readonly metrics: SubscriptionSocketMetrics;

  private readonly active = new Set<string>();

  private pending = 0;

  private maxActive = 0;

  private maxPending = 0;

  private closed = false;

  constructor(metrics: SubscriptionSocketMetrics) {
    this.metrics = metrics;
  }

  // Subscriptions started and not yet completed
  get activeCount() {
    return this.active.size;
  }

  // Subscribe messages still building their context
  get pendingCount() {
    return this.pending;
  }

  // High-water marks, for the life of the socket
  get maxActiveCount() {
    return this.maxActive;
  }

  get maxPendingCount() {
    return this.maxPending;
  }

  get isClosed() {
    return this.closed;
  }

  // A subscribe message starts building its context. Always paired with endSubscribe, in a finally.
  startSubscribe() {
    this.pending += 1;
    this.maxPending = Math.max(this.maxPending, this.pending);
  }

  // Admission of a subscribe message: reserves a pending slot only when the socket is under both ceilings.
  // Pending subscribes count against the total ceiling, as each of them can become active:
  // the socket never exceeds maxSubscriptions, whatever the order in which their contexts are built.
  // Synchronous, to call before the first await of onSubscribe. A refusal changes nothing.
  tryStartSubscribe(ceilings: SubscriptionCeilings): boolean {
    if (this.pending >= ceilings.maxPendingSubscribe || this.pending + this.active.size >= ceilings.maxSubscriptions) {
      return false;
    }
    this.startSubscribe();
    return true;
  }

  endSubscribe() {
    this.pending = Math.max(0, this.pending - 1);
  }

  // The subscribe message returned execution arguments: the subscription is active until it completes or fails.
  activate(id: string) {
    // A subscribe that ends after its socket closed is not counted, onClose already ran
    if (this.closed || this.active.has(id)) {
      return;
    }
    this.active.add(id);
    this.maxActive = Math.max(this.maxActive, this.active.size);
    this.metrics.wsSubscriptionsChanged(1);
  }

  // Called by onComplete and onError, which can both run for one subscription: an unknown id is a no-op.
  release(id: string) {
    if (this.active.delete(id)) {
      this.metrics.wsSubscriptionsChanged(-1);
    }
  }

  close() {
    if (this.closed) {
      return;
    }
    this.closed = true;
    if (this.active.size > 0) {
      this.metrics.wsSubscriptionsChanged(-this.active.size);
      this.active.clear();
    }
    this.metrics.wsSocketClosed(this.maxActive, this.maxPending);
  }
}

export const createSubscriptionSockets = (metrics: SubscriptionSocketMetrics) => {
  // A closed socket keeps its state until it is garbage collected, so a late subscribe message cannot reopen it
  const sockets = new WeakMap<object, SubscriptionSocket>();
  // Idempotent: returns the state of the socket, created and counted on the first call
  const trackSubscriptionSocket = (socket: object): SubscriptionSocket => {
    let subscriptionSocket = sockets.get(socket);
    if (!subscriptionSocket) {
      subscriptionSocket = new SubscriptionSocket(metrics);
      sockets.set(socket, subscriptionSocket);
      metrics.wsSocketOpened();
    }
    return subscriptionSocket;
  };
  const closeSubscriptionSocket = (socket: object) => {
    trackSubscriptionSocket(socket).close();
  };
  return { trackSubscriptionSocket, closeSubscriptionSocket };
};

export const { trackSubscriptionSocket, closeSubscriptionSocket } = createSubscriptionSockets(meterManager);
