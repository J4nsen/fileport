// What the views need to know about the server, set once after signing in.
import type { DeliveryOffer } from "./api";

export const server = $state<{ deliveries: DeliveryOffer[] }>({ deliveries: [] });
