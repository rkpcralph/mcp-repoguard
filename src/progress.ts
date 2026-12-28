import { AsyncLocalStorage } from "node:async_hooks";

/** Who wants to hear how far a check is. Kept outside the arguments, because only a few places deep inside have something to say. */
export const listener = new AsyncLocalStorage<(message: string) => void>();
export const report = (message: string) => listener.getStore()?.(message);
