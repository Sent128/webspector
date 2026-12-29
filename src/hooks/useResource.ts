import { useEffect, useEffectEvent, useRef, useState } from "react";
import { asAppError } from "../lib/ipc";
import type { AppError } from "../types/generated/AppError";

export type Resource<T> = { status: "loading" } | { status: "error"; error: AppError } | { status: "ready"; data: T };

interface Options {
  /** Load again each time the page is shown. Turn off for slow work whose result does not go stale. */
  refreshOnShow?: boolean;
}

/** Loads `key` through `load`. While it reloads the same key, the last data stays on screen. */
export function useResource<T>(key: string, load: () => Promise<T>, { refreshOnShow = true }: Options = {}) {
  const [slot, setSlot] = useState<{ key: string; resource: Resource<T> }>({ key, resource: { status: "loading" } });
  const [tick, setTick] = useState(0);
  const loadedFor = useRef<string | null>(null);
  const start = useEffectEvent(load);

  useEffect(() => {
    const request = `${key}#${tick}`;
    if (!refreshOnShow && loadedFor.current === request) return;
    let live = true;
    start().then(
      (data) => {
        if (!live) return;
        loadedFor.current = request;
        setSlot({ key, resource: { status: "ready", data } });
      },
      (error: unknown) => {
        if (live) setSlot({ key, resource: { status: "error", error: asAppError(error) } });
      },
    );
    return () => {
      live = false;
    };
  }, [key, tick, refreshOnShow]);

  const reload = () => {
    setSlot((s) => (s.key === key && s.resource.status === "ready" ? s : { key, resource: { status: "loading" } }));
    setTick((t) => t + 1);
  };
  const resource: Resource<T> = slot.key === key ? slot.resource : { status: "loading" };
  return { resource, reload };
}
