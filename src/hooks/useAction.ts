import { useState } from "react";
import { asAppError } from "../lib/ipc";
import type { AppError } from "../types/generated/AppError";

export type ActionState = { status: "idle" } | { status: "running" } | { status: "error"; error: AppError };

/** Runs something the user asked for and keeps its progress and failure next to the button that started it. */
export function useAction<Args extends unknown[]>(run: (...args: Args) => Promise<void>) {
  const [state, setState] = useState<ActionState>({ status: "idle" });
  const start = async (...args: Args) => {
    setState({ status: "running" });
    try {
      await run(...args);
      setState({ status: "idle" });
    } catch (error) {
      setState({ status: "error", error: asAppError(error) });
    }
  };
  return { state, start, running: state.status === "running" };
}
