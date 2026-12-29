import { type ButtonHTMLAttributes, type ReactNode, useId, useState } from "react";
import { type ActionState, useAction } from "../hooks/useAction";
import { useApp } from "../hooks/useApp";
import type { Resource } from "../hooks/useResource";
import { nextStep } from "../lib/errors";
import { t } from "../lib/i18n";
import type { AppError } from "../types/generated/AppError";

type Variant = "primary" | "danger" | "quiet";

export function Button({
  variant,
  small,
  busy,
  className = "",
  disabled,
  children,
  ...rest
}: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: Variant; small?: boolean; busy?: boolean }) {
  const classes = ["btn", variant && `btn-${variant}`, small && "btn-sm", className].filter(Boolean).join(" ");
  return (
    <button type="button" className={classes} disabled={disabled || busy} aria-busy={busy || undefined} {...rest}>
      {children}
    </button>
  );
}

export function PageHeader({ title, lead, actions }: { title: string; lead?: ReactNode; actions?: ReactNode }) {
  return (
    <header className="flex flex-wrap items-end justify-between gap-x-6 gap-y-3 pb-5">
      <div className="min-w-0">
        <h1 className="text-xl">{title}</h1>
        {lead && <p className="max-w-[100ch] text-sm text-ink-2">{lead}</p>}
      </div>
      {actions && <div className="no-print flex flex-wrap items-center gap-2">{actions}</div>}
    </header>
  );
}

export function Section({ title, meta, actions, children, className = "" }: { title: string; meta?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string }) {
  const id = useId();
  return (
    <section aria-labelledby={id} className={`min-w-0 pb-8 ${className}`}>
      <div className="mb-3 flex min-h-8 flex-wrap items-center justify-between gap-x-4 gap-y-1 border-b border-line-strong pb-1">
        <div className="flex flex-wrap items-baseline gap-x-3">
          <h2 id={id} className="text-lg">
            {title}
          </h2>
          {meta && <span className="text-xs text-ink-3 tabular-nums">{meta}</span>}
        </div>
        {actions && <div className="no-print flex flex-wrap items-center gap-2">{actions}</div>}
      </div>
      {children}
    </section>
  );
}

export function Field({
  label,
  hint,
  error,
  className = "",
  children,
}: {
  label: string;
  hint?: ReactNode;
  error?: string | null;
  className?: string;
  children: (props: { id: string; "aria-describedby": string | undefined; "aria-invalid": boolean | undefined }) => ReactNode;
}) {
  const id = useId();
  const note = error ?? hint;
  return (
    <div className={className}>
      <label htmlFor={id} className="mb-1 block text-sm font-medium">
        {label}
      </label>
      {children({ id, "aria-describedby": note ? `${id}-note` : undefined, "aria-invalid": error ? true : undefined })}
      {note && (
        <p id={`${id}-note`} className={`mt-1 text-xs ${error ? "text-critical" : "text-ink-3"}`}>
          {note}
        </p>
      )}
    </div>
  );
}

export function Loading({ label }: { label: string }) {
  return (
    <div role="status" className="late max-w-xl py-3">
      <p className="pb-2 text-sm text-ink-2">{label}</p>
      <div className="sweep" />
    </div>
  );
}

export function Empty({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="border-l-2 border-line-strong py-1 pl-4">
      <p className="font-medium">{title}</p>
      {children && <p className="max-w-[64ch] text-sm text-ink-2">{children}</p>}
      {action && <div className="mt-2 flex flex-wrap gap-2">{action}</div>}
    </div>
  );
}

export function Notice({ tone, title, children, action }: { tone: "warn" | "danger" | "ok"; title: string; children?: ReactNode; action?: ReactNode }) {
  const look = {
    warn: "border-warn-line bg-warn-bg",
    danger: "border-danger-line bg-danger-bg",
    ok: "border-accent bg-accent-soft",
  }[tone];
  return (
    <div role={tone === "danger" ? "alert" : "status"} className={`border-l-4 px-4 py-2.5 ${look}`}>
      <p className="font-semibold">{title}</p>
      {children && <div className="max-w-[80ch] text-sm">{children}</div>}
      {action && <div className="mt-2 flex flex-wrap gap-2">{action}</div>}
    </div>
  );
}

export function ErrorNotice({ error, onRetry }: { error: AppError; onRetry?: () => void }) {
  const { go } = useApp();
  const step = nextStep[error.kind];
  const link = step.link;
  return (
    <Notice
      tone="danger"
      title={t(step.title)}
      action={
        (onRetry || link) && (
          <>
            {link && (
              <Button small onClick={() => go(link.route)}>
                {t(link.label)}
              </Button>
            )}
            {onRetry && (
              <Button small onClick={onRetry}>
                {t("Try again")}
              </Button>
            )}
          </>
        )
      }
    >
      <p>{t(step.hint)}</p>
      {error.message.text && <p className="mono mt-1 wrap-anywhere text-ink-2">{t(error.message)}</p>}
    </Notice>
  );
}

export function ActionError({ state }: { state: ActionState }) {
  return state.status === "error" ? <ErrorNotice error={state.error} /> : null;
}

export function Loaded<T>({ from, onRetry, loading, children }: { from: Resource<T>; onRetry: () => void; loading: string; children: (data: T) => ReactNode }) {
  if (from.status === "loading") return <Loading label={loading} />;
  if (from.status === "error") return <ErrorNotice error={from.error} onRetry={onRetry} />;
  return children(from.data);
}

export function Facts({ rows, className = "" }: { rows: [label: string, value: ReactNode][]; className?: string }) {
  return (
    <dl className={`grid grid-cols-[minmax(96px,max-content)_minmax(0,1fr)] gap-x-5 gap-y-1.5 text-sm ${className}`}>
      {rows.map(([label, value]) => (
        <div key={label} className="col-span-2 grid grid-cols-subgrid">
          <dt className="text-ink-3">{label}</dt>
          <dd className="min-w-0 wrap-anywhere tabular-nums">{value}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Choice<T extends string>({ label, options, value, onChange }: { label: string; options: { value: T; label: string }[]; value: T; onChange: (value: T) => void }) {
  return (
    <div role="group" aria-label={label} className="no-print flex flex-wrap gap-x-5 border-b border-line-strong">
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          aria-pressed={o.value === value}
          onClick={() => onChange(o.value)}
          className="-mb-px border-b-2 border-transparent px-0.5 py-1.5 text-sm text-ink-2 tabular-nums hover:text-ink aria-pressed:border-accent aria-pressed:font-semibold aria-pressed:text-ink"
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}

/** Asks once more in place, so a delete never hangs on a single click. */
export function ConfirmButton({ label, question, confirm, onConfirm, small = true }: { label: string; question: string; confirm: string; onConfirm: () => Promise<void>; small?: boolean }) {
  const [asking, setAsking] = useState(false);
  const { state, start, running } = useAction(onConfirm);
  if (!asking) {
    return (
      <Button variant="quiet" small={small} onClick={() => setAsking(true)}>
        {label}
      </Button>
    );
  }
  return (
    <span role="group" aria-label={question} className="inline-flex flex-wrap items-center gap-2">
      {state.status === "error" ? (
        <span role="alert" className="text-xs text-critical">
          {t("Failed: {message}", { message: state.error.message })}
        </span>
      ) : (
        <span className="text-xs">{question}</span>
      )}
      <Button variant="danger" small={small} busy={running} onClick={() => start()}>
        {confirm}
      </Button>
      <Button small={small} autoFocus onClick={() => setAsking(false)}>
        {t("No")}
      </Button>
    </span>
  );
}

export function CopyButton({ text, label = t("Copy") }: { text: string; label?: string }) {
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setState("copied");
    } catch {
      setState("failed");
    }
    setTimeout(() => setState("idle"), 2000);
  };
  return (
    <Button small onClick={copy} className="no-print">
      <span aria-live="polite">{{ idle: label, copied: t("Copied"), failed: t("Could not copy") }[state]}</span>
    </Button>
  );
}
