import type { HTMLAttributes } from "react";

type Tone = "success" | "warning" | "critical" | "info" | "neutral";

export function Badge({
  tone = "neutral",
  className = "",
  children,
  ...rest
}: HTMLAttributes<HTMLSpanElement> & { tone?: Tone }) {
  return (
    <span className={["badge", `badge-${tone}`, className].filter(Boolean).join(" ")} {...rest}>
      {children}
    </span>
  );
}
