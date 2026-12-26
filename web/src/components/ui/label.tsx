import type { LabelHTMLAttributes } from "react";

export function Label({ className = "", children, ...rest }: LabelHTMLAttributes<HTMLLabelElement>) {
  return (
    <label className={["label", className].filter(Boolean).join(" ")} {...rest}>
      {children}
    </label>
  );
}
