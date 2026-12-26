import type { HTMLAttributes } from "react";

export function Table({ children, ...rest }: HTMLAttributes<HTMLTableElement>) {
  return (
    <div className="table-wrap">
      <table className="table" {...rest}>
        {children}
      </table>
    </div>
  );
}
