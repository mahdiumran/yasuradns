import type { ReactNode } from "react";
import { Spinner } from "../ui/spinner";
import { Table } from "../ui/table";

export interface DomainTableColumn<T> {
  id: string;
  header: string;
  width?: number | string;
  cell: (row: T) => ReactNode;
}

export interface DomainTableProps<T> {
  columns: DomainTableColumn<T>[];
  rows: T[];
  rowKey: (row: T) => string | number;
  ariaLabel: string;
  isLoading?: boolean;
  loadingLabel?: string;
  error?: string;
  emptyTitle: string;
  emptyHint?: ReactNode;
  emptyAction?: ReactNode;
  rowTestId?: string;
  renderExtraRow?: (row: T, index: number) => ReactNode;
}

export function DomainTable<T>({
  columns,
  rows,
  rowKey,
  ariaLabel,
  isLoading = false,
  loadingLabel = "Memuat data...",
  error,
  emptyTitle,
  emptyHint,
  emptyAction,
  rowTestId,
  renderExtraRow,
}: DomainTableProps<T>) {
  return (
    <Table aria-label={ariaLabel}>
      <thead>
        <tr>
          {columns.map((column) => (
            <th key={column.id} scope="col" style={column.width !== undefined ? { width: column.width } : undefined}>
              {column.header}
            </th>
          ))}
        </tr>
      </thead>
      <tbody>
        {isLoading ? (
          <tr>
            <td colSpan={columns.length} className="table-state-cell">
              <Spinner label={loadingLabel} />
            </td>
          </tr>
        ) : error ? (
          <tr>
            <td colSpan={columns.length} className="table-state-cell">
              <div className="alert alert-critical" role="alert">
                {error}
              </div>
            </td>
          </tr>
        ) : rows.length === 0 ? (
          <tr>
            <td colSpan={columns.length} className="table-state-cell">
              <div className="empty-state">
                <p>{emptyTitle}</p>
                {emptyHint && <span className="hint">{emptyHint}</span>}
                {emptyAction}
              </div>
            </td>
          </tr>
        ) : (
          rows.map((row, index) => {
            const extra = renderExtraRow?.(row, index);
            return (
              <FragmentRow
                key={rowKey(row)}
                row={row}
                columns={columns}
                rowTestId={rowTestId}
                extra={extra}
                extraColSpan={columns.length}
              />
            );
          })
        )}
      </tbody>
    </Table>
  );
}

function FragmentRow<T>({
  row,
  columns,
  rowTestId,
  extra,
  extraColSpan,
}: {
  row: T;
  columns: DomainTableColumn<T>[];
  rowTestId?: string;
  extra?: ReactNode;
  extraColSpan: number;
}) {
  return (
    <>
      <tr data-testid={rowTestId}>
        {columns.map((column) => (
          <td key={column.id}>{column.cell(row)}</td>
        ))}
      </tr>
      {extra ? (
        <tr className="table-extra-row">
          <td colSpan={extraColSpan}>{extra}</td>
        </tr>
      ) : null}
    </>
  );
}
