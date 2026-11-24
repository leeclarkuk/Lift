import { Fragment, useState, type ReactNode } from "react";
import {
  flexRender,
  getCoreRowModel,
  getSortedRowModel,
  useReactTable,
  type ColumnDef,
  type SortingState,
} from "@tanstack/react-table";

/** A sortable table; rows expand to show detail when detail is given. */
export function Table<T>({
  data,
  columns,
  detail,
  rowKey,
  initialSort = [],
}: {
  data: T[];
  columns: ColumnDef<T, any>[];
  detail?: (row: T) => ReactNode;
  rowKey: (row: T) => string;
  initialSort?: SortingState;
}) {
  const [sorting, setSorting] = useState<SortingState>(initialSort);
  const [open, setOpen] = useState<string | null>(null);
  const table = useReactTable({
    data,
    columns,
    state: { sorting },
    onSortingChange: setSorting,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
    getRowId: rowKey,
  });
  const width = table.getVisibleLeafColumns().length;
  return (
    <table className="table">
      <thead>
        {table.getHeaderGroups().map((hg) => (
          <tr key={hg.id}>
            {hg.headers.map((h) => {
              const sort = h.column.getIsSorted();
              return (
                <th
                  key={h.id}
                  onClick={h.column.getCanSort() ? h.column.getToggleSortingHandler() : undefined}
                  className={h.column.getCanSort() ? "sortable" : undefined}
                  aria-sort={sort === "asc" ? "ascending" : sort === "desc" ? "descending" : undefined}
                >
                  {flexRender(h.column.columnDef.header, h.getContext())}
                  {sort === "asc" ? " ▲" : sort === "desc" ? " ▼" : ""}
                </th>
              );
            })}
          </tr>
        ))}
      </thead>
      <tbody>
        {table.getRowModel().rows.map((row) => {
          const isOpen = open === row.id;
          return (
            <Fragment key={row.id}>
              <tr
                className={detail ? "expandable" + (isOpen ? " open" : "") : undefined}
                onClick={detail ? () => setOpen(isOpen ? null : row.id) : undefined}
                aria-expanded={detail ? isOpen : undefined}
              >
                {row.getVisibleCells().map((cell) => (
                  <td key={cell.id}>{flexRender(cell.column.columnDef.cell, cell.getContext())}</td>
                ))}
              </tr>
              {detail && isOpen && (
                <tr className="detail-row">
                  <td colSpan={width}>{detail(row.original)}</td>
                </tr>
              )}
            </Fragment>
          );
        })}
      </tbody>
    </table>
  );
}
