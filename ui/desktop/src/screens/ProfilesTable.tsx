import { useRef, useState, type ReactNode } from "react";
import type { ProfileView } from "../bridge/types";
import { Icon } from "../components/Icon";
import { Button, Dialog, DialogActions } from "../components/ui";

const labels = {
  profile: "Profile", group: "Group", status: "Status", traffic: "Traffic used",
  outbound: "Outbound", test: "Test result", actions: "Actions",
};
export type ProfileColumn = keyof typeof labels;
const required: ProfileColumn[] = ["profile", "group"];
const defaults: ProfileColumn[] = ["profile", "test", "group", "status", "traffic", "actions"];

export function profileColumns(saved?: string[], advanced = false): ProfileColumn[] {
  if (!saved?.length) return advanced ? [...defaults.slice(0, -1), "outbound", "actions"] : [...defaults];
  const columns = [...new Set(saved.filter((key): key is ProfileColumn => Object.hasOwn(labels, key)))];
  return [...columns, ...required.filter((key) => !columns.includes(key))];
}

export function reorderProfileColumn(columns: ProfileColumn[], from: ProfileColumn, to: ProfileColumn): ProfileColumn[] {
  const target = columns.indexOf(to);
  if (from === to || target < 0 || !columns.includes(from)) return columns;
  const next = columns.filter((key) => key !== from);
  next.splice(target, 0, from);
  return next;
}

export function ProfilesTable({ profiles, columns, saving, onColumns, onTestDetails, cell }: {
  profiles: ProfileView[];
  columns: ProfileColumn[];
  saving: boolean;
  onColumns: (columns: ProfileColumn[]) => void;
  onTestDetails: () => void;
  cell: (profile: ProfileView, column: ProfileColumn) => ReactNode;
}) {
  const [showOptions, setShowOptions] = useState(false);
  const dragged = useRef<ProfileColumn | null>(null);
  const closeOptions = () => setShowOptions(false);
  const move = (column: ProfileColumn, direction: number) => {
    const other = columns[columns.indexOf(column) + direction];
    if (other) onColumns(reorderProfileColumn(columns, column, other));
  };
  return (
    <div>
      <div className="profiles-toolbar">
        <Button size="sm" aria-label="All profile test details" aria-haspopup="dialog"
          onClick={onTestDetails}>Details</Button>
        <Button size="sm" shortcut="profiles.columns" aria-haspopup="dialog"
          onClick={() => setShowOptions(true)}>Columns</Button>
      </div>
      <Dialog open={showOptions} title="Table columns" onClose={closeOptions}
        guidance="Drag column headers or use the arrow buttons to change their order. Profile and Group are always visible."
        footer={<DialogActions actions={<Button variant="primary" onClick={closeOptions}>Done</Button>} />}>
        <div className="profiles-column-options">
          {(Object.keys(labels) as ProfileColumn[]).map((column) => {
            const visible = columns.includes(column);
            return (
              <div key={column} className="profiles-column-option">
                <label>
                  <input type="checkbox" checked={visible} disabled={saving || required.includes(column)}
                    onChange={() => onColumns(visible ? columns.filter((item) => item !== column) : [...columns, column])} />
                  {labels[column]}
                </label>
                {visible && <>
                  <Button size="sm" icon={<Icon name="arrowLeft" size={15} />} disabled={saving || columns[0] === column} onClick={() => move(column, -1)} aria-label={`Move ${labels[column]} left`} />
                  <Button size="sm" icon={<Icon name="arrowRight" size={15} />} disabled={saving || columns.at(-1) === column} onClick={() => move(column, 1)} aria-label={`Move ${labels[column]} right`} />
                </>}
              </div>
            );
          })}
        </div>
      </Dialog>
      <div className="profiles-table-wrap" data-shortcut="profiles.table" tabIndex={0} role="region" aria-label="Profiles table">
        <table className="ui-table profiles-table">
          <caption className="ui-visually-hidden">Profiles in the selected group</caption>
          <colgroup>{columns.map((column) => <col key={column} className={`profiles-table__column--${column}`} />)}</colgroup>
          <thead onContextMenu={(event) => { event.preventDefault(); setShowOptions(true); }}>
            <tr>{columns.map((column) => (
              <th scope="col" key={column} draggable={!saving}
                className={column === "actions" ? "ui-cell-actions" : undefined}
                data-align={column === "traffic" ? "end" : undefined}
                data-column={column}
                onDragStart={(event) => { dragged.current = column; event.dataTransfer.setData("text/plain", column); }}
                onDragOver={(event) => { if (!saving && dragged.current) event.preventDefault(); }}
                onDragEnd={() => { dragged.current = null; }}
                onDrop={(event) => {
                  event.preventDefault();
                  const from = dragged.current;
                  dragged.current = null;
                  if (from && !saving && from !== column) onColumns(reorderProfileColumn(columns, from, column));
                }}>{labels[column]}</th>
            ))}</tr>
          </thead>
          <tbody>{profiles.map((profile) => (
            <tr key={profile.name}>
              {columns.map((column) => (
                <td key={column}
                  className={column === "actions" ? "ui-cell-actions" : undefined}
                  data-align={column === "traffic" ? "end" : undefined}
                  data-column={column}>
                  {cell(profile, column)}
                </td>
              ))}
            </tr>
          ))}</tbody>
        </table>
      </div>
    </div>
  );
}
