import {
  useEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent,
  type PointerEvent,
  type ReactNode,
} from "react";
import { Icon } from "./Icon";

export type FlowCanvasState = "active" | "configured" | "inactive" | "warning" | "danger";

export interface FlowCanvasChip {
  label: string;
  state?: FlowCanvasState;
  highlight?: "match" | "dimmed";
  dir?: "ltr" | "rtl" | "auto";
}

export interface FlowCanvasNode {
  id: string;
  eyebrow: string;
  title: string;
  subtitle?: string;
  details?: string[];
  chips?: FlowCanvasChip[];
  x: number;
  y: number;
  width: number;
  height: number;
  state: FlowCanvasState;
  stateLabel: string;
  highlight?: "match" | "dimmed";
  dir?: "ltr" | "rtl" | "auto";
}

export interface FlowCanvasEdge {
  id: string;
  from: string;
  to: string;
  label?: string;
  state: FlowCanvasState;
  highlight?: "match" | "dimmed";
}

export interface FlowCanvasProps {
  nodes: FlowCanvasNode[];
  edges: FlowCanvasEdge[];
  ariaLabel: string;
  extraTable?: ReactNode;
  nodeActions?: (node: FlowCanvasNode) => ReactNode;
  width?: number;
  height?: number;
}

export const FLOW_CANVAS_WIDTH = 1520;
export const FLOW_CANVAS_HEIGHT = 640;

interface ViewTransform {
  scale: number;
  x: number;
  y: number;
}

interface EdgeGeometry {
  path: string;
  arrow: string;
  labelX: number;
  labelY: number;
}

const clamp = (value: number, min: number, max: number): number =>
  Math.min(Math.max(value, min), max);

const stateLabel = (state: FlowCanvasState): string => {
  switch (state) {
    case "active":
      return "active";
    case "configured":
      return "configured";
    case "warning":
      return "warning";
    case "danger":
      return "danger";
    default:
      return "inactive";
  }
};

const edgeGeometry = (
  from: FlowCanvasNode,
  to: FlowCanvasNode,
): EdgeGeometry => {
  const vertical = Math.abs(from.x + from.width / 2 - (to.x + to.width / 2)) < 80;
  if (vertical) {
    const goingDown = to.y >= from.y;
    const sx = from.x + from.width / 2;
    const sy = goingDown ? from.y + from.height : from.y;
    const tx = to.x + to.width / 2;
    const ty = goingDown ? to.y : to.y + to.height;
    const direction = goingDown ? 1 : -1;
    const endY = ty - direction * 12;
    const control = Math.max(40, Math.abs(endY - sy) * 0.45);
    const path =
      "M " + sx + " " + sy +
      " C " + sx + " " + (sy + direction * control) +
      " " + tx + " " + (endY - direction * control) +
      " " + tx + " " + endY;
    const arrow =
      (tx - 7) + "," + ty + " " +
      (tx - 14) + "," + (ty - direction * 14) + " " +
      (tx + 7) + "," + (ty - direction * 14);
    return { path, arrow, labelX: (sx + tx) / 2 + 12, labelY: (sy + ty) / 2 };
  }
  const sx = from.x + from.width;
  const sy = from.y + from.height / 2;
  const tx = to.x;
  const ty = to.y + to.height / 2;
  const endX = tx - 12;
  const control = Math.max(46, Math.abs(endX - sx) * 0.45);
  const path =
    "M " + sx + " " + sy +
    " C " + (sx + control) + " " + sy +
    " " + (endX - control) + " " + ty +
    " " + endX + " " + ty;
  const arrow =
    tx + "," + ty + " " +
    (tx - 14) + "," + (ty - 7) + " " +
    (tx - 14) + "," + (ty + 7);
  return {
    path,
    arrow,
    labelX: (sx + tx) / 2,
    labelY: (sy + ty) / 2 - 12,
  };
};

export const FlowCanvas = ({
  nodes,
  edges,
  ariaLabel,
  extraTable,
  nodeActions,
  width = FLOW_CANVAS_WIDTH,
  height = FLOW_CANVAS_HEIGHT,
}: FlowCanvasProps) => {
  const viewportRef = useRef<HTMLDivElement>(null);
  const nodeRefs = useRef(new Map<string, HTMLButtonElement>());
  const dragRef = useRef<{
    pointerId: number;
    startX: number;
    startY: number;
    originX: number;
    originY: number;
  } | null>(null);
  const userAdjustedRef = useRef(false);
  const [view, setView] = useState<ViewTransform>({ scale: 1, x: 0, y: 0 });
  const [dragging, setDragging] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const byId = useMemo(() => new Map(nodes.map((node) => [node.id, node])), [nodes]);
  const selectedNode = selectedId ? byId.get(selectedId) ?? null : null;

  const fitView = () => {
    const viewport = viewportRef.current;
    if (!viewport) return;
    const rect = viewport.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return;
    const scale = clamp(
      Math.min((rect.width - 20) / width, (rect.height - 20) / height),
      0.32,
      1.15,
    );
    setView({
      scale,
      x: (rect.width - width * scale) / 2,
      y: (rect.height - height * scale) / 2,
    });
  };

  useEffect(() => {
    fitView();
    const viewport = viewportRef.current;
    if (!viewport || typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(() => {
      if (!userAdjustedRef.current) fitView();
    });
    observer.observe(viewport);
    return () => observer.disconnect();
    // Fit once on mount and on container resize until the user moves the view.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (selectedId && !byId.has(selectedId)) setSelectedId(null);
  }, [byId, selectedId]);

  const zoomBy = (factor: number) => {
    const viewport = viewportRef.current;
    const rect = viewport?.getBoundingClientRect();
    const centerX = (rect?.width ?? width) / 2;
    const centerY = (rect?.height ?? height) / 2;
    userAdjustedRef.current = true;
    setView((previous) => {
      const nextScale = clamp(previous.scale * factor, 0.32, 2);
      const worldX = (centerX - previous.x) / previous.scale;
      const worldY = (centerY - previous.y) / previous.scale;
      return {
        scale: nextScale,
        x: centerX - worldX * nextScale,
        y: centerY - worldY * nextScale,
      };
    });
  };

  const resetView = () => {
    const viewport = viewportRef.current;
    const rect = viewport?.getBoundingClientRect();
    const viewportWidth = rect?.width ?? width;
    const viewportHeight = rect?.height ?? height;
    userAdjustedRef.current = true;
    setView({
      scale: 1,
      x: Math.round((viewportWidth - width) / 2),
      y: Math.round((viewportHeight - height) / 2),
    });
  };

  const handleFit = () => {
    userAdjustedRef.current = false;
    fitView();
  };

  const handlePointerDown = (event: PointerEvent<HTMLDivElement>) => {
    if (event.button !== 0) return;
    const target = event.target as HTMLElement;
    if (target.closest("button, summary, a")) return;
    dragRef.current = {
      pointerId: event.pointerId,
      startX: event.clientX,
      startY: event.clientY,
      originX: view.x,
      originY: view.y,
    };
    event.currentTarget.setPointerCapture(event.pointerId);
    setDragging(true);
  };

  const handlePointerMove = (event: PointerEvent<HTMLDivElement>) => {
    const drag = dragRef.current;
    if (!drag || drag.pointerId !== event.pointerId) return;
    const dx = event.clientX - drag.startX;
    const dy = event.clientY - drag.startY;
    userAdjustedRef.current = true;
    setView((previous) => ({
      ...previous,
      x: drag.originX + dx,
      y: drag.originY + dy,
    }));
  };

  const handlePointerUp = (event: PointerEvent<HTMLDivElement>) => {
    const drag = dragRef.current;
    if (!drag || drag.pointerId !== event.pointerId) return;
    dragRef.current = null;
    setDragging(false);
    if (event.currentTarget.hasPointerCapture(event.pointerId)) {
      event.currentTarget.releasePointerCapture(event.pointerId);
    }
  };

  const handleKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    if (event.target !== event.currentTarget) return;
    const step = 28;
    if (event.key === "+" || event.key === "=") {
      event.preventDefault();
      zoomBy(1.15);
    } else if (event.key === "-") {
      event.preventDefault();
      zoomBy(1 / 1.15);
    } else if (event.key === "0") {
      event.preventDefault();
      handleFit();
    } else if (event.key === "ArrowLeft") {
      event.preventDefault();
      userAdjustedRef.current = true;
      setView((previous) => ({ ...previous, x: previous.x + step }));
    } else if (event.key === "ArrowRight") {
      event.preventDefault();
      userAdjustedRef.current = true;
      setView((previous) => ({ ...previous, x: previous.x - step }));
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      userAdjustedRef.current = true;
      setView((previous) => ({ ...previous, y: previous.y + step }));
    } else if (event.key === "ArrowDown") {
      event.preventDefault();
      userAdjustedRef.current = true;
      setView((previous) => ({ ...previous, y: previous.y - step }));
    } else if (event.key === "Escape") {
      setSelectedId(null);
    }
  };

  return (
    <div className="flow-canvas" role="group" aria-label={ariaLabel}>
      <div className="ui-toolbar flow-canvas__toolbar">
        <div className="flow-canvas__legend" aria-label="Flow state legend">
          <span><i className="flow-swatch flow-swatch--active" aria-hidden="true" />Active</span>
          <span><i className="flow-swatch flow-swatch--configured" aria-hidden="true" />Configured</span>
          <span><i className="flow-swatch flow-swatch--inactive" aria-hidden="true" />Inactive</span>
          <span><i className="flow-swatch flow-swatch--danger" aria-hidden="true" />Blocked / down</span>
        </div>
        <div className="flow-canvas__controls" role="group" aria-label="Flow canvas controls">
          <button type="button" className="flow-canvas__control" aria-label="Zoom out" onClick={() => zoomBy(1 / 1.15)}><Icon name="minus" size={16} /></button>
          <span className="flow-canvas__zoom" dir="ltr" aria-live="polite">{Math.round(view.scale * 100)}%</span>
          <button type="button" className="flow-canvas__control" aria-label="Zoom in" onClick={() => zoomBy(1.15)}><Icon name="plus" size={16} /></button>
          <button type="button" className="flow-canvas__control flow-canvas__control--text" onClick={handleFit}>Fit view</button>
          <button type="button" className="flow-canvas__control flow-canvas__control--text" onClick={resetView}>Reset view</button>
        </div>
      </div>
      <div
        ref={viewportRef}
        className={"flow-canvas__viewport" + (dragging ? " flow-canvas__viewport--dragging" : "")}
        tabIndex={0}
        role="region"
        aria-label="Interactive flow chart. Drag or use arrow keys to pan, plus and minus to zoom, zero to fit, Tab to focus nodes."
        onKeyDown={handleKeyDown}
        onPointerDown={handlePointerDown}
        onPointerMove={handlePointerMove}
        onPointerUp={handlePointerUp}
        onPointerCancel={handlePointerUp}
      >
        <div
          className="flow-canvas__plane"
          style={{
            width,
            height,
            transform:
              "translate(" + view.x + "px, " + view.y + "px) scale(" + view.scale + ")",
          }}
        >
          <svg
            className="flow-canvas__edges"
            viewBox={"0 0 " + width + " " + height}
            width={width}
            height={height}
            aria-hidden="true"
            focusable="false"
          >
            {edges.map((edge) => {
              const from = byId.get(edge.from);
              const to = byId.get(edge.to);
              if (!from || !to) return null;
              const geometry = edgeGeometry(from, to);
              return (
                <g
                  key={edge.id}
                  className={
                    "flow-edge flow-edge--" + edge.state +
                    (edge.highlight ? " flow-edge--" + edge.highlight : "")
                  }
                >
                  <path className="flow-edge__line" d={geometry.path} />
                  <polygon className="flow-edge__arrow" points={geometry.arrow} />
                </g>
              );
            })}
          </svg>
          <div className="flow-canvas__edge-labels" aria-hidden="true">
            {edges.map((edge) => {
              const from = byId.get(edge.from);
              const to = byId.get(edge.to);
              if (!from || !to || !edge.label) return null;
              const geometry = edgeGeometry(from, to);
              return (
                <span
                  key={edge.id}
                  className={
                    "flow-edge-label flow-edge-label--" + edge.state +
                    (edge.highlight ? " flow-edge-label--" + edge.highlight : "")
                  }
                  style={{ left: geometry.labelX, top: geometry.labelY }}
                >
                  {edge.label}
                </span>
              );
            })}
          </div>
          {nodes.map((node) => {
            const selected = selectedId === node.id;
            const label =
              node.eyebrow + ": " + node.title + ". " + node.stateLabel +
              (node.subtitle ? ". " + node.subtitle : "");
            return (
              <button
                key={node.id}
                ref={(element) => {
                  if (element) nodeRefs.current.set(node.id, element);
                  else nodeRefs.current.delete(node.id);
                }}
                type="button"
                className={
                  "flow-node flow-node--" + node.state +
                  (node.highlight ? " flow-node--" + node.highlight : "") +
                  (selected ? " flow-node--selected" : "")
                }
                style={{ left: node.x, top: node.y, width: node.width, height: node.height }}
                aria-label={label}
                aria-pressed={selected}
                dir={node.dir}
                onClick={() => setSelectedId(node.id)}
              >
                <span className="flow-node__topline">
                  <span className="flow-node__eyebrow">{node.eyebrow}</span>
                  <span className={"flow-node__state flow-node__state--" + node.state}>
                    {node.stateLabel}
                  </span>
                </span>
                <span className="flow-node__title">{node.title}</span>
                {node.subtitle && <span className="flow-node__subtitle">{node.subtitle}</span>}
                {node.details && node.details.length > 0 && (
                  <span className="flow-node__details">
                    {node.details.map((detail, index) => (
                      <span key={index}>{detail}</span>
                    ))}
                  </span>
                )}
                {node.chips && node.chips.length > 0 && (
                  <span className="flow-node__chips">
                    {node.chips.map((chip, index) => (
                      <span
                        key={index}
                        className={
                          "flow-node__chip" +
                          (chip.state ? " flow-node__chip--" + chip.state : "") +
                          (chip.highlight ? " flow-node__chip--" + chip.highlight : "")
                        }
                        dir={chip.dir}
                      >
                        {chip.label}
                      </span>
                    ))}
                  </span>
                )}
              </button>
            );
          })}
        </div>
      </div>
      {selectedNode && (
        <div className="flow-canvas__detail" role="status" aria-live="polite">
          <div className="flow-canvas__detail-body">
            <p className="flow-canvas__detail-eyebrow">{selectedNode.eyebrow} · {selectedNode.stateLabel}</p>
            <strong>{selectedNode.title}</strong>
            {selectedNode.subtitle && <p>{selectedNode.subtitle}</p>}
            {selectedNode.details && selectedNode.details.length > 0 && (
              <ul>
                {selectedNode.details.map((detail, index) => <li key={index}>{detail}</li>)}
              </ul>
            )}
            {selectedNode.chips && selectedNode.chips.length > 0 && (
              <div className="flow-canvas__detail-chips">
                {selectedNode.chips.map((chip, index) => (
                  <span key={index} dir={chip.dir} className="flow-node__chip">{chip.label}</span>
                ))}
              </div>
            )}
            {nodeActions && <div className="flow-canvas__node-actions">{nodeActions(selectedNode)}</div>}
          </div>
          <button
            type="button"
            className="flow-canvas__control flow-canvas__control--text"
            onClick={() => setSelectedId(null)}
            aria-label="Close node details"
          >
            Close
          </button>
        </div>
      )}
      <details className="flow-canvas__table">
        <summary>Table view of flow graph</summary>
        <div className="flow-canvas__table-body">
          <table>
            <caption>Flow nodes and live state</caption>
            <thead>
              <tr><th scope="col">Stage</th><th scope="col">Node</th><th scope="col">State</th><th scope="col">Details</th></tr>
            </thead>
            <tbody>
              {nodes.map((node) => (
                <tr key={node.id} data-node-id={node.id} data-highlight={node.highlight ?? ""}>
                  <td>{node.eyebrow}</td>
                  <td>
                    <strong>{node.title}</strong>
                    {node.subtitle ? <div className="flow-canvas__table-meta">{node.subtitle}</div> : null}
                  </td>
                  <td>{node.stateLabel || stateLabel(node.state)}</td>
                  <td>
                    {node.details && node.details.length > 0 && (
                      <ul>
                        {node.details.map((detail, index) => <li key={index}>{detail}</li>)}
                      </ul>
                    )}
                    {node.chips && node.chips.length > 0 && (
                      <div className="flow-canvas__table-chips">
                        {node.chips.map((chip, index) => <span key={index}>{chip.label}</span>)}
                      </div>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <table>
            <caption>Flow paths and states</caption>
            <thead>
              <tr><th scope="col">From</th><th scope="col">To</th><th scope="col">Label</th><th scope="col">State</th></tr>
            </thead>
            <tbody>
              {edges.map((edge) => (
                <tr key={edge.id}>
                  <td>{byId.get(edge.from)?.title ?? edge.from}</td>
                  <td>{byId.get(edge.to)?.title ?? edge.to}</td>
                  <td>{edge.label ?? "—"}</td>
                  <td>{stateLabel(edge.state)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {extraTable}
        </div>
      </details>
    </div>
  );
};
