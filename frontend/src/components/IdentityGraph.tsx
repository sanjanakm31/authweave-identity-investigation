import { useEffect, useMemo, useRef, useState } from 'react';
import cytoscape, { type Core, type ElementDefinition } from 'cytoscape';
import type { GraphPayload } from '../lib/api';

type Props = { graph: GraphPayload | null; onSelect?: (data: Record<string, unknown>) => void };
type GraphItem = { data: Record<string, unknown> };
type Point = { x: number; y: number };

function itemId(item: GraphItem): string {
  return String(item.data.id ?? '').trim();
}

function connectedComponents(nodes: GraphItem[], edges: GraphItem[]): string[][] {
  const adjacency = new Map<string, Set<string>>();
  for (const item of nodes) {
    const id = itemId(item);
    if (id && !adjacency.has(id)) adjacency.set(id, new Set<string>());
  }
  for (const item of edges) {
    const source = String(item.data.source ?? '');
    const target = String(item.data.target ?? '');
    if (!adjacency.has(source) || !adjacency.has(target)) continue;
    adjacency.get(source)!.add(target);
    adjacency.get(target)!.add(source);
  }

  const visited = new Set<string>();
  const result: string[][] = [];
  for (const start of adjacency.keys()) {
    if (visited.has(start)) continue;
    const queue = [start];
    const component: string[] = [];
    visited.add(start);
    for (let index = 0; index < queue.length; index += 1) {
      const current = queue[index];
      component.push(current);
      for (const next of adjacency.get(current) ?? []) {
        if (!visited.has(next)) {
          visited.add(next);
          queue.push(next);
        }
      }
    }
    result.push(component);
  }
  return result.sort((a, b) => b.length - a.length);
}

// Deterministic positions avoid Cytoscape layout-engine failures and keep nodes still.
function buildPositions(nodes: GraphItem[], edges: GraphItem[]): Map<string, Point> {
  const adjacency = new Map<string, Set<string>>();
  const nodeById = new Map<string, GraphItem>();
  for (const item of nodes) {
    const id = itemId(item);
    if (!id || nodeById.has(id)) continue;
    nodeById.set(id, item);
    adjacency.set(id, new Set<string>());
  }
  for (const item of edges) {
    const source = String(item.data.source ?? '');
    const target = String(item.data.target ?? '');
    if (!adjacency.has(source) || !adjacency.has(target)) continue;
    adjacency.get(source)!.add(target);
    adjacency.get(target)!.add(source);
  }

  const candidates = Array.from(nodeById.keys());
  candidates.sort((a, b) => {
    const aItem = nodeById.get(a)!;
    const bItem = nodeById.get(b)!;
    const aScore = adjacency.get(a)!.size + (String(aItem.data.kind) === 'user' ? 1000 : 0);
    const bScore = adjacency.get(b)!.size + (String(bItem.data.kind) === 'user' ? 1000 : 0);
    return bScore - aScore || a.localeCompare(b);
  });

  const root = candidates[0];
  const depth = new Map<string, number>();
  if (root) {
    depth.set(root, 0);
    const queue = [root];
    for (let index = 0; index < queue.length; index += 1) {
      const current = queue[index];
      for (const next of adjacency.get(current) ?? []) {
        if (!depth.has(next)) {
          depth.set(next, (depth.get(current) ?? 0) + 1);
          queue.push(next);
        }
      }
    }
  }

  const maxDepth = Math.max(0, ...Array.from(depth.values()));
  for (const id of candidates) {
    if (!depth.has(id)) depth.set(id, maxDepth + 1);
  }

  const rows = new Map<number, string[]>();
  for (const id of candidates) {
    const level = depth.get(id) ?? 0;
    const row = rows.get(level) ?? [];
    row.push(id);
    rows.set(level, row);
  }

  const kindOrder: Record<string, number> = { user: 0, ip: 1, device: 2, session: 3, group: 4 };
  const positions = new Map<string, Point>();
  for (const [level, ids] of rows) {
    ids.sort((a, b) => {
      const aItem = nodeById.get(a)!;
      const bItem = nodeById.get(b)!;
      const ak = kindOrder[String(aItem.data.kind)] ?? 9;
      const bk = kindOrder[String(bItem.data.kind)] ?? 9;
      return ak - bk || String(aItem.data.label ?? a).localeCompare(String(bItem.data.label ?? b));
    });
    const xGap = ids.length > 7 ? 150 : 180;
    ids.forEach((id, index) => {
      positions.set(id, {
        x: (index - (ids.length - 1) / 2) * xGap,
        y: level * 142,
      });
    });
  }
  return positions;
}

export default function IdentityGraph({ graph, onSelect }: Props) {
  const container = useRef<HTMLDivElement>(null);
  const cyRef = useRef<Core | null>(null);
  const callback = useRef(onSelect);
  const [scope, setScope] = useState(0);
  const [renderError, setRenderError] = useState<string | null>(null);
  callback.current = onSelect;

  const rawNodes = Array.isArray(graph?.elements?.nodes) ? graph.elements.nodes as GraphItem[] : [];
  const rawEdges = Array.isArray(graph?.elements?.edges) ? graph.elements.edges as GraphItem[] : [];
  const components = useMemo(() => connectedComponents(rawNodes, rawEdges), [rawNodes, rawEdges]);
  const totalNodes = rawNodes.length;
  const safeScope = scope === -1 ? -1 : Math.min(scope, Math.max(components.length - 1, 0));
  const visibleIds = useMemo(
    () => safeScope === -1
      ? new Set(rawNodes.map(itemId).filter(Boolean))
      : new Set(components[safeScope] ?? []),
    [safeScope, rawNodes, components],
  );
  const visibleNodes = useMemo(
    () => rawNodes.filter((item) => visibleIds.has(itemId(item))),
    [rawNodes, visibleIds],
  );
  const visibleEdges = useMemo(
    () => rawEdges.filter((item) => visibleIds.has(String(item.data.source ?? '')) && visibleIds.has(String(item.data.target ?? ''))),
    [rawEdges, visibleIds],
  );

  useEffect(() => {
    const host = container.current;
    if (!host) return;
    setRenderError(null);
    if (!visibleNodes.length) {
      if (cyRef.current) {
        cyRef.current.destroy();
        cyRef.current = null;
      }
      return;
    }

    let cy: Core | null = null;
    try {
      const positions = buildPositions(visibleNodes, visibleEdges);
      const ids = new Set<string>();
      const elements: ElementDefinition[] = [];

      for (const item of visibleNodes) {
        const id = itemId(item);
        if (!id || ids.has(id)) continue;
        ids.add(id);
        elements.push({
          data: { ...item.data, id } as ElementDefinition['data'],
          position: positions.get(id) ?? { x: 0, y: 0 },
        });
      }

      const edgeIds = new Set<string>();
      visibleEdges.forEach((item, index) => {
        const source = String(item.data.source ?? '');
        const target = String(item.data.target ?? '');
        if (!ids.has(source) || !ids.has(target)) return;
        const baseId = String(item.data.id ?? `${source}->${target}`);
        const id = edgeIds.has(baseId) ? `${baseId}-${index}` : baseId;
        edgeIds.add(id);
        elements.push({ data: { ...item.data, id, source, target } as ElementDefinition['data'] });
      });

      if (!elements.some((element) => 'position' in element)) {
        throw new Error('The graph did not contain any valid identity nodes.');
      }

      cy = cytoscape({
        container: host,
        elements,
        minZoom: 0.12,
        maxZoom: 2.2,
        wheelSensitivity: 0.16,
        autoungrabify: true,
        autounselectify: false,
        boxSelectionEnabled: false,
        selectionType: 'single',
        layout: { name: 'preset', fit: false },
        style: [
          { selector: 'node', style: {
            'background-color': '#36598c', 'border-width': 1.3, 'border-color': '#6e9bd2',
            color: '#f2f7ff', label: 'data(label)', 'font-size': 10, 'font-weight': 500,
            'text-wrap': 'ellipsis', 'text-max-width': '118px', width: 116, height: 43,
            shape: 'round-rectangle', 'text-valign': 'center', 'text-halign': 'center',
            'overlay-opacity': 0, 'text-outline-width': 0,
          } },
          { selector: 'node[kind = "user"]', style: { 'background-color': '#264d83', 'border-color': '#81b4ff', width: 124, height: 46 } },
          { selector: 'node[kind = "ip"]', style: { 'background-color': '#304765', 'border-color': '#8eafd2', width: 112, height: 40 } },
          { selector: 'node[kind = "device"]', style: { 'background-color': '#205253', 'border-color': '#7dd7ca', width: 118, height: 42 } },
          { selector: 'node[kind = "group"]', style: { 'background-color': '#664926', 'border-color': '#efbc76', width: 118, height: 42 } },
          { selector: 'node[kind = "session"]', style: { 'background-color': '#4e4175', 'border-color': '#bea8f5', width: 118, height: 40 } },
          { selector: 'edge', style: {
            width: 1.25, 'line-color': '#738eaf', 'target-arrow-color': '#738eaf',
            'target-arrow-shape': 'triangle', 'arrow-scale': 0.7, 'curve-style': 'bezier',
            opacity: 0.76, label: '', 'overlay-opacity': 0,
          } },
          { selector: 'edge[relation = "FAILED_LOGON"], edge[relation = "ATTEMPTED_LOGON_ON"]', style: {
            'line-style': 'dashed', 'line-color': '#f09ba9', 'target-arrow-color': '#f09ba9',
          } },
          { selector: 'node:selected', style: { 'border-width': 3, 'border-color': '#a1cbff', 'background-color': '#3868ac' } },
          { selector: 'edge:selected', style: { width: 2.5, 'line-color': '#a1cbff', 'target-arrow-color': '#a1cbff', opacity: 1 } },
        ],
      });

      cyRef.current = cy;
      cy.on('tap', 'node, edge', (event) => {
        const data = event.target.data();
        callback.current?.(data as Record<string, unknown>);
      });
      cy.fit(cy.elements(), 44);
      cy.center();
    } catch (error) {
      if (cy && !cy.destroyed()) cy.destroy();
      cyRef.current = null;
      const message = error instanceof Error ? error.message : String(error);
      setRenderError(message);
    }

    return () => {
      if (cyRef.current === cy) cyRef.current = null;
      if (cy && !cy.destroyed()) cy.destroy();
    };
  }, [visibleNodes, visibleEdges]);

  const zoom = (factor: number) => {
    const cy = cyRef.current;
    if (!cy || cy.destroyed()) return;
    cy.zoom(Math.max(cy.minZoom(), Math.min(cy.maxZoom(), cy.zoom() * factor)));
    cy.center();
  };
  const fit = () => {
    const cy = cyRef.current;
    if (cy && !cy.destroyed()) cy.fit(cy.elements(), 44);
  };
  const reset = () => fit();

  return (
    <div className="graph-view">
      <div className="graph-view-toolbar">
        <label className="graph-network-picker">
          <span>NETWORK</span>
          <select value={safeScope} onChange={(event) => setScope(Number(event.target.value))} aria-label="Choose connected network">
            {components.map((component, index) => <option key={`network-${index}`} value={index}>{index === 0 ? 'Largest network' : `Network ${index + 1}`} · {component.length} entities</option>)}
            {components.length > 1 && <option value={-1}>All networks · {totalNodes} entities</option>}
          </select>
        </label>
        <div className="graph-view-actions">
          <button type="button" onClick={() => zoom(0.85)} aria-label="Zoom out" title="Zoom out">−</button>
          <button type="button" onClick={() => zoom(1.18)} aria-label="Zoom in" title="Zoom in">+</button>
          <button type="button" onClick={fit}>Fit</button>
          <button type="button" onClick={reset}>Reset view</button>
        </div>
      </div>
      <div className="graph-view-caption">
        <span>{safeScope === -1 ? 'All connected networks' : components.length ? `Network ${safeScope + 1} of ${components.length}` : 'No network selected'}</span>
        <span>{visibleNodes.length} of {totalNodes} entities · {visibleEdges.length} relationships</span>
        {safeScope !== -1 && components.length > 1 && <span className="graph-cluster-note">Other networks remain separate</span>}
        <span className="graph-fixed-note">Fixed layout · select an item to inspect</span>
      </div>
      <div className="graph-canvas-stage">
        <div className="graph-canvas graph-canvas-refined" ref={container} aria-label="Fixed-layout identity relationship graph" />
        {renderError && <div className="graph-feedback graph-feedback-error" role="alert">Graph could not be rendered: {renderError}</div>}
        {!renderError && !visibleNodes.length && <div className="graph-feedback">No identity nodes are available in this network. Import events or load the demo scenario.</div>}
      </div>
    </div>
  );
}