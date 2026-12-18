import {
  cellToBoundary,
  cellToChildren,
  getRes0Cells,
  latLngToCell,
} from "h3-js";
import * as THREE from "three";

// Shared geometric radii (1 world unit = 127.42 km; R_earth = 50 -> 6,371 km)
export const EARTH_RADIUS = 50;
export const EARTH_RADIUS_KM = 6371;
export const KM_PER_UNIT = EARTH_RADIUS_KM / EARTH_RADIUS;
export const GRAPH_SHELL_RADIUS = 74; // Single concentric S2 shell (1.48 R_earth = 9,429 km)
export const R3_HALF_EXTENT = 96; // Ambient R3 cube [-96, +96]^3 (1.92 R_earth = 12,232 km)
export const AXIS_LENGTH = 112;
const DEG_TO_RAD = Math.PI / 180;

export type GraphPerm = "read" | "write" | "admin";

export interface GraphBlobRef {
  digest: string;
  name: string;
  contentType: string;
  bytes: number;
  uploadedBy: string;
  uploadedAt: string;
}

export interface GraphNode {
  id: number;
  slug: string;
  parentId: number | null;
  kind: string;
  title: string;
  summary: string;
  status: string;
  orbitRing: number;
  orbitAngleDeg: number;
  orbitLatDeg: number;
  irohNamespace: string;
  gossipTopic: string;
  mcpUrl?: string;
  codeRef?: string;
  blobs: GraphBlobRef[];
  updatedBy: string;
  updatedAt: string;
}

export interface GraphAclGrant {
  nodeId: number;
  perm: GraphPerm;
}

export interface GraphPrincipal {
  id: string;
  label: string;
  grants: GraphAclGrant[];
  createdAt?: string;
  lastSeenAt?: string;
  transport?: string;
}

export interface GraphState {
  schema: string;
  nextNodeId: number;
  nodes: GraphNode[];
  principals: Record<string, GraphPrincipal>;
  updatedAt: string;
}

export interface AxisTipSpec {
  label: string;
  pos: THREE.Vector3;
  bright: boolean;
}

export interface ShellNodeHandle {
  node: GraphNode;
  unitDir: THREE.Vector3;
  worldPos: THREE.Vector3;
  h3Cell: string;
  mesh: THREE.Mesh;
  labelEl: HTMLButtonElement | null;
  acl: { perm: GraphPerm | "none"; from: number | null };
}

export function latLngToSphereVector(
  lat: number,
  lng: number,
  radius: number,
): THREE.Vector3 {
  const latRad = lat * DEG_TO_RAD;
  const lngRad = -lng * DEG_TO_RAD;
  return new THREE.Vector3(
    Math.cos(latRad) * Math.cos(lngRad),
    Math.sin(latRad),
    Math.cos(latRad) * Math.sin(lngRad),
  ).multiplyScalar(radius);
}

export function graphNodeLatLng(
  node: GraphNode,
  idx: number,
  total: number,
): { lat: number; lng: number } {
  if (node.id === 1) {
    return { lat: 64, lng: -18 };
  }
  const lng = Number.isFinite(node.orbitAngleDeg)
    ? ((node.orbitAngleDeg + 180) % 360) - 180
    : (idx * 360) / Math.max(1, total) - 180;
  const lat = Number.isFinite(node.orbitLatDeg)
    ? Math.max(-72, Math.min(72, node.orbitLatDeg))
    : ((idx % 5) - 2) * 16;
  return { lat, lng };
}

export function getAllH3CellsAtRes(res: number): string[] {
  const out: string[] = [];
  for (const base of getRes0Cells()) {
    if (res === 0) {
      out.push(base);
    } else {
      for (const child of cellToChildren(base, res)) out.push(child);
    }
  }
  return out;
}

export function buildH3WireframeGeometry(
  cells: string[],
  radius: number,
): THREE.BufferGeometry {
  const positions: number[] = [];
  for (const cell of cells) {
    const boundary = cellToBoundary(cell, true);
    const pts = boundary.map(([lng, lat]) =>
      latLngToSphereVector(lat, lng, radius),
    );
    for (let i = 0; i < pts.length; i += 1) {
      const a = pts[i];
      const b = pts[(i + 1) % pts.length];
      positions.push(a.x, a.y, a.z, b.x, b.y, b.z);
    }
  }
  const geo = new THREE.BufferGeometry();
  geo.setAttribute("position", new THREE.Float32BufferAttribute(positions, 3));
  return geo;
}

export function buildH3SolidAndOutlineGeometry(
  cells: string[],
  surfaceRadius: number,
  outlineRadius: number,
): { surface: THREE.BufferGeometry; outlines: THREE.BufferGeometry } {
  const surfacePositions: number[] = [];
  const outlinePositions: number[] = [];

  for (const cell of cells) {
    const boundary = cellToBoundary(cell, true);
    const sRing: THREE.Vector3[] = [];
    const oRing: THREE.Vector3[] = [];
    const center = new THREE.Vector3();

    for (const [lng, lat] of boundary) {
      const sp = latLngToSphereVector(lat, lng, surfaceRadius);
      sRing.push(sp);
      oRing.push(latLngToSphereVector(lat, lng, outlineRadius));
      center.add(sp);
    }
    center
      .divideScalar(boundary.length)
      .normalize()
      .multiplyScalar(surfaceRadius);

    for (let i = 0; i < boundary.length; i += 1) {
      const a = sRing[i];
      const b = sRing[(i + 1) % sRing.length];
      surfacePositions.push(
        center.x,
        center.y,
        center.z,
        a.x,
        a.y,
        a.z,
        b.x,
        b.y,
        b.z,
      );
      const oa = oRing[i];
      const ob = oRing[(i + 1) % oRing.length];
      outlinePositions.push(oa.x, oa.y, oa.z, ob.x, ob.y, ob.z);
    }
  }

  const surface = new THREE.BufferGeometry();
  surface.setAttribute(
    "position",
    new THREE.Float32BufferAttribute(surfacePositions, 3),
  );
  surface.computeVertexNormals();

  const outlines = new THREE.BufferGeometry();
  outlines.setAttribute(
    "position",
    new THREE.Float32BufferAttribute(outlinePositions, 3),
  );
  return { surface, outlines };
}

export function buildR3CubeGroup(): {
  group: THREE.Group;
  axisTipPositions: AxisTipSpec[];
} {
  const group = new THREE.Group();
  const L = R3_HALF_EXTENT;

  // 1. Outer R3 bounding cube wireframe
  const boxEdges = new THREE.EdgesGeometry(
    new THREE.BoxGeometry(L * 2, L * 2, L * 2),
  );
  const boxLines = new THREE.LineSegments(
    boxEdges,
    new THREE.LineBasicMaterial({
      color: 0x52525b,
      transparent: true,
      opacity: 0.42,
    }),
  );
  group.add(boxLines);

  // 2. Crisp bright corner brackets at all 8 R3 cube vertices
  const cornerPos: number[] = [];
  const tickLen = 11;
  for (const sx of [-1, 1]) {
    for (const sy of [-1, 1]) {
      for (const sz of [-1, 1]) {
        const vx = sx * L;
        const vy = sy * L;
        const vz = sz * L;
        cornerPos.push(vx, vy, vz, vx - sx * tickLen, vy, vz);
        cornerPos.push(vx, vy, vz, vx, vy - sy * tickLen, vz);
        cornerPos.push(vx, vy, vz, vx, vy, vz - sz * tickLen);
      }
    }
  }
  const cornerGeo = new THREE.BufferGeometry();
  cornerGeo.setAttribute(
    "position",
    new THREE.Float32BufferAttribute(cornerPos, 3),
  );
  group.add(
    new THREE.LineSegments(
      cornerGeo,
      new THREE.LineBasicMaterial({
        color: 0xe4e4e7,
        transparent: true,
        opacity: 0.78,
      }),
    ),
  );

  // 3. Subtle floor grid on y = -L to anchor R3 depth perception
  const floorPos: number[] = [];
  const step = 32;
  for (let t = -L + step; t < L; t += step) {
    floorPos.push(t, -L, -L, t, -L, L);
    floorPos.push(-L, -L, t, L, -L, t);
  }
  const floorGeo = new THREE.BufferGeometry();
  floorGeo.setAttribute(
    "position",
    new THREE.Float32BufferAttribute(floorPos, 3),
  );
  group.add(
    new THREE.LineSegments(
      floorGeo,
      new THREE.LineBasicMaterial({
        color: 0x3f3f46,
        transparent: true,
        opacity: 0.2,
      }),
    ),
  );

  // 4. Scale ticks along primary bottom-front edges (every 0.5 R_earth = 25 units)
  const scaleTickPos: number[] = [];
  for (let t = -75; t <= 75; t += 25) {
    const h = t === 0 ? 6 : 3.5;
    scaleTickPos.push(t, -L, L, t, -L + h, L);
    scaleTickPos.push(L, -L, t, L, -L + h, t);
    scaleTickPos.push(-L, t, L, -L + h, t, L);
  }
  const tickGeo = new THREE.BufferGeometry();
  tickGeo.setAttribute(
    "position",
    new THREE.Float32BufferAttribute(scaleTickPos, 3),
  );
  group.add(
    new THREE.LineSegments(
      tickGeo,
      new THREE.LineBasicMaterial({
        color: 0xa1a1aa,
        transparent: true,
        opacity: 0.55,
      }),
    ),
  );

  // 5. R3 Coordinate Axes (+X, +Y, +Z positive rays + arrowheads; muted -X, -Y, -Z)
  const posAxesGeo = new THREE.BufferGeometry();
  posAxesGeo.setAttribute(
    "position",
    new THREE.Float32BufferAttribute(
      [
        0, 0, 0, AXIS_LENGTH, 0, 0,
        0, 0, 0, 0, AXIS_LENGTH, 0,
        0, 0, 0, 0, 0, AXIS_LENGTH,
      ],
      3,
    ),
  );
  group.add(
    new THREE.LineSegments(
      posAxesGeo,
      new THREE.LineBasicMaterial({
        color: 0xffffff,
        transparent: true,
        opacity: 0.7,
      }),
    ),
  );

  const negAxesGeo = new THREE.BufferGeometry();
  negAxesGeo.setAttribute(
    "position",
    new THREE.Float32BufferAttribute(
      [
        0, 0, 0, -L, 0, 0,
        0, 0, 0, 0, -L, 0,
        0, 0, 0, 0, 0, -L,
      ],
      3,
    ),
  );
  group.add(
    new THREE.LineSegments(
      negAxesGeo,
      new THREE.LineBasicMaterial({
        color: 0x52525b,
        transparent: true,
        opacity: 0.36,
      }),
    ),
  );

  const coneGeo = new THREE.ConeGeometry(2.1, 6.2, 12);
  const coneMat = new THREE.MeshBasicMaterial({ color: 0xffffff });
  const xCone = new THREE.Mesh(coneGeo, coneMat);
  xCone.position.set(AXIS_LENGTH + 2.4, 0, 0);
  xCone.rotation.z = -Math.PI / 2;

  const yCone = new THREE.Mesh(coneGeo, coneMat);
  yCone.position.set(0, AXIS_LENGTH + 2.4, 0);

  const zCone = new THREE.Mesh(coneGeo, coneMat);
  zCone.position.set(0, 0, AXIS_LENGTH + 2.4);
  zCone.rotation.x = Math.PI / 2;

  group.add(xCone, yCone, zCone);

  const axisTipPositions: AxisTipSpec[] = [
    { label: "+X", pos: new THREE.Vector3(AXIS_LENGTH + 9, 0, 0), bright: true },
    { label: "+Y (N)", pos: new THREE.Vector3(0, AXIS_LENGTH + 9, 0), bright: true },
    { label: "+Z", pos: new THREE.Vector3(0, 0, AXIS_LENGTH + 9), bright: true },
    { label: "-X", pos: new THREE.Vector3(-L - 6, 0, 0), bright: false },
    { label: "-Y (S)", pos: new THREE.Vector3(0, -L - 6, 0), bright: false },
    { label: "-Z", pos: new THREE.Vector3(0, 0, -L - 6), bright: false },
  ];

  return { group, axisTipPositions };
}

export function buildGeodesicArcPoints(
  unitA: THREE.Vector3,
  unitB: THREE.Vector3,
  radius: number,
  segments = 28,
): THREE.Vector3[] {
  const dot = Math.max(-1, Math.min(1, unitA.dot(unitB)));
  const omega = Math.acos(dot);
  const pts: THREE.Vector3[] = [];

  if (omega < 1e-4) {
    pts.push(
      unitA.clone().multiplyScalar(radius),
      unitB.clone().multiplyScalar(radius),
    );
    return pts;
  }

  if (Math.PI - omega < 1e-3) {
    const ortho =
      Math.abs(unitA.y) < 0.9
        ? new THREE.Vector3(0, 1, 0)
        : new THREE.Vector3(1, 0, 0);
    const tangent = new THREE.Vector3().crossVectors(unitA, ortho).normalize();
    for (let i = 0; i <= segments; i += 1) {
      const a = (i / segments) * Math.PI;
      const v = unitA
        .clone()
        .multiplyScalar(Math.cos(a))
        .addScaledVector(tangent, Math.sin(a));
      pts.push(v.normalize().multiplyScalar(radius));
    }
    return pts;
  }

  const sinOmega = Math.sin(omega);
  for (let i = 0; i <= segments; i += 1) {
    const t = i / segments;
    const s0 = Math.sin((1 - t) * omega) / sinOmega;
    const s1 = Math.sin(t * omega) / sinOmega;
    const v = new THREE.Vector3()
      .addScaledVector(unitA, s0)
      .addScaledVector(unitB, s1)
      .normalize()
      .multiplyScalar(radius);
    pts.push(v);
  }
  return pts;
}

export function buildRingLoop(
  radius: number,
  segments = 32,
): THREE.BufferGeometry {
  const pts: THREE.Vector3[] = [];
  for (let i = 0; i < segments; i += 1) {
    const a = (i / segments) * Math.PI * 2;
    pts.push(new THREE.Vector3(Math.cos(a) * radius, Math.sin(a) * radius, 0));
  }
  return new THREE.BufferGeometry().setFromPoints(pts);
}

export function computeGraphAccess(
  state: GraphState | null,
  principalId: string,
  nodeId: number,
): { perm: GraphPerm | "none"; from: number | null } {
  if (!state) return { perm: "none", from: null };
  const p = state.principals && state.principals[principalId];
  if (!p) return { perm: "none", from: null };
  const byId = new Map(state.nodes.map((n) => [n.id, n]));
  const grantMap = new Map<number, GraphPerm>();
  const rank: Record<GraphPerm | "none", number> = {
    none: 0,
    read: 1,
    write: 2,
    admin: 3,
  };
  for (const g of p.grants || []) {
    const prev = grantMap.get(g.nodeId) || "none";
    if (rank[g.perm] > rank[prev]) grantMap.set(g.nodeId, g.perm);
  }
  let cur: number | null = nodeId;
  let best: GraphPerm | "none" = "none";
  let from: number | null = null;
  const seen = new Set<number>();
  while (cur !== null && !seen.has(cur)) {
    seen.add(cur);
    const gp = grantMap.get(cur);
    if (gp && rank[gp] > rank[best]) {
      best = gp;
      from = cur;
    }
    const nd = byId.get(cur);
    cur = nd ? nd.parentId : null;
  }
  return { perm: best, from };
}

export function pickNiceScaleKm(kmPerPx: number): { km: number; px: number } {
  const targetPx = 104;
  const rawKm = kmPerPx * targetPx;
  const steps = [250, 500, 1000, 2000, 2500, 5000, 10000, 20000, 25000, 50000];
  let best = steps[0];
  let bestDiff = Infinity;
  for (const s of steps) {
    const diff = Math.abs(s - rawKm);
    if (diff < bestDiff) {
      bestDiff = diff;
      best = s;
    }
  }
  return {
    km: best,
    px: Math.max(44, Math.min(168, best / Math.max(1e-6, kmPerPx))),
  };
}

export interface UnifiedR3S2Options {
  showHud?: boolean;
}

/**
 * Unified R3 Ambient Cube + Concentric S2 Graph Shell + Live Dialtone Graph System
 * rendered together around the main Dialtone Earth globe as one 3D scene.
 */
export class UnifiedR3S2GraphLayer {
  readonly r3Group: THREE.Group;
  readonly shellGroup = new THREE.Group();
  private readonly shellLattice: THREE.LineSegments;
  private readonly shellEquator: THREE.Line;
  private readonly dynamicGraphGroup = new THREE.Group();
  private readonly axisTipPositions: AxisTipSpec[];
  private readonly raycaster = new THREE.Raycaster();
  private readonly pointerNdc = new THREE.Vector2();

  private readonly overlayRoot: HTMLDivElement;
  private readonly labelLayer: HTMLDivElement;
  private readonly axisLabelEls: HTMLDivElement[] = [];
  private readonly controlsBar: HTMLDivElement | null = null;
  private readonly triadCanvas: HTMLCanvasElement | null = null;
  private readonly triadCtx: CanvasRenderingContext2D | null = null;
  private readonly scaleFillEl: HTMLDivElement | null = null;
  private readonly scaleTextEl: HTMLSpanElement | null = null;
  private readonly selectedCardEl: HTMLDivElement | null = null;

  private nodeHandles: ShellNodeHandle[] = [];
  private state: GraphState | null = null;
  private viewer: GraphPrincipal | null = null;
  private selectedId = 4;
  private inspectedPrincipalId = "owner:timcash@gmail.com";
  private lastGraphSig = "";
  private showR3 = true;
  private showGraph = true;
  private pollTimer: number | null = null;
  private disposed = false;
  private pointerDownPos = { x: 0, y: 0 };

  constructor(
    private readonly container: HTMLElement,
    private readonly domElement: HTMLCanvasElement,
    scene: THREE.Scene,
    globeGroup: THREE.Group,
    private readonly camera: THREE.PerspectiveCamera,
    options: UnifiedR3S2Options = {},
  ) {
    const showHud = options.showHud !== false;

    // 1. R3 Ambient Reference Cube + XYZ Axes (world-fixed around Earth)
    const r3 = buildR3CubeGroup();
    this.r3Group = r3.group;
    this.axisTipPositions = r3.axisTipPositions;
    scene.add(this.r3Group);

    // 2. Outer Concentric S2 Collaborative Graph Shell (R_graph = 74, H3 res-1 spherical partition)
    const shellRes1Cells = getAllH3CellsAtRes(1);
    this.shellLattice = new THREE.LineSegments(
      buildH3WireframeGeometry(shellRes1Cells, GRAPH_SHELL_RADIUS),
      new THREE.LineBasicMaterial({
        color: 0x71717a,
        transparent: true,
        opacity: 0.2,
      }),
    );
    this.shellLattice.renderOrder = 3;
    this.shellGroup.add(this.shellLattice);

    const eqPts: THREE.Vector3[] = [];
    for (let i = 0; i <= 96; i += 1) {
      const a = (i / 96) * Math.PI * 2;
      eqPts.push(
        new THREE.Vector3(
          Math.cos(a) * GRAPH_SHELL_RADIUS,
          0,
          Math.sin(a) * GRAPH_SHELL_RADIUS,
        ),
      );
    }
    this.shellEquator = new THREE.Line(
      new THREE.BufferGeometry().setFromPoints(eqPts),
      new THREE.LineBasicMaterial({
        color: 0xa1a1aa,
        transparent: true,
        opacity: 0.24,
      }),
    );
    this.shellGroup.add(this.shellEquator);
    this.shellGroup.add(this.dynamicGraphGroup);
    globeGroup.add(this.shellGroup);

    // 3. Projected labels + compact R3/S2/Graph HUD overlay inside the globe container
    this.overlayRoot = document.createElement("div");
    this.overlayRoot.className = "r3s2-overlay-root";
    Object.assign(this.overlayRoot.style, {
      position: "absolute",
      inset: "0",
      pointerEvents: "none",
      overflow: "hidden",
      zIndex: "5",
      fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace",
    });

    this.labelLayer = document.createElement("div");
    Object.assign(this.labelLayer.style, {
      position: "absolute",
      inset: "0",
      pointerEvents: "none",
    });
    this.overlayRoot.appendChild(this.labelLayer);

    for (const tip of this.axisTipPositions) {
      const el = document.createElement("div");
      el.textContent = tip.label;
      Object.assign(el.style, {
        position: "absolute",
        top: "0",
        left: "0",
        fontSize: "10px",
        fontWeight: tip.bright ? "700" : "500",
        letterSpacing: "0.04em",
        color: tip.bright ? "rgba(255,255,255,0.88)" : "rgba(161,161,170,0.65)",
        textShadow: "0 1px 4px rgba(0,0,0,0.85)",
        whiteSpace: "nowrap",
        userSelect: "none",
        pointerEvents: "none",
      });
      this.labelLayer.appendChild(el);
      this.axisLabelEls.push(el);
    }

    if (showHud) {
      // Top-left compact R3 / S2 / GRAPH toggle chips
      const bar = document.createElement("div");
      bar.className = "r3s2-layer-controls";
      Object.assign(bar.style, {
        position: "absolute",
        top: "12px",
        left: "12px",
        display: "flex",
        alignItems: "center",
        gap: "5px",
        pointerEvents: "auto",
      });

      const makeToggle = (
        label: string,
        initial: boolean,
        onToggle: (next: boolean) => void,
      ): HTMLButtonElement => {
        const btn = document.createElement("button");
        btn.type = "button";
        let active = initial;
        const paint = () => {
          btn.textContent = `${label} ${active ? "ON" : "OFF"}`;
          btn.dataset.active = active ? "true" : "false";
          Object.assign(btn.style, {
            fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace",
            fontSize: "10px",
            fontWeight: "700",
            letterSpacing: "0.05em",
            padding: "4px 8px",
            borderRadius: "4px",
            border: active
              ? "1px solid rgba(255,255,255,0.45)"
              : "1px solid rgba(255,255,255,0.16)",
            background: active
              ? "rgba(255,255,255,0.14)"
              : "rgba(12,12,14,0.72)",
            color: active ? "#ffffff" : "rgba(180,180,188,0.75)",
            cursor: "pointer",
            backdropFilter: "blur(6px)",
          });
        };
        paint();
        btn.addEventListener("click", (ev) => {
          ev.stopPropagation();
          active = !active;
          paint();
          onToggle(active);
        });
        return btn;
      };

      bar.appendChild(
        makeToggle("R3", true, (v) => {
          this.showR3 = v;
          this.r3Group.visible = v;
        }),
      );
      bar.appendChild(
        makeToggle("S2", true, (v) => {
          this.shellLattice.visible = v;
          this.shellEquator.visible = v;
        }),
      );
      bar.appendChild(
        makeToggle("GRAPH", true, (v) => {
          this.showGraph = v;
          this.dynamicGraphGroup.visible = v;
          for (const h of this.nodeHandles) {
            if (h.labelEl) h.labelEl.style.display = v ? "block" : "none";
          }
          if (this.selectedCardEl) {
            this.selectedCardEl.style.display = v ? "flex" : "none";
          }
        }),
      );
      this.controlsBar = bar;
      this.overlayRoot.appendChild(bar);

      // Bottom-left XYZ orientation triad + metric scale bar
      const bottomLeft = document.createElement("div");
      Object.assign(bottomLeft.style, {
        position: "absolute",
        left: "12px",
        bottom: "12px",
        display: "flex",
        alignItems: "flex-end",
        gap: "10px",
        pointerEvents: "none",
      });

      const triad = document.createElement("canvas");
      triad.width = 64;
      triad.height = 64;
      Object.assign(triad.style, {
        width: "64px",
        height: "64px",
        borderRadius: "6px",
        background: "rgba(10,10,12,0.72)",
        border: "1px solid rgba(255,255,255,0.16)",
      });
      this.triadCanvas = triad;
      this.triadCtx = triad.getContext("2d");
      bottomLeft.appendChild(triad);

      const scaleWrap = document.createElement("div");
      Object.assign(scaleWrap.style, {
        display: "flex",
        flexDirection: "column",
        gap: "3px",
        padding: "5px 8px",
        borderRadius: "5px",
        background: "rgba(10,10,12,0.72)",
        border: "1px solid rgba(255,255,255,0.14)",
      });
      const scaleText = document.createElement("span");
      scaleText.textContent = "5,000 km (0.78 R⊕)";
      Object.assign(scaleText.style, {
        fontSize: "10px",
        fontWeight: "600",
        color: "rgba(235,235,240,0.88)",
        whiteSpace: "nowrap",
      });
      const scaleTrack = document.createElement("div");
      Object.assign(scaleTrack.style, {
        height: "3px",
        background: "rgba(255,255,255,0.16)",
        borderRadius: "2px",
        overflow: "hidden",
      });
      const scaleFill = document.createElement("div");
      Object.assign(scaleFill.style, {
        height: "100%",
        width: "96px",
        background: "#ffffff",
      });
      scaleTrack.appendChild(scaleFill);
      scaleWrap.appendChild(scaleText);
      scaleWrap.appendChild(scaleTrack);
      bottomLeft.appendChild(scaleWrap);
      this.scaleFillEl = scaleFill;
      this.scaleTextEl = scaleText;
      this.overlayRoot.appendChild(bottomLeft);

      // Bottom-right selected S2 graph node badge + link to full /graph workspace
      const card = document.createElement("div");
      card.className = "r3s2-selected-node-card";
      Object.assign(card.style, {
        position: "absolute",
        right: "12px",
        bottom: "12px",
        display: "flex",
        alignItems: "center",
        gap: "8px",
        padding: "6px 10px",
        borderRadius: "6px",
        background: "rgba(10,10,12,0.82)",
        border: "1px solid rgba(255,255,255,0.22)",
        backdropFilter: "blur(6px)",
        pointerEvents: "auto",
        maxWidth: "320px",
      });
      this.selectedCardEl = card;
      this.overlayRoot.appendChild(card);
    }

    this.container.appendChild(this.overlayRoot);

    this.domElement.addEventListener("pointerdown", this.handlePointerDown);
    this.domElement.addEventListener("pointerup", this.handlePointerUp);
    this.domElement.dataset.r3s2Unified = "true";

    void this.pollGraphState();
    this.pollTimer = window.setInterval(() => void this.pollGraphState(), 5000);
  }

  private handlePointerDown = (ev: PointerEvent): void => {
    this.pointerDownPos = { x: ev.clientX, y: ev.clientY };
  };

  private handlePointerUp = (ev: PointerEvent): void => {
    if (!this.showGraph) return;
    const dx = ev.clientX - this.pointerDownPos.x;
    const dy = ev.clientY - this.pointerDownPos.y;
    if (dx * dx + dy * dy <= 36) {
      this.pickNodeAt(ev.clientX, ev.clientY);
    }
  };

  private async pollGraphState(): Promise<void> {
    if (this.disposed) return;
    try {
      const resp = await fetch("/graph/api/state", {
        cache: "no-store",
        signal: AbortSignal.timeout(8_000),
      });
      if (!resp.ok || this.disposed) return;
      const data = (await resp.json()) as {
        graph?: GraphState;
        viewer?: GraphPrincipal | null;
      };
      if (!data.graph || !Array.isArray(data.graph.nodes)) return;
      this.state = data.graph;
      this.viewer = data.viewer || null;
      if (this.viewer?.id) {
        this.inspectedPrincipalId = this.viewer.id;
      } else if (!this.state.principals[this.inspectedPrincipalId]) {
        const firstId = Object.keys(this.state.principals || {})[0];
        if (firstId) this.inspectedPrincipalId = firstId;
      }
      this.domElement.dataset.graphNodeCount = String(this.state.nodes.length);
      this.rebuildGraphOnShell(false);
      this.renderSelectedCard();
    } catch {
      // Keep existing graph state if offline
    }
  }

  private clearDynamicGraph(): void {
    for (const h of this.nodeHandles) {
      h.labelEl?.remove();
    }
    this.nodeHandles = [];
    this.dynamicGraphGroup.traverse((obj) => {
      if (
        obj instanceof THREE.Mesh ||
        obj instanceof THREE.Line ||
        obj instanceof THREE.LineSegments
      ) {
        obj.geometry.dispose();
        const mats = Array.isArray(obj.material) ? obj.material : [obj.material];
        for (const m of mats) m.dispose();
      }
    });
    this.dynamicGraphGroup.clear();
  }

  private rebuildGraphOnShell(force: boolean): void {
    if (!this.state) return;
    const sig = `${this.state.updatedAt}|${this.state.nodes.length}|${this.selectedId}|${this.inspectedPrincipalId}`;
    if (!force && sig === this.lastGraphSig) return;
    this.lastGraphSig = sig;

    this.clearDynamicGraph();

    const nodes = this.state.nodes;
    const byId = new Map<number, ShellNodeHandle>();
    const writeCells: string[] = [];
    const lockedCells: string[] = [];
    let selectedCell: string | null = null;
    const allowLabels = this.controlsBar !== null;

    nodes.forEach((node, idx) => {
      const { lat, lng } = graphNodeLatLng(node, idx, nodes.length);
      const unitDir = latLngToSphereVector(lat, lng, 1).normalize();
      const worldPos = unitDir.clone().multiplyScalar(GRAPH_SHELL_RADIUS);
      const acl = computeGraphAccess(
        this.state,
        this.inspectedPrincipalId,
        node.id,
      );
      const isSel = node.id === this.selectedId;
      const canWrite = acl.perm === "write" || acl.perm === "admin";
      const canRead = acl.perm === "read";
      const h3Cell = latLngToCell(lat, lng, 1);

      if (isSel) {
        selectedCell = h3Cell;
      } else if (canWrite || canRead) {
        writeCells.push(h3Cell);
      } else {
        lockedCells.push(h3Cell);
      }

      const sphereR = isSel ? 2.75 : node.id === 1 ? 2.45 : 1.85;
      const mesh = new THREE.Mesh(
        new THREE.SphereGeometry(sphereR, 18, 14),
        new THREE.MeshBasicMaterial({
          color: canWrite ? 0xffffff : canRead ? 0xa1a1aa : 0x27272a,
        }),
      );
      mesh.position.copy(worldPos);
      mesh.userData.nodeId = node.id;
      mesh.renderOrder = 7;
      this.dynamicGraphGroup.add(mesh);

      // Tangent ring on the S2 shell
      const ring = new THREE.LineLoop(
        buildRingLoop(isSel ? sphereR + 2.4 : sphereR + 0.85, 28),
        new THREE.LineBasicMaterial({
          color: isSel ? 0xffffff : canWrite ? 0xd4d4d8 : 0x52525b,
          transparent: true,
          opacity: isSel ? 1.0 : canWrite ? 0.55 : 0.4,
        }),
      );
      ring.position.copy(
        unitDir.clone().multiplyScalar(GRAPH_SHELL_RADIUS + 0.12),
      );
      ring.quaternion.setFromUnitVectors(new THREE.Vector3(0, 0, 1), unitDir);
      ring.renderOrder = 8;
      this.dynamicGraphGroup.add(ring);

      // Selected node radial nadir tether straight down to Earth S2 surface
      if (isSel) {
        const nadirPos = unitDir.clone().multiplyScalar(EARTH_RADIUS * 1.006);
        const tether = new THREE.Line(
          new THREE.BufferGeometry().setFromPoints([worldPos, nadirPos]),
          new THREE.LineBasicMaterial({
            color: 0xffffff,
            transparent: true,
            opacity: 0.48,
          }),
        );
        tether.renderOrder = 5;
        this.dynamicGraphGroup.add(tether);

        const nadirRing = new THREE.LineLoop(
          buildRingLoop(1.9, 24),
          new THREE.LineBasicMaterial({
            color: 0xffffff,
            transparent: true,
            opacity: 0.85,
          }),
        );
        nadirRing.position.copy(nadirPos);
        nadirRing.quaternion.setFromUnitVectors(
          new THREE.Vector3(0, 0, 1),
          unitDir,
        );
        nadirRing.renderOrder = 6;
        this.dynamicGraphGroup.add(nadirRing);
      }

      let labelEl: HTMLButtonElement | null = null;
      if (allowLabels) {
        labelEl = document.createElement("button");
        labelEl.type = "button";
        labelEl.textContent = `#${node.id} ${node.slug}`;
        Object.assign(labelEl.style, {
          position: "absolute",
          top: "0",
          left: "0",
          pointerEvents: "auto",
          cursor: "pointer",
          fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace",
          fontSize: isSel ? "11px" : "10px",
          fontWeight: isSel ? "700" : "600",
          padding: isSel ? "2px 6px" : "1px 5px",
          borderRadius: "3px",
          whiteSpace: "nowrap",
          color: isSel
            ? "#000000"
            : canWrite || canRead
              ? "#f4f4f5"
              : "#a1a1aa",
          background: isSel ? "#ffffff" : "rgba(8,8,10,0.78)",
          border: isSel
            ? "1px solid #ffffff"
            : "1px solid rgba(255,255,255,0.22)",
        });
        labelEl.addEventListener("click", (ev) => {
          ev.stopPropagation();
          this.selectNode(node.id);
        });
        this.labelLayer.appendChild(labelEl);
      }

      const handle: ShellNodeHandle = {
        node,
        unitDir,
        worldPos,
        h3Cell,
        mesh,
        labelEl,
        acl,
      };
      this.nodeHandles.push(handle);
      byId.set(node.id, handle);
    });

    // Occupied H3 res-1 cells on the outer S2 shell
    const uniqueWrite = [...new Set(writeCells)].filter(
      (c) => c !== selectedCell,
    );
    if (uniqueWrite.length > 0) {
      const m = buildH3SolidAndOutlineGeometry(
        uniqueWrite,
        GRAPH_SHELL_RADIUS - 0.15,
        GRAPH_SHELL_RADIUS + 0.05,
      );
      this.dynamicGraphGroup.add(
        new THREE.Mesh(
          m.surface,
          new THREE.MeshBasicMaterial({
            color: 0xffffff,
            transparent: true,
            opacity: 0.08,
            side: THREE.DoubleSide,
            depthWrite: false,
          }),
        ),
        new THREE.LineSegments(
          m.outlines,
          new THREE.LineBasicMaterial({
            color: 0xe4e4e7,
            transparent: true,
            opacity: 0.5,
          }),
        ),
      );
    }

    const uniqueLocked = [...new Set(lockedCells)].filter(
      (c) => c !== selectedCell && !uniqueWrite.includes(c),
    );
    if (uniqueLocked.length > 0) {
      const m = buildH3SolidAndOutlineGeometry(
        uniqueLocked,
        GRAPH_SHELL_RADIUS - 0.15,
        GRAPH_SHELL_RADIUS + 0.04,
      );
      this.dynamicGraphGroup.add(
        new THREE.LineSegments(
          m.outlines,
          new THREE.LineBasicMaterial({
            color: 0x52525b,
            transparent: true,
            opacity: 0.42,
          }),
        ),
      );
    }

    if (selectedCell) {
      const m = buildH3SolidAndOutlineGeometry(
        [selectedCell],
        GRAPH_SHELL_RADIUS - 0.1,
        GRAPH_SHELL_RADIUS + 0.12,
      );
      this.dynamicGraphGroup.add(
        new THREE.Mesh(
          m.surface,
          new THREE.MeshBasicMaterial({
            color: 0xffffff,
            transparent: true,
            opacity: 0.2,
            side: THREE.DoubleSide,
            depthWrite: false,
          }),
        ),
        new THREE.LineSegments(
          m.outlines,
          new THREE.LineBasicMaterial({
            color: 0xffffff,
            transparent: true,
            opacity: 0.92,
          }),
        ),
      );
    }

    // Great-circle geodesic DAG edges strictly along the S2 Graph Shell
    for (const h of this.nodeHandles) {
      if (h.node.parentId == null) continue;
      const par = byId.get(h.node.parentId);
      if (!par) continue;
      const accessible = h.acl.perm !== "none";
      const touchesSel =
        h.node.id === this.selectedId || par.node.id === this.selectedId;
      const pts = buildGeodesicArcPoints(
        par.unitDir,
        h.unitDir,
        GRAPH_SHELL_RADIUS + 0.15,
        28,
      );
      const arc = new THREE.Line(
        new THREE.BufferGeometry().setFromPoints(pts),
        new THREE.LineBasicMaterial({
          color: touchesSel ? 0xffffff : accessible ? 0xd4d4d8 : 0x52525b,
          transparent: true,
          opacity: touchesSel ? 0.92 : accessible ? 0.54 : 0.26,
        }),
      );
      arc.renderOrder = 6;
      this.dynamicGraphGroup.add(arc);
    }
  }

  private selectNode(nodeId: number): void {
    this.selectedId = nodeId;
    this.rebuildGraphOnShell(true);
    this.renderSelectedCard();
  }

  private renderSelectedCard(): void {
    if (!this.selectedCardEl || !this.state) return;
    const node =
      this.state.nodes.find((n) => n.id === this.selectedId) ||
      this.state.nodes[0];
    if (!node) return;
    const acl = computeGraphAccess(
      this.state,
      this.inspectedPrincipalId,
      node.id,
    );
    this.selectedCardEl.replaceChildren();

    const info = document.createElement("div");
    Object.assign(info.style, {
      display: "flex",
      flexDirection: "column",
      gap: "1px",
      minWidth: "0",
    });

    const top = document.createElement("div");
    top.textContent = `#${node.id} ${node.slug} · ${acl.perm === "none" ? "LOCKED" : acl.perm.toUpperCase()}`;
    Object.assign(top.style, {
      fontSize: "10.5px",
      fontWeight: "700",
      color: "#ffffff",
      whiteSpace: "nowrap",
      overflow: "hidden",
      textOverflow: "ellipsis",
    });

    const sub = document.createElement("div");
    sub.textContent = `${this.state.nodes.length}N · R3 ±12,232 km · S2 9,429 km`;
    Object.assign(sub.style, {
      fontSize: "9.5px",
      color: "rgba(190,190,198,0.78)",
      whiteSpace: "nowrap",
    });

    info.appendChild(top);
    info.appendChild(sub);

    const link = document.createElement("a");
    link.href = "/graph";
    link.textContent = "GRAPH ↗";
    Object.assign(link.style, {
      fontSize: "10px",
      fontWeight: "700",
      color: "#000000",
      background: "#ffffff",
      padding: "4px 7px",
      borderRadius: "4px",
      textDecoration: "none",
      whiteSpace: "nowrap",
    });

    this.selectedCardEl.appendChild(info);
    this.selectedCardEl.appendChild(link);
  }

  private pickNodeAt(clientX: number, clientY: number): void {
    const rect = this.domElement.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return;

    this.pointerNdc.x = ((clientX - rect.left) / rect.width) * 2 - 1;
    this.pointerNdc.y = -((clientY - rect.top) / rect.height) * 2 + 1;
    this.raycaster.setFromCamera(this.pointerNdc, this.camera);
    const hits = this.raycaster.intersectObjects(
      this.nodeHandles.map((h) => h.mesh),
      false,
    );
    if (hits.length > 0) {
      const id = Number(hits[0].object.userData.nodeId);
      if (Number.isInteger(id)) {
        this.selectNode(id);
        return;
      }
    }

    const hitR = 22;
    let bestId: number | null = null;
    let bestD2 = hitR * hitR;
    const tmp = new THREE.Vector3();
    for (const h of this.nodeHandles) {
      h.mesh.getWorldPosition(tmp);
      tmp.project(this.camera);
      if (tmp.z < -1 || tmp.z > 1) continue;
      const sx = rect.left + (tmp.x * 0.5 + 0.5) * rect.width;
      const sy = rect.top + (-tmp.y * 0.5 + 0.5) * rect.height;
      const dx = clientX - sx;
      const dy = clientY - sy;
      const d2 = dx * dx + dy * dy;
      if (d2 < bestD2) {
        bestD2 = d2;
        bestId = h.node.id;
      }
    }
    if (bestId !== null) this.selectNode(bestId);
  }

  updateOverlays(): void {
    const w = Math.max(1, this.container.clientWidth);
    const h = Math.max(1, this.container.clientHeight);
    const tmp = new THREE.Vector3();
    const camPos = this.camera.position;

    // 1. Project R3 axis tip labels
    for (let i = 0; i < this.axisTipPositions.length; i += 1) {
      const tip = this.axisTipPositions[i];
      const el = this.axisLabelEls[i];
      if (!this.showR3) {
        el.style.display = "none";
        continue;
      }
      tmp.copy(tip.pos).project(this.camera);
      if (tmp.z < -1 || tmp.z > 1) {
        el.style.display = "none";
        continue;
      }
      const sx = (tmp.x * 0.5 + 0.5) * w;
      const sy = (-tmp.y * 0.5 + 0.5) * h;
      if (sx < 8 || sx > w - 8 || sy < 8 || sy > h - 8) {
        el.style.display = "none";
        continue;
      }
      el.style.display = "block";
      el.style.transform = `translate3d(${sx.toFixed(1)}px, ${sy.toFixed(1)}px, 0) translate(-50%, -50%)`;
    }

    // 2. Project S2 Graph Shell node labels
    const camDir = camPos.clone().normalize();
    for (const item of this.nodeHandles) {
      if (!item.labelEl) continue;
      if (!this.showGraph) {
        item.labelEl.style.display = "none";
        continue;
      }
      item.mesh.getWorldPosition(tmp);
      const facing = tmp.clone().normalize().dot(camDir);
      tmp.project(this.camera);
      if (tmp.z < -1 || tmp.z > 1) {
        item.labelEl.style.display = "none";
        continue;
      }
      const sx = (tmp.x * 0.5 + 0.5) * w;
      const sy = (-tmp.y * 0.5 + 0.5) * h;
      const isSel = item.node.id === this.selectedId;
      if (!isSel && (sx < 14 || sx > w - 86 || sy < 44 || sy > h - 68)) {
        item.labelEl.style.display = "none";
        continue;
      }
      item.labelEl.style.display = "block";
      item.labelEl.style.opacity = isSel ? "1" : facing > -0.15 ? "0.92" : "0.32";
      item.labelEl.style.transform = `translate3d(${(sx + 9).toFixed(1)}px, ${(sy - 8).toFixed(1)}px, 0)`;
    }

    // 3. Dynamic R3 metric scale bar
    if (this.scaleFillEl && this.scaleTextEl) {
      const dist = camPos.length();
      const visibleWorldH =
        2 * dist * Math.tan((this.camera.fov * DEG_TO_RAD) / 2);
      const unitsPerPx = visibleWorldH / Math.max(1, h);
      const kmPerPx = unitsPerPx * KM_PER_UNIT;
      const { km, px } = pickNiceScaleKm(kmPerPx);
      const rEarths = (km / EARTH_RADIUS_KM).toFixed(2);
      this.scaleFillEl.style.width = `${px.toFixed(0)}px`;
      this.scaleTextEl.textContent = `${km.toLocaleString()} km (${rEarths} R⊕)`;
    }

    // 4. Live XYZ Orientation Triad
    if (this.triadCanvas && this.triadCtx) {
      const ctx = this.triadCtx;
      const cw = this.triadCanvas.width;
      const ch = this.triadCanvas.height;
      ctx.clearRect(0, 0, cw, ch);
      const cx = cw * 0.5;
      const cy = ch * 0.52;
      const arm = cw * 0.34;
      const invQ = this.camera.quaternion.clone().invert();
      const axes: Array<{ name: string; v: THREE.Vector3; stroke: string }> = [
        { name: "X", v: new THREE.Vector3(1, 0, 0).applyQuaternion(invQ), stroke: "#ffffff" },
        { name: "Y", v: new THREE.Vector3(0, 1, 0).applyQuaternion(invQ), stroke: "#d4d4d8" },
        { name: "Z", v: new THREE.Vector3(0, 0, 1).applyQuaternion(invQ), stroke: "#a1a1aa" },
      ];
      axes.sort((a, b) => a.v.z - b.v.z);
      ctx.lineWidth = 1.4;
      ctx.font = "700 10px ui-monospace,SFMono-Regular,Menlo,monospace";
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      for (const ax of axes) {
        const ex = cx + ax.v.x * arm;
        const ey = cy - ax.v.y * arm;
        ctx.strokeStyle = ax.stroke;
        ctx.beginPath();
        ctx.moveTo(cx, cy);
        ctx.lineTo(ex, ey);
        ctx.stroke();
        ctx.fillStyle = ax.stroke;
        ctx.fillText(
          ax.name,
          cx + ax.v.x * (arm + 8),
          cy - ax.v.y * (arm + 8),
        );
      }
      ctx.fillStyle = "#ffffff";
      ctx.beginPath();
      ctx.arc(cx, cy, 2, 0, Math.PI * 2);
      ctx.fill();
    }
  }

  dispose(): void {
    this.disposed = true;
    if (this.pollTimer !== null) {
      window.clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
    this.domElement.removeEventListener("pointerdown", this.handlePointerDown);
    this.domElement.removeEventListener("pointerup", this.handlePointerUp);
    this.clearDynamicGraph();
    this.overlayRoot.remove();
  }
}
