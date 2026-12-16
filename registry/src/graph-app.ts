import {
  cellToBoundary,
  cellToChildren,
  getRes0Cells,
  latLngToCell,
} from "h3-js";
import * as THREE from "three";
import { OrbitControls } from "three/examples/jsm/controls/OrbitControls.js";
import { createHudOutlineMaterial } from "./hud-globe-materials";

// Shared geometric radii (1 world unit = 127.42 km; R_earth = 50 -> 6,371 km)
const EARTH_RADIUS = 50;
const EARTH_RADIUS_KM = 6371;
const KM_PER_UNIT = EARTH_RADIUS_KM / EARTH_RADIUS;
const GRAPH_SHELL_RADIUS = 74; // Single concentric S2 shell (1.48 R_earth = 9,429 km)
const R3_HALF_EXTENT = 96; // Ambient R3 cube [-96, +96]^3 (1.92 R_earth = 12,232 km)
const AXIS_LENGTH = 112;
const DEG_TO_RAD = Math.PI / 180;
const BASE_FOV = 34;

type GraphPerm = "read" | "write" | "admin";

interface GraphBlobRef {
  digest: string;
  name: string;
  contentType: string;
  bytes: number;
  uploadedBy: string;
  uploadedAt: string;
}

interface GraphNode {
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

interface GraphAclGrant {
  nodeId: number;
  perm: GraphPerm;
}

interface GraphPrincipal {
  id: string;
  label: string;
  grants: GraphAclGrant[];
  createdAt: string;
  lastSeenAt: string;
  transport: string;
}

interface GraphEvent {
  id: string;
  ts: string;
  actor: string;
  action: string;
  nodeId: number;
  detail: string;
}

interface GraphState {
  schema: string;
  irohProtocol: {
    transport: string;
    docsModel: string;
    gossipTopic: string;
    blobHash: string;
    metalChannel: string;
  };
  nextNodeId: number;
  nodes: GraphNode[];
  principals: Record<string, GraphPrincipal>;
  events: GraphEvent[];
  updatedAt: string;
}

interface ProjectedNodeHandle {
  node: GraphNode;
  unitDir: THREE.Vector3;
  worldPos: THREE.Vector3;
  h3Cell: string;
  mesh: THREE.Mesh;
  labelEl: HTMLButtonElement;
  acl: { perm: GraphPerm | "none"; from: number | null };
}

function latLngToVector(lat: number, lng: number, radius: number): THREE.Vector3 {
  const latRad = lat * DEG_TO_RAD;
  const lngRad = -lng * DEG_TO_RAD;
  return new THREE.Vector3(
    Math.cos(latRad) * Math.cos(lngRad),
    Math.sin(latRad),
    Math.cos(latRad) * Math.sin(lngRad),
  ).multiplyScalar(radius);
}

function nodeLatLng(node: GraphNode, idx: number, total: number): { lat: number; lng: number } {
  if (node.id === 1) {
    return { lat: 64, lng: -18 };
  }
  const lng = Number.isFinite(node.orbitAngleDeg)
    ? ((node.orbitAngleDeg + 180) % 360) - 180
    : ((idx * 360) / Math.max(1, total)) - 180;
  const lat = Number.isFinite(node.orbitLatDeg)
    ? Math.max(-72, Math.min(72, node.orbitLatDeg))
    : ((idx % 5) - 2) * 16;
  return { lat, lng };
}

function buildH3WireframeGeometry(cells: string[], radius: number): THREE.BufferGeometry {
  const positions: number[] = [];
  for (const cell of cells) {
    const boundary = cellToBoundary(cell, true);
    const pts = boundary.map(([lng, lat]) => latLngToVector(lat, lng, radius));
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

function buildH3SolidAndOutlineGeometry(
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
      const sp = latLngToVector(lat, lng, surfaceRadius);
      sRing.push(sp);
      oRing.push(latLngToVector(lat, lng, outlineRadius));
      center.add(sp);
    }
    center.divideScalar(boundary.length).normalize().multiplyScalar(surfaceRadius);

    for (let i = 0; i < boundary.length; i += 1) {
      const a = sRing[i];
      const b = sRing[(i + 1) % sRing.length];
      surfacePositions.push(
        center.x, center.y, center.z,
        a.x, a.y, a.z,
        b.x, b.y, b.z,
      );
      const oa = oRing[i];
      const ob = oRing[(i + 1) % oRing.length];
      outlinePositions.push(oa.x, oa.y, oa.z, ob.x, ob.y, ob.z);
    }
  }

  const surface = new THREE.BufferGeometry();
  surface.setAttribute("position", new THREE.Float32BufferAttribute(surfacePositions, 3));
  surface.computeVertexNormals();

  const outlines = new THREE.BufferGeometry();
  outlines.setAttribute("position", new THREE.Float32BufferAttribute(outlinePositions, 3));
  return { surface, outlines };
}

function buildGraticuleGeometry(radius: number): THREE.BufferGeometry {
  const positions: number[] = [];
  for (let lat = -60; lat <= 60; lat += 30) {
    for (let lng = -180; lng < 180; lng += 6) {
      const a = latLngToVector(lat, lng, radius);
      const b = latLngToVector(lat, lng + 6, radius);
      positions.push(a.x, a.y, a.z, b.x, b.y, b.z);
    }
  }
  for (let lng = -180; lng < 180; lng += 30) {
    for (let lat = -84; lat < 84; lat += 6) {
      const a = latLngToVector(lat, lng, radius);
      const b = latLngToVector(lat + 6, lng, radius);
      positions.push(a.x, a.y, a.z, b.x, b.y, b.z);
    }
  }
  const geo = new THREE.BufferGeometry();
  geo.setAttribute("position", new THREE.Float32BufferAttribute(positions, 3));
  return geo;
}

function buildR3CubeGroup(): {
  group: THREE.Group;
  axisTipPositions: Array<{ label: string; pos: THREE.Vector3; bright: boolean }>;
} {
  const group = new THREE.Group();
  const L = R3_HALF_EXTENT;

  // 1. Outer R3 bounding cube wireframe
  const boxEdges = new THREE.EdgesGeometry(new THREE.BoxGeometry(L * 2, L * 2, L * 2));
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
  cornerGeo.setAttribute("position", new THREE.Float32BufferAttribute(cornerPos, 3));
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
  const step = 32; // 6 subdivisions across [-96, +96]
  for (let t = -L + step; t < L; t += step) {
    floorPos.push(t, -L, -L, t, -L, L);
    floorPos.push(-L, -L, t, L, -L, t);
  }
  const floorGeo = new THREE.BufferGeometry();
  floorGeo.setAttribute("position", new THREE.Float32BufferAttribute(floorPos, 3));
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

  // 4. Scale ticks along the primary bottom-front R3 edges (every 0.5 R_earth = 25 units)
  const scaleTickPos: number[] = [];
  for (let t = -75; t <= 75; t += 25) {
    const h = t === 0 ? 6 : 3.5;
    scaleTickPos.push(t, -L, L, t, -L + h, L);
    scaleTickPos.push(L, -L, t, L, -L + h, t);
    scaleTickPos.push(-L, t, L, -L + h, t, L);
  }
  const tickGeo = new THREE.BufferGeometry();
  tickGeo.setAttribute("position", new THREE.Float32BufferAttribute(scaleTickPos, 3));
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

  // 5. R3 Coordinate Axes (+X, +Y, +Z positive rays + arrowheads; muted -X, -Y, -Z negative rays)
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

  const axisTipPositions = [
    { label: "+X", pos: new THREE.Vector3(AXIS_LENGTH + 9, 0, 0), bright: true },
    { label: "+Y (N)", pos: new THREE.Vector3(0, AXIS_LENGTH + 9, 0), bright: true },
    { label: "+Z", pos: new THREE.Vector3(0, 0, AXIS_LENGTH + 9), bright: true },
    { label: "-X", pos: new THREE.Vector3(-L - 6, 0, 0), bright: false },
    { label: "-Y (S)", pos: new THREE.Vector3(0, -L - 6, 0), bright: false },
    { label: "-Z", pos: new THREE.Vector3(0, 0, -L - 6), bright: false },
  ];

  return { group, axisTipPositions };
}

function buildGeodesicArcPoints(
  unitA: THREE.Vector3,
  unitB: THREE.Vector3,
  radius: number,
  segments = 32,
): THREE.Vector3[] {
  const dot = Math.max(-1, Math.min(1, unitA.dot(unitB)));
  const omega = Math.acos(dot);
  const pts: THREE.Vector3[] = [];

  if (omega < 1e-4) {
    pts.push(unitA.clone().multiplyScalar(radius), unitB.clone().multiplyScalar(radius));
    return pts;
  }

  // Handle near-antipodal pair deterministically via orthogonal midpoint
  if (Math.PI - omega < 1e-3) {
    const ortho = Math.abs(unitA.y) < 0.9 ? new THREE.Vector3(0, 1, 0) : new THREE.Vector3(1, 0, 0);
    const tangent = new THREE.Vector3().crossVectors(unitA, ortho).normalize();
    for (let i = 0; i <= segments; i += 1) {
      const a = (i / segments) * Math.PI;
      const v = unitA.clone().multiplyScalar(Math.cos(a)).addScaledVector(tangent, Math.sin(a));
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

function buildRingLoop(radius: number, segments = 32): THREE.BufferGeometry {
  const pts: THREE.Vector3[] = [];
  for (let i = 0; i < segments; i += 1) {
    const a = (i / segments) * Math.PI * 2;
    pts.push(new THREE.Vector3(Math.cos(a) * radius, Math.sin(a) * radius, 0));
  }
  return new THREE.BufferGeometry().setFromPoints(pts);
}

async function loadLandCells(): Promise<string[]> {
  try {
    const resp = await fetch("/land.h3.json", { signal: AbortSignal.timeout(10_000) });
    if (resp.ok) {
      const payload = (await resp.json()) as { cells?: string[] } | string[];
      const cells = Array.isArray(payload) ? payload : payload.cells;
      if (Array.isArray(cells) && cells.length > 0) return cells;
    }
  } catch {
    // Fallback coarse res-2 land approximation if offline
  }
  const cells = new Set<string>();
  for (let lat = -80; lat <= 80; lat += 10) {
    for (let lng = -180; lng < 180; lng += 10) {
      cells.add(latLngToCell(lat, lng, 2));
    }
  }
  return [...cells];
}

function getAllH3CellsAtRes(res: number): string[] {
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

function computeAccess(
  state: GraphState | null,
  principalId: string,
  nodeId: number,
): { perm: GraphPerm | "none"; from: number | null } {
  if (!state) return { perm: "none", from: null };
  const p = state.principals && state.principals[principalId];
  if (!p) return { perm: "none", from: null };
  const byId = new Map(state.nodes.map((n) => [n.id, n]));
  const grantMap = new Map<number, GraphPerm>();
  const rank: Record<GraphPerm | "none", number> = { none: 0, read: 1, write: 2, admin: 3 };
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

function escHtml(s: string): string {
  return String(s || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function pickNiceScaleKm(kmPerPx: number): { km: number; px: number } {
  const targetPx = 112;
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
  return { km: best, px: Math.max(48, Math.min(180, best / Math.max(1e-6, kmPerPx))) };
}

class DialtoneGraphScene {
  private readonly scene = new THREE.Scene();
  private readonly camera = new THREE.PerspectiveCamera(BASE_FOV, 1, 0.5, 2200);
  private readonly renderer = new THREE.WebGLRenderer({
    antialias: true,
    alpha: true,
    powerPreference: "high-performance",
  });
  private readonly controls: OrbitControls;
  private readonly worldGroup = new THREE.Group();
  private readonly earthGroup = new THREE.Group();
  private readonly graphShellGroup = new THREE.Group();
  private readonly dynamicGraphGroup = new THREE.Group();
  private readonly r3Group: THREE.Group;
  private readonly axisTipPositions: Array<{ label: string; pos: THREE.Vector3; bright: boolean }>;
  private readonly axisLabelEls: HTMLDivElement[] = [];
  private readonly limbMaterial: THREE.ShaderMaterial;
  private readonly shellLattice: THREE.LineSegments;
  private readonly raycaster = new THREE.Raycaster();
  private readonly pointerNdc = new THREE.Vector2();

  private nodeHandles: ProjectedNodeHandle[] = [];
  private state: GraphState | null = null;
  private viewer: GraphPrincipal | null = null;
  private selectedId = 4;
  private inspectedPrincipalId = "user:14";
  private spinning = true;
  private showR3 = true;
  private showShellH3 = true;
  private userDragging = false;
  private pointerDownPos = { x: 0, y: 0 };
  private lastGraphSig = "";
  private lastFrameMs = 0;

  // DOM refs
  private readonly stageWrap: HTMLElement;
  private readonly labelLayer: HTMLElement;
  private readonly selPrincipal: HTMLSelectElement;
  private readonly nodeDetail: HTMLElement;
  private readonly nodeAclPill: HTMLElement;
  private readonly whoPill: HTMLElement;
  private readonly statNodes: HTMLElement;
  private readonly eventsEl: HTMLElement;
  private readonly syncMeta: HTMLElement;
  private readonly btnSpin: HTMLButtonElement;
  private readonly btnR3: HTMLButtonElement | null;
  private readonly btnShell: HTMLButtonElement | null;
  private readonly btnAdd: HTMLButtonElement;
  private readonly newTitle: HTMLInputElement;
  private readonly newKind: HTMLSelectElement;
  private readonly newSummary: HTMLInputElement;
  private readonly addMsg: HTMLElement;
  private readonly scaleBarFill: HTMLElement | null;
  private readonly scaleBarText: HTMLElement | null;
  private readonly triadCanvas: HTMLCanvasElement | null;
  private readonly triadCtx: CanvasRenderingContext2D | null;

  constructor(landCells: string[]) {
    this.stageWrap = document.getElementById("stage")!;
    this.labelLayer = document.getElementById("labels")!;
    this.selPrincipal = document.getElementById("acl-principal") as HTMLSelectElement;
    this.nodeDetail = document.getElementById("node-detail")!;
    this.nodeAclPill = document.getElementById("node-acl-pill")!;
    this.whoPill = document.getElementById("who-pill")!;
    this.statNodes = document.getElementById("stat-nodes")!;
    this.eventsEl = document.getElementById("events")!;
    this.syncMeta = document.getElementById("sync-meta")!;
    this.btnSpin = document.getElementById("btn-spin") as HTMLButtonElement;
    this.btnR3 = document.getElementById("btn-r3") as HTMLButtonElement | null;
    this.btnShell = document.getElementById("btn-shell") as HTMLButtonElement | null;
    this.btnAdd = document.getElementById("btn-add") as HTMLButtonElement;
    this.newTitle = document.getElementById("new-title") as HTMLInputElement;
    this.newKind = document.getElementById("new-kind") as HTMLSelectElement;
    this.newSummary = document.getElementById("new-summary") as HTMLInputElement;
    this.addMsg = document.getElementById("add-msg")!;
    this.scaleBarFill = document.getElementById("scale-bar-fill");
    this.scaleBarText = document.getElementById("scale-bar-text");
    this.triadCanvas = document.getElementById("xyz-triad") as HTMLCanvasElement | null;
    this.triadCtx = this.triadCanvas ? this.triadCanvas.getContext("2d") : null;

    this.renderer.setClearColor(0x000000, 1);
    this.renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    this.renderer.outputColorSpace = THREE.SRGBColorSpace;
    this.renderer.domElement.style.display = "block";
    this.renderer.domElement.style.width = "100%";
    this.renderer.domElement.style.height = "100%";
    this.renderer.domElement.style.touchAction = "none";
    this.renderer.domElement.setAttribute("aria-label", "R3 Cube, S2 H3 Earth Globe, and S2 Collaborative Graph Shell");
    this.stageWrap.appendChild(this.renderer.domElement);

    // Camera & OrbitControls (North-Up, matching main dialtone.earth globe)
    this.camera.up.set(0, 1, 0);
    const camDist = 435;
    const camLat = 20 * DEG_TO_RAD;
    const camAz = 34 * DEG_TO_RAD;
    this.camera.position.set(
      Math.cos(camLat) * Math.sin(camAz) * camDist,
      Math.sin(camLat) * camDist,
      Math.cos(camLat) * Math.cos(camAz) * camDist,
    );
    this.controls = new OrbitControls(this.camera, this.renderer.domElement);
    this.controls.enableDamping = true;
    this.controls.dampingFactor = 0.055;
    this.controls.enablePan = false;
    this.controls.minDistance = 128;
    this.controls.maxDistance = 640;
    this.controls.minPolarAngle = 12 * DEG_TO_RAD;
    this.controls.maxPolarAngle = (180 - 12) * DEG_TO_RAD;
    this.controls.rotateSpeed = 0.45;
    this.controls.zoomSpeed = 0.72;
    this.controls.target.set(0, 0, 0);
    this.controls.addEventListener("start", () => {
      this.userDragging = true;
    });
    this.controls.addEventListener("end", () => {
      this.userDragging = false;
    });

    this.scene.add(this.worldGroup);

    // 1. R3 Ambient Reference Cube + XYZ Axes
    const r3 = buildR3CubeGroup();
    this.r3Group = r3.group;
    this.axisTipPositions = r3.axisTipPositions;
    this.scene.add(this.r3Group);
    for (const tip of this.axisTipPositions) {
      const el = document.createElement("div");
      el.className = "axis-lbl" + (tip.bright ? " hi" : "");
      el.textContent = tip.label;
      this.labelLayer.appendChild(el);
      this.axisLabelEls.push(el);
    }

    // 2. Inner S2 Earth Globe (accurate ocean + full-sphere H3 res-2 ocean partition + 11,216 res-3 H3 land highlight)
    this.limbMaterial = createHudOutlineMaterial(1.6);
    this.buildEarthS2(landCells);
    this.worldGroup.add(this.earthGroup);

    // 3. Outer Concentric S2 Collaborative Graph Shell (R_graph = 74, H3 res-1 spherical partitioning)
    const shellRes1Cells = getAllH3CellsAtRes(1); // 842 H3 cells tiling the outer S2 shell
    this.shellLattice = new THREE.LineSegments(
      buildH3WireframeGeometry(shellRes1Cells, GRAPH_SHELL_RADIUS),
      new THREE.LineBasicMaterial({
        color: 0x71717a,
        transparent: true,
        opacity: 0.2,
      }),
    );
    this.shellLattice.renderOrder = 3;
    this.graphShellGroup.add(this.shellLattice);

    // Subtle equator + prime meridian circle on the S2 graph shell to accentuate the spherical shell boundary
    const shellEquaPts: THREE.Vector3[] = [];
    for (let i = 0; i <= 96; i += 1) {
      const a = (i / 96) * Math.PI * 2;
      shellEquaPts.push(new THREE.Vector3(Math.cos(a) * GRAPH_SHELL_RADIUS, 0, Math.sin(a) * GRAPH_SHELL_RADIUS));
    }
    const shellEquator = new THREE.Line(
      new THREE.BufferGeometry().setFromPoints(shellEquaPts),
      new THREE.LineBasicMaterial({ color: 0xa1a1aa, transparent: true, opacity: 0.25 }),
    );
    this.graphShellGroup.add(shellEquator);

    this.graphShellGroup.add(this.dynamicGraphGroup);
    this.worldGroup.add(this.graphShellGroup);
    this.worldGroup.rotation.y = -1.65;

    this.bindUiEvents();
    this.resize();
    window.addEventListener("resize", () => this.resize());
    this.renderer.domElement.addEventListener("pointerdown", (e) => {
      this.pointerDownPos = { x: e.clientX, y: e.clientY };
    });
    this.renderer.domElement.addEventListener("pointerup", (e) => {
      const dx = e.clientX - this.pointerDownPos.x;
      const dy = e.clientY - this.pointerDownPos.y;
      if (dx * dx + dy * dy <= 36) {
        this.pickNodeAt(e.clientX, e.clientY);
      }
    });

    void this.pollState();
    window.setInterval(() => void this.pollState(), 3000);
    this.lastFrameMs = performance.now();
    requestAnimationFrame((now) => this.animate(now));
  }

  private buildEarthS2(landCells: string[]): void {
    const sphereGeo = new THREE.SphereGeometry(EARTH_RADIUS * 0.996, 64, 48);

    // Deep matte ocean sphere (cleanly differentiates dark ocean from highlighted H3 land cells)
    const oceanMesh = new THREE.Mesh(
      sphereGeo,
      new THREE.MeshBasicMaterial({
        color: 0x06080c,
        polygonOffset: true,
        polygonOffsetFactor: 1,
        polygonOffsetUnits: 1,
      }),
    );
    oceanMesh.renderOrder = 0;
    this.earthGroup.add(oceanMesh);

    // Crisp dialtone.earth cartographic limb outline
    const limb = new THREE.Mesh(new THREE.SphereGeometry(EARTH_RADIUS, 48, 36), this.limbMaterial);
    limb.scale.setScalar(1.003);
    this.earthGroup.add(limb);

    // Subtle lat/lon graticule
    const graticule = new THREE.LineSegments(
      buildGraticuleGeometry(EARTH_RADIUS * 1.0005),
      new THREE.LineBasicMaterial({
        color: 0x27272a,
        transparent: true,
        opacity: 0.4,
      }),
    );
    this.earthGroup.add(graticule);

    // Full-sphere Ocean H3 resolution-2 partitioning (5,882 H3 hex/pentagon cells across S2)
    const oceanCellsRes2 = getAllH3CellsAtRes(2);
    const oceanH3Lines = new THREE.LineSegments(
      buildH3WireframeGeometry(oceanCellsRes2, EARTH_RADIUS * 1.001),
      new THREE.LineBasicMaterial({
        color: 0x27303d,
        transparent: true,
        opacity: 0.42,
      }),
    );
    oceanH3Lines.renderOrder = 1;
    this.earthGroup.add(oceanH3Lines);

    // Accurate Land H3 resolution-3 cells from /land.h3.json (11,216 continental hexes)
    const landMeshes = buildH3SolidAndOutlineGeometry(
      landCells,
      EARTH_RADIUS * 1.0025,
      EARTH_RADIUS * 1.0038,
    );
    const landFill = new THREE.Mesh(
      landMeshes.surface,
      new THREE.MeshBasicMaterial({
        color: 0xd4d4d8,
        transparent: true,
        opacity: 0.34,
        side: THREE.DoubleSide,
        depthWrite: false,
      }),
    );
    landFill.renderOrder = 2;

    const landOutlines = new THREE.LineSegments(
      landMeshes.outlines,
      new THREE.LineBasicMaterial({
        color: 0xf4f4f5,
        transparent: true,
        opacity: 0.62,
      }),
    );
    landOutlines.renderOrder = 3;
    this.earthGroup.add(landFill, landOutlines);
  }

  private bindUiEvents(): void {
    this.btnSpin.onclick = () => {
      this.spinning = !this.spinning;
      this.btnSpin.textContent = "SPIN: " + (this.spinning ? "ON" : "OFF");
    };
    if (this.btnR3) {
      this.btnR3.onclick = () => {
        this.showR3 = !this.showR3;
        this.r3Group.visible = this.showR3;
        this.btnR3!.textContent = "R3: " + (this.showR3 ? "ON" : "OFF");
      };
    }
    if (this.btnShell) {
      this.btnShell.onclick = () => {
        this.showShellH3 = !this.showShellH3;
        this.shellLattice.visible = this.showShellH3;
        this.btnShell!.textContent = "S2 H3: " + (this.showShellH3 ? "ON" : "OFF");
      };
    }
    this.selPrincipal.onchange = () => {
      this.selPrincipal.dataset.picked = "1";
      this.inspectedPrincipalId = this.selPrincipal.value;
      this.rebuildGraphOnShell(true);
      this.renderInspector();
    };
    this.btnAdd.onclick = () => void this.handleAddChild();
  }

  private async handleAddChild(): Promise<void> {
    const title = (this.newTitle.value || "").trim();
    if (!title) {
      this.addMsg.textContent = "Enter a child node title.";
      return;
    }
    this.addMsg.style.color = "var(--muted)";
    this.addMsg.textContent = `Writing child under #${this.selectedId}...`;
    try {
      const r = await fetch("/graph/api/nodes", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          parentId: this.selectedId,
          kind: this.newKind.value,
          title,
          summary: (this.newSummary.value || "").trim() || `Added under node #${this.selectedId}`,
        }),
      });
      const d = (await r.json()) as {
        error?: string;
        node?: { id: number };
        acl?: { inheritedFrom: number | null };
      };
      if (!r.ok || !d.node) {
        this.addMsg.style.color = "var(--err)";
        this.addMsg.textContent = d.error || `HTTP ${r.status}`;
        return;
      }
      this.newTitle.value = "";
      this.newSummary.value = "";
      this.addMsg.style.color = "#fff";
      this.addMsg.textContent = `Created node #${d.node.id} (inherited via #${d.acl?.inheritedFrom ?? "?"})`;
      this.selectedId = d.node.id;
      await this.pollState();
    } catch (err) {
      this.addMsg.style.color = "var(--err)";
      this.addMsg.textContent = String(err);
    }
  }

  private async pollState(): Promise<void> {
    try {
      const r = await fetch("/graph/api/state", { cache: "no-store" });
      if (!r.ok) return;
      const data = (await r.json()) as {
        graph: GraphState;
        viewer: GraphPrincipal | null;
      };
      this.state = data.graph;
      this.viewer = data.viewer || null;
      const peerCount = Object.keys(this.state.principals || {}).length;
      this.statNodes.textContent = `${this.state.nodes.length} NODES · ${peerCount} PEERS`;
      this.whoPill.textContent = this.viewer ? this.viewer.id : "READ-ONLY";
      this.whoPill.className = "pill " + (this.viewer ? "on" : "");
      if (this.viewer && !this.selPrincipal.dataset.picked) {
        this.inspectedPrincipalId = this.viewer.id;
      }
      this.refreshPrincipalSelect();
      this.rebuildGraphOnShell(false);
      this.renderInspector();
      this.renderEvents();
      this.syncMeta.textContent =
        `R3 ±12,232 km · S2 Earth 6,371 km · S2 Shell 9,429 km · ${this.state.updatedAt.slice(11, 19)}Z`;
    } catch {
      // keep existing state on transient network hiccup
    }
  }

  private refreshPrincipalSelect(): void {
    if (!this.state) return;
    const ids = Object.keys(this.state.principals || {});
    if (this.viewer && this.viewer.id && !ids.includes(this.viewer.id)) {
      ids.unshift(this.viewer.id);
    }
    const cur = this.selPrincipal.value || (this.viewer ? this.viewer.id : "user:14");
    this.selPrincipal.innerHTML = ids
      .map((id) => {
        const p = this.state!.principals[id] || this.viewer;
        const grants = ((p && p.grants) || []).map((g) => `#${g.nodeId}:${g.perm}`).join(",");
        return `<option value="${escHtml(id)}">${escHtml(id)} [${escHtml(grants)}]</option>`;
      })
      .join("");
    if (ids.includes(cur)) this.selPrincipal.value = cur;
    this.inspectedPrincipalId = this.selPrincipal.value || ids[0] || "user:14";
  }

  private clearDynamicGraph(): void {
    for (const h of this.nodeHandles) {
      h.labelEl.remove();
    }
    this.nodeHandles = [];
    this.dynamicGraphGroup.traverse((obj) => {
      if (obj instanceof THREE.Mesh || obj instanceof THREE.Line || obj instanceof THREE.LineSegments) {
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
    const byId = new Map<number, ProjectedNodeHandle>();
    const writeCells: string[] = [];
    const lockedCells: string[] = [];
    let selectedCell: string | null = null;

    // 1. Place EVERY collaborative graph node on the SAME concentric S2 shell (radius = GRAPH_SHELL_RADIUS)
    nodes.forEach((node, idx) => {
      const { lat, lng } = nodeLatLng(node, idx, nodes.length);
      const unitDir = latLngToVector(lat, lng, 1).normalize();
      const worldPos = unitDir.clone().multiplyScalar(GRAPH_SHELL_RADIUS);
      const acl = computeAccess(this.state, this.inspectedPrincipalId, node.id);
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

      const sphereR = isSel ? 2.85 : node.id === 1 ? 2.55 : 1.95;
      const mesh = new THREE.Mesh(
        new THREE.SphereGeometry(sphereR, 20, 16),
        new THREE.MeshBasicMaterial({
          color: canWrite ? 0xffffff : canRead ? 0xa1a1aa : 0x18181b,
        }),
      );
      mesh.position.copy(worldPos);
      mesh.userData.nodeId = node.id;
      mesh.renderOrder = 7;
      this.dynamicGraphGroup.add(mesh);

      // Tangent ring on the S2 shell around each node (brighter + larger when selected)
      const ringGeo = buildRingLoop(isSel ? sphereR + 2.6 : sphereR + 0.85, 32);
      const ring = new THREE.LineLoop(
        ringGeo,
        new THREE.LineBasicMaterial({
          color: isSel ? 0xffffff : canWrite ? 0xd4d4d8 : 0x52525b,
          transparent: true,
          opacity: isSel ? 1.0 : canWrite ? 0.55 : 0.4,
        }),
      );
      ring.position.copy(unitDir.clone().multiplyScalar(GRAPH_SHELL_RADIUS + 0.12));
      ring.quaternion.setFromUnitVectors(new THREE.Vector3(0, 0, 1), unitDir);
      ring.renderOrder = 8;
      this.dynamicGraphGroup.add(ring);

      // Selected node radial projection tether straight down to Earth S2 surface (R_earth = 50)
      if (isSel) {
        const nadirPos = unitDir.clone().multiplyScalar(EARTH_RADIUS * 1.006);
        const tetherGeo = new THREE.BufferGeometry().setFromPoints([worldPos, nadirPos]);
        const tether = new THREE.Line(
          tetherGeo,
          new THREE.LineBasicMaterial({
            color: 0xffffff,
            transparent: true,
            opacity: 0.45,
          }),
        );
        tether.renderOrder = 5;
        this.dynamicGraphGroup.add(tether);

        const nadirRing = new THREE.LineLoop(
          buildRingLoop(1.9, 24),
          new THREE.LineBasicMaterial({ color: 0xffffff, transparent: true, opacity: 0.85 }),
        );
        nadirRing.position.copy(nadirPos);
        nadirRing.quaternion.setFromUnitVectors(new THREE.Vector3(0, 0, 1), unitDir);
        nadirRing.renderOrder = 6;
        this.dynamicGraphGroup.add(nadirRing);
      }

      const labelEl = document.createElement("button");
      labelEl.type = "button";
      labelEl.className =
        "node-lbl" +
        (isSel ? " sel" : "") +
        (canWrite ? " rw" : canRead ? " ro" : " locked");
      labelEl.textContent = `#${node.id} ${node.slug}`;
      labelEl.onclick = (ev) => {
        ev.stopPropagation();
        this.selectNode(node.id);
      };
      this.labelLayer.appendChild(labelEl);

      const handle: ProjectedNodeHandle = {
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

    // 2. Highlight H3 res-1 cells on the outer S2 Graph Shell occupied by accessible/selected nodes
    const uniqueWrite = [...new Set(writeCells)].filter((c) => c !== selectedCell);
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
            opacity: 0.09,
            side: THREE.DoubleSide,
            depthWrite: false,
          }),
        ),
        new THREE.LineSegments(
          m.outlines,
          new THREE.LineBasicMaterial({
            color: 0xe4e4e7,
            transparent: true,
            opacity: 0.55,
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
            opacity: 0.45,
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
            opacity: 0.22,
            side: THREE.DoubleSide,
            depthWrite: false,
          }),
        ),
        new THREE.LineSegments(
          m.outlines,
          new THREE.LineBasicMaterial({
            color: 0xffffff,
            transparent: true,
            opacity: 0.95,
          }),
        ),
      );
    }

    // 3. Great-circle geodesic DAG edges strictly along the S2 Graph Shell (R_graph = 74.15)
    for (const h of this.nodeHandles) {
      if (h.node.parentId == null) continue;
      const par = byId.get(h.node.parentId);
      if (!par) continue;
      const accessible = h.acl.perm !== "none";
      const touchesSel = h.node.id === this.selectedId || par.node.id === this.selectedId;
      const pts = buildGeodesicArcPoints(par.unitDir, h.unitDir, GRAPH_SHELL_RADIUS + 0.15, 28);
      const arcGeo = new THREE.BufferGeometry().setFromPoints(pts);
      const arc = new THREE.Line(
        arcGeo,
        new THREE.LineBasicMaterial({
          color: touchesSel ? 0xffffff : accessible ? 0xd4d4d8 : 0x52525b,
          transparent: true,
          opacity: touchesSel ? 0.95 : accessible ? 0.56 : 0.28,
        }),
      );
      arc.renderOrder = 6;
      this.dynamicGraphGroup.add(arc);
    }
  }

  private selectNode(nodeId: number): void {
    this.selectedId = nodeId;
    this.rebuildGraphOnShell(true);
    this.renderInspector();
  }

  private pickNodeAt(clientX: number, clientY: number): void {
    const rect = this.renderer.domElement.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return;

    // 1. Direct Three.js raycast on S2 node spheres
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

    // 2. Generous screen-space proximity fallback (great for touch screens)
    const hitR = window.innerWidth <= 900 ? 28 : 18;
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

  private renderInspector(): void {
    if (!this.state) return;
    const n = this.state.nodes.find((x) => x.id === this.selectedId) || this.state.nodes[0];
    if (!n) return;
    this.selectedId = n.id;
    const acl = computeAccess(this.state, this.inspectedPrincipalId, n.id);
    this.nodeAclPill.textContent =
      acl.perm === "none"
        ? "LOCKED"
        : acl.perm.toUpperCase() + (acl.from !== n.id ? ` <- #${acl.from}` : "");
    this.nodeAclPill.className = "pill " + (acl.perm === "none" ? "err" : "on");
    const kids = this.state.nodes.filter((x) => x.parentId === n.id);
    const handle = this.nodeHandles.find((h) => h.node.id === n.id);
    const shellCell = handle ? handle.h3Cell : "";

    this.nodeDetail.innerHTML =
      `<div style="font-weight:700;font-size:12.5px;margin-bottom:4px">#${n.id} · ${escHtml(n.title)}</div>` +
      `<div style="color:var(--muted);font-size:11px;margin-bottom:7px">${escHtml(n.summary)}</div>` +
      `<div class="kv"><b>KIND</b><span>${escHtml(n.kind)} · ${escHtml(n.status)}</span></div>` +
      `<div class="kv"><b>S2 SHELL</b><span>R = 9,429 km (1.48 R⊕) · H3 ${escHtml(shellCell)}</span></div>` +
      `<div class="kv"><b>PARENT</b><span>${n.parentId ? `#${n.parentId}` : "ROOT"} · ${kids.length} children</span></div>` +
      `<div class="kv"><b>IROH DOC</b><span>${escHtml(n.irohNamespace)}</span></div>` +
      `<div class="kv"><b>GOSSIP</b><span>${escHtml(n.gossipTopic)}</span></div>` +
      (n.codeRef ? `<div class="kv"><b>CODE</b><span>${escHtml(n.codeRef)}</span></div>` : "") +
      (n.mcpUrl ? `<div class="kv"><b>MCP</b><span><a href="${escHtml(n.mcpUrl)}" target="_blank">${escHtml(n.mcpUrl)}</a></span></div>` : "") +
      `<div class="kv"><b>BLOBS</b><span>${n.blobs ? n.blobs.length : 0} attached</span></div>` +
      `<div class="kv"><b>UPDATED</b><span>${escHtml(n.updatedBy)}</span></div>`;
  }

  private renderEvents(): void {
    if (!this.state) return;
    const list = (this.state.events || []).slice(-25).reverse();
    this.eventsEl.innerHTML = list
      .map(
        (e, i) =>
          `<div class="ev ${e.action === "acl_denied" ? "err" : i === 0 ? "fresh" : ""}">` +
          `<div><b style="color:#fff">#${e.nodeId} ${escHtml(e.action)}</b> · ${escHtml(e.actor)}</div>` +
          `<div>${escHtml(e.detail)}</div>` +
          `<div style="color:var(--dim)">${escHtml((e.ts || "").slice(11, 19))}Z</div>` +
          `</div>`,
      )
      .join("");
  }

  private resize(): void {
    const w = Math.max(1, window.innerWidth);
    const h = Math.max(1, window.innerHeight);
    this.renderer.setSize(w, h, false);
    this.camera.aspect = w / h;

    // Frame the R3 cube + S2 Earth + S2 Graph Shell cleanly outside the inspector panel
    if (w <= 900) {
      // Mobile: 3/5 top viewport above 40dvh bottom sheet
      const offsetY = Math.round(h * 0.16);
      this.camera.setViewOffset(w, h, 0, offsetY, w, h);
    } else {
      // Desktop: centered left of the 332px right HUD panel
      const offsetX = Math.round(172);
      this.camera.setViewOffset(w, h, offsetX, 0, w, h);
    }
    this.camera.updateProjectionMatrix();
    this.limbMaterial.uniforms.uResolution.value.set(w, h);
  }

  private updateOverlays(): void {
    const w = window.innerWidth;
    const h = window.innerHeight;
    const tmp = new THREE.Vector3();
    const camPos = this.camera.position;

    // 1. Sync R3 axis tip labels (+X, +Y, +Z, -X, -Y, -Z)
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
      el.style.display = "block";
      el.style.transform = `translate3d(${sx.toFixed(1)}px, ${sy.toFixed(1)}px, 0) translate(-50%, -50%)`;
    }

    // 2. Sync S2 Graph Shell node labels
    const camDir = camPos.clone().normalize();
    for (const item of this.nodeHandles) {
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
      // Hide labels clipped under bottom sheet on mobile or right panel on desktop
      const clipped = w <= 900 ? sy > h * 0.59 || sy < 44 : sx > w - 348;
      if (clipped && !isSel) {
        item.labelEl.style.display = "none";
        continue;
      }
      item.labelEl.style.display = "block";
      item.labelEl.style.opacity = isSel ? "1" : facing > -0.15 ? "0.94" : "0.34";
      item.labelEl.style.transform = `translate3d(${(sx + 10).toFixed(1)}px, ${(sy - 8).toFixed(1)}px, 0)`;
    }

    // 3. Dynamic R3 Metric Scale Bar (computed from exact perspective projection at origin)
    if (this.scaleBarFill && this.scaleBarText) {
      const dist = camPos.length();
      const visibleWorldH = 2 * dist * Math.tan((this.camera.fov * DEG_TO_RAD) / 2);
      const unitsPerPx = visibleWorldH / Math.max(1, h);
      const kmPerPx = unitsPerPx * KM_PER_UNIT;
      const { km, px } = pickNiceScaleKm(kmPerPx);
      const rEarths = (km / EARTH_RADIUS_KM).toFixed(2);
      this.scaleBarFill.style.width = `${px.toFixed(0)}px`;
      this.scaleBarText.textContent = `${km.toLocaleString()} km (${rEarths} R⊕)`;
    }

    // 4. Live XYZ Orientation Triad (bottom-left) synced to camera basis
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
        ctx.fillText(ax.name, cx + ax.v.x * (arm + 9), cy - ax.v.y * (arm + 9));
      }
      ctx.fillStyle = "#ffffff";
      ctx.beginPath();
      ctx.arc(cx, cy, 2, 0, Math.PI * 2);
      ctx.fill();
    }
  }

  private animate(now: number): void {
    requestAnimationFrame((t) => this.animate(t));
    const dt = Math.min(0.05, Math.max(0.001, (now - this.lastFrameMs) / 1000));
    this.lastFrameMs = now;

    if (this.spinning && !this.userDragging) {
      this.worldGroup.rotation.y += dt * 0.12;
    }
    this.controls.update();
    this.renderer.render(this.scene, this.camera);
    this.updateOverlays();
  }
}

async function bootGraphApp(): Promise<void> {
  const landCells = await loadLandCells();
  new DialtoneGraphScene(landCells);
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", () => {
    void bootGraphApp();
  });
} else {
  void bootGraphApp();
}
