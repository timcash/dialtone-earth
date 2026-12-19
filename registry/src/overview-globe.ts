import { latLngToCell } from "h3-js";
import * as THREE from "three";
import { OrbitControls } from "three/examples/jsm/controls/OrbitControls.js";
import type { CameraTarget } from "./camera-policy";
import { buildBundledPingArcs } from "./edge-bundling";
import {
  GeospatialH3Overlay,
  type GlobeQueryLayers,
} from "./h3-geodata";
import { HexLayer } from "./hex-layer";
import { createHudOutlineMaterial } from "./hud-globe-materials";
import {
  NODE_DOT_RADIUS_RATIO,
  nodeLoadColor,
} from "./node-load";
import {
  buildH3WireframeGeometry,
  EARTH_RADIUS,
  getAllH3CellsAtRes,
  UnifiedR3S2GraphLayer,
} from "./r3s2-graph-layer";
import type { NetworkNode } from "./types";

const DEG_TO_RAD = Math.PI / 180;
const BASE_CAMERA_FOV = 34;
const DEFAULT_CAMERA_DISTANCE = EARTH_RADIUS * 7.6;
const TRANSITION_MS = 1_400;
const NODE_DOT_RADIUS = EARTH_RADIUS * NODE_DOT_RADIUS_RATIO;
const NODE_RING_RADIUS = EARTH_RADIUS * (0.12 / 2.8);

type LandPayload = {
  cells: string[];
};

type MarkerVisual = {
  networkSlug: string;
  nodeName: string;
  networkIndex: number;
  nodeIndex: number;
  mesh: THREE.Mesh<THREE.CircleGeometry, THREE.MeshBasicMaterial>;
  ring: THREE.LineLoop<THREE.BufferGeometry, THREE.LineBasicMaterial>;
  baseColor: THREE.Color;
  active: boolean;
};

type ArcVisual = {
  networkIndex: number;
  material: THREE.ShaderMaterial;
};

export type OverviewGlobeController = {
  dispose: () => void;
  setCameraTarget: (target: CameraTarget | null) => void;
  syncQueryLayers: (layers: GlobeQueryLayers) => void;
  resetNorthUp: () => void;
  setR3S2Layers: (opts: {
    showR3?: boolean;
    showShellS2?: boolean;
    showGraph?: boolean;
  }) => void;
};

export type OverviewGlobeOptions = {
  autoSpin?: boolean;
};

export async function mountOverviewGlobe(
  container: HTMLElement,
  initialLayers: GlobeQueryLayers,
  options: OverviewGlobeOptions = {},
): Promise<OverviewGlobeController> {
  const landCells = await loadLandCells();
  const globe = new OverviewGlobe(container, initialLayers, landCells, options);
  return {
    dispose: () => globe.dispose(),
    setCameraTarget: (target) => globe.setCameraTarget(target),
    syncQueryLayers: (layers) => globe.syncQueryLayers(layers),
    resetNorthUp: () => globe.resetNorthUp(),
    setR3S2Layers: (opts) => globe.setR3S2Layers(opts),
  };
}

async function loadLandCells(): Promise<string[]> {
  try {
    const response = await fetch("/land.h3.json", {
      signal: AbortSignal.timeout(10_000),
    });
    if (response.ok) {
      const payload = (await response.json()) as LandPayload | string[];
      const cells = Array.isArray(payload) ? payload : payload.cells;
      if (Array.isArray(cells) && cells.length > 0) return cells;
    }
  } catch {
    // Fall through to a coarse H3 shell.
  }

  const cells = new Set<string>();
  for (let lat = -80; lat <= 80; lat += 10) {
    for (let lng = -180; lng < 180; lng += 10) {
      cells.add(latLngToCell(lat, lng, 3));
    }
  }
  return [...cells];
}

class OverviewGlobe {
  private readonly scene = new THREE.Scene();
  private readonly camera = new THREE.PerspectiveCamera(BASE_CAMERA_FOV, 1, 0.5, 2200);
  private readonly renderer = new THREE.WebGLRenderer({
    antialias: true,
    alpha: true,
    powerPreference: "high-performance",
  });
  private readonly controls: OrbitControls;
  private readonly globe = new THREE.Group();
  private readonly dynamicLayerGroup = new THREE.Group();
  private readonly hexLayer: HexLayer;
  private readonly r3s2Layer: UnifiedR3S2GraphLayer;
  private geoOverlay: GeospatialH3Overlay | null = null;
  private readonly markers: MarkerVisual[] = [];
  private readonly arcs: ArcVisual[] = [];
  private readonly targetReticle: THREE.LineLoop<
    THREE.BufferGeometry,
    THREE.LineBasicMaterial
  >;
  private readonly resizeObserver: ResizeObserver;
  private limbMaterial!: THREE.ShaderMaterial;
  private readonly reducedMotion = window.matchMedia(
    "(prefers-reduced-motion: reduce)",
  ).matches;

  private readonly compassButton: HTMLButtonElement;
  private readonly compassDialEl: SVGElement;
  private readonly compassLabelEl: HTMLSpanElement;
  private lastCompassDeg = Number.NaN;

  private frameId = 0;
  private userDragging = false;
  private transitioning = false;
  private transitionStart = 0;
  private fromCameraDir = new THREE.Vector3(0, 0, 1);
  private targetCameraDir = new THREE.Vector3(0, 0, 1);
  private fromDistance = DEFAULT_CAMERA_DISTANCE;
  private targetDistance = DEFAULT_CAMERA_DISTANCE;
  private fromRotation = new THREE.Quaternion();
  private targetRotation = new THREE.Quaternion();
  private lastTargetKey = "";
  private lastTarget: CameraTarget | null = null;
  private lastLayerSignature = "";
  private networkSlugs: string[] = [];
  private readonly autoSpin: boolean;
  private lastFrameMs = 0;

  constructor(
    private readonly container: HTMLElement,
    initialLayers: GlobeQueryLayers,
    landCells: string[],
    options: OverviewGlobeOptions = {},
  ) {
    this.autoSpin = Boolean(options.autoSpin);
    this.renderer.setClearColor(0x000000, 0);
    this.renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
    this.renderer.outputColorSpace = THREE.SRGBColorSpace;
    this.renderer.domElement.setAttribute(
      "aria-label",
      "Interactive R3 Cube, S2 H3 Earth Globe, and Dialtone Graph Shell",
    );
    if (getComputedStyle(container).position === "static") {
      container.style.position = "relative";
    }
    container.appendChild(this.renderer.domElement);

    const compass = createCompassOverlay(() => this.resetNorthUp());
    this.compassButton = compass.button;
    this.compassDialEl = compass.dial;
    this.compassLabelEl = compass.label;
    container.appendChild(this.compassButton);

    this.camera.up.set(0, 1, 0);
    this.controls = new OrbitControls(this.camera, this.renderer.domElement);
    this.controls.enableDamping = true;
    this.controls.dampingFactor = 0.055;
    this.controls.enablePan = false;
    this.controls.minDistance = 128;
    this.controls.maxDistance = 640;
    // Clamp polar angle to ±78° so panning stays strictly North-Up without polar flip
    this.controls.minPolarAngle = 12 * DEG_TO_RAD;
    this.controls.maxPolarAngle = (180 - 12) * DEG_TO_RAD;
    this.controls.rotateSpeed = 0.42;
    this.controls.zoomSpeed = 0.68;
    this.controls.addEventListener("start", this.handleControlStart);
    this.controls.addEventListener("end", this.handleControlEnd);

    this.scene.add(this.globe);
    this.addEarth();
    this.hexLayer = new HexLayer(landCells, EARTH_RADIUS);
    this.globe.add(this.hexLayer.group);
    this.globe.add(this.dynamicLayerGroup);

    // Unified R3 cube + concentric S2 graph shell + live Dialtone Graph system
    this.r3s2Layer = new UnifiedR3S2GraphLayer(
      container,
      this.renderer.domElement,
      this.scene,
      this.globe,
      this.camera,
      { showHud: !this.autoSpin },
    );

    // Reticle ring highlighting any custom geolocation returned by the TS camera policy
    this.targetReticle = new THREE.LineLoop(
      new THREE.BufferGeometry().setFromPoints(
        circlePoints(NODE_RING_RADIUS * 1.35, 36),
      ),
      new THREE.LineBasicMaterial({
        color: 0x36d66b,
        transparent: true,
        opacity: 0.85,
      }),
    );
    this.targetReticle.visible = false;
    this.targetReticle.renderOrder = 7;
    this.globe.add(this.targetReticle);

    this.syncQueryLayers(initialLayers);

    // Keep Earth's polar axis strictly aligned with world +Y (North-Up)
    const camAz = 34 * DEG_TO_RAD;
    if (this.autoSpin) {
      this.globe.rotation.set(0, -1.65, 0);
      const dist = DEFAULT_CAMERA_DISTANCE * 0.96;
      const latRad = 20 * DEG_TO_RAD;
      this.camera.position.set(
        Math.cos(latRad) * Math.sin(camAz) * dist,
        Math.sin(latRad) * dist,
        Math.cos(latRad) * Math.cos(camAz) * dist,
      );
    } else {
      this.globe.rotation.set(0, -1.65, 0);
      const latRad = 20 * DEG_TO_RAD;
      this.camera.position.set(
        Math.cos(latRad) * Math.sin(camAz) * DEFAULT_CAMERA_DISTANCE,
        Math.sin(latRad) * DEFAULT_CAMERA_DISTANCE,
        Math.cos(latRad) * Math.cos(camAz) * DEFAULT_CAMERA_DISTANCE,
      );
    }
    this.camera.up.set(0, 1, 0);
    this.camera.lookAt(0, 0, 0);
    this.controls.target.set(0, 0, 0);
    this.controls.update();

    this.resizeObserver = new ResizeObserver(() => this.resize());
    this.resizeObserver.observe(container);
    this.resize();
    this.animate();
  }

  setR3S2Layers(opts: {
    showR3?: boolean;
    showShellS2?: boolean;
    showGraph?: boolean;
  }): void {
    this.r3s2Layer.setLayerVisibility(opts);
  }

  /**
   * Rebuilds data-driven globe overlays (node markers, exact query-driven H3
   * tiles, and real measured RTT ping arcs) strictly when the active Query Set
   * or underlying network telemetry changes. Preserves WebGL context & camera.
   */
  syncQueryLayers(layers: GlobeQueryLayers): void {
    if (layers.signature === this.lastLayerSignature) return;
    this.lastLayerSignature = layers.signature;

    this.clearDynamicLayers();

    const slugSet: string[] = [];
    for (const marker of layers.markers) {
      if (!slugSet.includes(marker.networkSlug)) {
        slugSet.push(marker.networkSlug);
      }
      this.addNode(
        marker.node,
        marker.networkSlug,
        marker.networkIndex,
        marker.nodeIndex,
      );
    }
    this.networkSlugs = slugSet;

    if (layers.h3Cells.length > 0) {
      this.geoOverlay = new GeospatialH3Overlay(layers.h3Cells, EARTH_RADIUS);
      this.dynamicLayerGroup.add(this.geoOverlay.group);
    }

    if (layers.arcNodes.length >= 2) {
      this.addBundledPingArcs(layers);
    }

    this.renderer.domElement.dataset.h3CellCount = String(layers.h3Cells.length);
    this.renderer.domElement.dataset.arcCount = String(this.arcs.length);
    this.renderer.domElement.dataset.activeLayers =
      layers.activeLayers.join(",") || "none";

    this.applyTargetHighlight(this.lastTarget);
  }

  /**
   * Direct policy-driven geolocation camera target: smoothly slerps the globe
   * to center (target.lat, target.lng) and highlights the target node/network.
   */
  setCameraTarget(target: CameraTarget | null): void {
    this.lastTarget = target;
    if (!target) {
      this.targetReticle.visible = false;
      this.applyTargetHighlight(null);
      this.renderer.domElement.dataset.cameraTarget = "free";
      return;
    }

    const key = `${target.lat.toFixed(2)},${target.lng.toFixed(2)},${target.node ?? ""},${target.network ?? ""}`;
    this.renderer.domElement.dataset.cameraTarget = target.node
      ? `${target.node} (${target.lat.toFixed(2)},${target.lng.toFixed(2)})`
      : `${target.lat.toFixed(2)},${target.lng.toFixed(2)}`;

    const direction = latLngToVector(target.lat, target.lng, 1);
    this.targetReticle.position.copy(
      direction.clone().multiplyScalar(EARTH_RADIUS * 1.015),
    );
    this.targetReticle.quaternion.setFromUnitVectors(
      new THREE.Vector3(0, 0, 1),
      direction,
    );
    this.targetReticle.visible = true;

    this.applyTargetHighlight(target);

    if (key === this.lastTargetKey || this.userDragging) {
      return;
    }
    this.lastTargetKey = key;

    // Keep globe strictly upright around +Y (North-Up) and orbit camera to face target
    const uprightRot = extractUprightYawQuaternion(this.globe.quaternion);
    const worldDir = direction.clone().applyQuaternion(uprightRot).normalize();
    const desiredCamDir = clampNorthUpDirection(worldDir, 78);
    const desiredDist =
      typeof target.distance === "number"
        ? THREE.MathUtils.clamp(target.distance, 128, 600)
        : DEFAULT_CAMERA_DISTANCE;

    if (this.reducedMotion) {
      this.globe.quaternion.copy(uprightRot);
      this.camera.up.set(0, 1, 0);
      this.camera.position.copy(desiredCamDir).multiplyScalar(desiredDist);
      this.camera.lookAt(0, 0, 0);
      this.controls.update();
      this.transitioning = false;
      return;
    }

    this.fromCameraDir.copy(this.camera.position).normalize();
    this.targetCameraDir.copy(desiredCamDir);
    this.fromDistance = this.camera.position.length();
    this.targetDistance = desiredDist;
    this.fromRotation.copy(this.globe.quaternion);
    this.targetRotation.copy(uprightRot);
    this.transitionStart = performance.now();
    this.transitioning = true;
  }

  /**
   * Smoothly returns the globe and camera to strict North-Up orientation
   * (clears any polar tilt/roll, and gently levels extreme polar pitch).
   */
  resetNorthUp(): void {
    const uprightRot = extractUprightYawQuaternion(this.globe.quaternion);
    const curDir = this.camera.position.clone().normalize();
    const curDist = THREE.MathUtils.clamp(this.camera.position.length(), 128, 640);
    const horiz = new THREE.Vector3(curDir.x, 0, curDir.z);
    if (horiz.lengthSq() < 1e-4) {
      horiz.set(0, 0, 1);
    } else {
      horiz.normalize();
    }
    const northLatRad = 20 * DEG_TO_RAD;
    const desiredDir = new THREE.Vector3(
      horiz.x * Math.cos(northLatRad),
      Math.sin(northLatRad),
      horiz.z * Math.cos(northLatRad),
    ).normalize();

    if (this.reducedMotion) {
      this.globe.quaternion.copy(uprightRot);
      this.camera.up.set(0, 1, 0);
      this.camera.position.copy(desiredDir).multiplyScalar(curDist);
      this.camera.lookAt(0, 0, 0);
      this.controls.update();
      this.transitioning = false;
      return;
    }

    this.fromCameraDir.copy(curDir);
    this.targetCameraDir.copy(desiredDir);
    this.fromDistance = curDist;
    this.targetDistance = curDist;
    this.fromRotation.copy(this.globe.quaternion);
    this.targetRotation.copy(uprightRot);
    this.transitionStart = performance.now();
    this.transitioning = true;
  }

  dispose(): void {
    cancelAnimationFrame(this.frameId);
    this.resizeObserver.disconnect();
    this.controls.removeEventListener("start", this.handleControlStart);
    this.controls.removeEventListener("end", this.handleControlEnd);
    this.controls.dispose();
    this.r3s2Layer.dispose();
    this.clearDynamicLayers();
    this.hexLayer.dispose();
    this.scene.traverse((object) => {
      if (
        !(
          object instanceof THREE.Mesh ||
          object instanceof THREE.Points ||
          object instanceof THREE.Line
        )
      ) {
        return;
      }
      object.geometry.dispose();
      const materials = Array.isArray(object.material)
        ? object.material
        : [object.material];
      materials.forEach((material) => material.dispose());
    });
    this.renderer.dispose();
    this.renderer.domElement.remove();
    this.compassButton.remove();
  }

  private clearDynamicLayers(): void {
    if (this.geoOverlay) {
      this.geoOverlay.dispose();
      this.geoOverlay = null;
    }
    this.dynamicLayerGroup.traverse((object) => {
      if (
        !(
          object instanceof THREE.Mesh ||
          object instanceof THREE.Points ||
          object instanceof THREE.Line
        )
      ) {
        return;
      }
      object.geometry.dispose();
      const materials = Array.isArray(object.material)
        ? object.material
        : [object.material];
      materials.forEach((material) => material.dispose());
    });
    this.dynamicLayerGroup.clear();
    this.markers.length = 0;
    this.arcs.length = 0;
  }

  private applyTargetHighlight(target: CameraTarget | null): void {
    if (!target) {
      this.markers.forEach((m) => {
        m.active = false;
        m.ring.visible = false;
      });
      this.arcs.forEach((a) => {
        a.material.uniforms.uFocusGain.value = 0.85;
      });
      return;
    }

    const focusNetIdx = target.network
      ? this.networkSlugs.indexOf(target.network)
      : -1;

    this.markers.forEach((marker) => {
      const isMatch =
        Boolean(target.node) &&
        marker.nodeName === target.node &&
        (!target.network || marker.networkSlug === target.network);
      marker.active = isMatch;
      marker.ring.visible = isMatch;
      marker.mesh.material.color.copy(marker.baseColor);
    });

    this.arcs.forEach((arc) => {
      arc.material.uniforms.uFocusGain.value =
        focusNetIdx < 0 || arc.networkIndex === focusNetIdx ? 1.0 : 0.42;
    });
  }

  private addEarth(): void {
    const sphereGeometry = new THREE.SphereGeometry(
      EARTH_RADIUS * 0.996,
      64,
      48,
    );
    const earth = new THREE.Mesh(
      sphereGeometry,
      new THREE.MeshBasicMaterial({
        color: 0x06080c,
        polygonOffset: true,
        polygonOffsetFactor: 1,
        polygonOffsetUnits: 1,
      }),
    );
    earth.renderOrder = 0;
    this.globe.add(earth);

    this.limbMaterial = createHudOutlineMaterial(1.6);
    const limb = new THREE.Mesh(new THREE.SphereGeometry(EARTH_RADIUS, 48, 36), this.limbMaterial);
    limb.scale.setScalar(1.003);
    this.globe.add(limb);

    const graticule = new THREE.LineSegments(
      createGraticuleGeometry(EARTH_RADIUS * 1.0005),
      new THREE.LineBasicMaterial({
        color: 0x27272a,
        transparent: true,
        opacity: 0.4,
      }),
    );
    this.globe.add(graticule);

    // Full-sphere H3 resolution-2 ocean partitioning on the inner S2 Earth sphere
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
    this.globe.add(oceanH3Lines);
  }

  private addBundledPingArcs(layers: GlobeQueryLayers): void {
    const bundled = buildBundledPingArcs(layers.arcNodes, EARTH_RADIUS, {
      segments: 44,
      beta: 0.74,
      forceIterations: 2,
      maxPairsPerNetwork: 34,
      onlyMeasuredLinks: layers.onlyMeasuredLinks,
      focusHostName: layers.focusHostName,
    });

    bundled.forEach((edge) => {
      const positions = new Float32Array(edge.points.length * 3);
      const progress = new Float32Array(edge.progress.length);
      for (let i = 0; i < edge.points.length; i += 1) {
        positions[i * 3] = edge.points[i][0];
        positions[i * 3 + 1] = edge.points[i][1];
        positions[i * 3 + 2] = edge.points[i][2];
        progress[i] = edge.progress[i];
      }
      const geometry = new THREE.BufferGeometry();
      geometry.setAttribute("position", new THREE.BufferAttribute(positions, 3));
      geometry.setAttribute("aProgress", new THREE.BufferAttribute(progress, 1));

      const colorHex =
        edge.rttMs < 50
          ? 0x4ef5b8
          : edge.rttMs < 120
            ? 0x56d4ff
            : 0xffc966;

      const material = createBundledPingArcMaterial(
        colorHex,
        edge.phase,
        edge.speed,
      );
      const line = new THREE.Line(geometry, material);
      line.renderOrder = 4;
      this.arcs.push({
        networkIndex: edge.networkIndex,
        material,
      });
      this.dynamicLayerGroup.add(line);
    });
  }

  private addNode(
    node: NetworkNode,
    networkSlug: string,
    networkIndex: number,
    nodeIndex: number,
  ): void {
    const color = nodeLoadColor(node.stats);
    const direction = latLngToVector(node.lat, node.lng, 1);
    const position = direction
      .clone()
      .multiplyScalar(EARTH_RADIUS * 1.012);
    const material = new THREE.MeshBasicMaterial({
      color,
      transparent: true,
      opacity: node.online ? 1 : 0.45,
      side: THREE.DoubleSide,
    });
    const mesh = new THREE.Mesh(
      new THREE.CircleGeometry(NODE_DOT_RADIUS, 20),
      material,
    );
    mesh.position.copy(position);
    mesh.quaternion.setFromUnitVectors(
      new THREE.Vector3(0, 0, 1),
      direction,
    );
    mesh.renderOrder = 5;

    const ringMaterial = new THREE.LineBasicMaterial({
      color: 0xffffff,
      transparent: true,
      opacity: 0.45,
    });
    const ring = new THREE.LineLoop(
      new THREE.BufferGeometry().setFromPoints(
        circlePoints(NODE_RING_RADIUS, 40),
      ),
      ringMaterial,
    );
    ring.position.copy(
      direction.clone().multiplyScalar(EARTH_RADIUS * 1.013),
    );
    ring.quaternion.setFromUnitVectors(
      new THREE.Vector3(0, 0, 1),
      direction,
    );
    ring.visible = false;
    ring.renderOrder = 6;

    this.markers.push({
      networkSlug,
      nodeName: node.name,
      networkIndex,
      nodeIndex,
      mesh,
      ring,
      baseColor: new THREE.Color(color),
      active: false,
    });
    this.dynamicLayerGroup.add(mesh, ring);
  }

  private updateCameraTransition(now: number): void {
    if (!this.transitioning || this.userDragging) return;
    const progress = Math.min(1, (now - this.transitionStart) / TRANSITION_MS);
    const eased = easeInOutCubic(progress);

    const cameraRot = new THREE.Quaternion().setFromUnitVectors(
      this.fromCameraDir,
      this.targetCameraDir,
    );
    const partial = new THREE.Quaternion().slerpQuaternions(
      new THREE.Quaternion(),
      cameraRot,
      eased,
    );
    const dir = clampNorthUpDirection(
      this.fromCameraDir.clone().applyQuaternion(partial).normalize(),
      78,
    );
    const dist = THREE.MathUtils.lerp(
      this.fromDistance,
      this.targetDistance,
      eased,
    );
    this.camera.up.set(0, 1, 0);
    this.camera.position.copy(dir).multiplyScalar(dist);
    this.camera.lookAt(0, 0, 0);
    this.globe.quaternion.slerpQuaternions(
      this.fromRotation,
      this.targetRotation,
      eased,
    );
    if (progress >= 1) {
      this.transitioning = false;
    }
  }

  private handleControlStart = (): void => {
    this.userDragging = true;
    this.transitioning = false;
  };

  private handleControlEnd = (): void => {
    this.userDragging = false;
  };

  private resize(): void {
    const width = Math.max(this.container.clientWidth, 1);
    const height = Math.max(this.container.clientHeight, 1);
    const aspect = width / height;
    this.camera.aspect = aspect;
    if (aspect < 1) {
      // Keep the full globe unclipped horizontally inside tall split panes.
      const halfRad = THREE.MathUtils.degToRad(BASE_CAMERA_FOV / 2);
      const fitFov =
        2 * THREE.MathUtils.radToDeg(Math.atan(Math.tan(halfRad) / aspect));
      this.camera.fov = Math.min(fitFov, 58);
    } else {
      this.camera.fov = BASE_CAMERA_FOV;
    }
    this.camera.updateProjectionMatrix();
    this.renderer.setSize(width, height, false);
    this.limbMaterial.uniforms.uResolution.value.set(width, height);
  }

  private updateNorthUpAndCompass(dtSec: number): void {
    // Slowly self-orient any residual globe polar tilt or camera roll back to North-Up (+Y)
    if (!this.userDragging && !this.transitioning && dtSec > 0) {
      const upright = extractUprightYawQuaternion(this.globe.quaternion);
      if (1 - Math.abs(this.globe.quaternion.dot(upright)) > 1e-6) {
        const t = 1 - Math.exp(-dtSec * 1.45);
        this.globe.quaternion.slerp(upright, t);
      }
      if (this.camera.up.distanceToSquared(WORLD_UP) > 1e-6) {
        const t = 1 - Math.exp(-dtSec * 1.6);
        this.camera.up.lerp(WORLD_UP, t).normalize();
      }
    }

    const northWorld = WORLD_UP.clone().applyQuaternion(this.globe.quaternion).normalize();
    const headingRad = computeNorthScreenHeadingRad(northWorld, this.camera);
    const headingDeg = (headingRad * 180) / Math.PI;
    if (Number.isNaN(this.lastCompassDeg) || Math.abs(headingDeg - this.lastCompassDeg) >= 0.35) {
      this.lastCompassDeg = headingDeg;
      const aligned = Math.abs(headingDeg) < 1.5;
      const normDeg = (((Math.round(headingDeg) % 360) + 360) % 360) % 360;
      this.compassDialEl.style.transform = `rotate(${headingDeg.toFixed(1)}deg)`;
      this.compassLabelEl.textContent = aligned ? "N-UP" : `N ${normDeg}°`;
      this.compassButton.dataset.northAligned = aligned ? "true" : "false";
      this.renderer.domElement.dataset.northHeadingDeg = String(normDeg);
    }
  }

  private animate = (): void => {
    this.frameId = requestAnimationFrame(this.animate);
    const now = performance.now();
    const dtSec = this.lastFrameMs > 0 ? Math.min((now - this.lastFrameMs) / 1000, 0.1) : 0;
    this.lastFrameMs = now;
    this.updateCameraTransition(now);
    if (this.autoSpin && !this.reducedMotion && !this.userDragging && !this.transitioning) {
      this.globe.rotation.y += dtSec * 0.085;
    }
    const timeSec = now / 1000;
    this.geoOverlay?.updatePulse(timeSec);
    if (!this.reducedMotion) {
      for (let i = 0; i < this.arcs.length; i += 1) {
        this.arcs[i].material.uniforms.uTime.value = timeSec;
      }
    }
    const pulse = 1.25 + Math.sin(now * 0.006) * 0.05;
    if (this.targetReticle.visible) {
      this.targetReticle.scale.setScalar(1 + Math.sin(now * 0.004) * 0.14);
    }
    this.markers.forEach((marker) => {
      marker.mesh.scale.setScalar(marker.active ? pulse : 1);
      const progress = this.reducedMotion
        ? 0.5
        : (now * 0.00055 + marker.nodeIndex * 0.33) % 1;
      marker.ring.scale.setScalar(0.75 + progress * 0.65);
      marker.ring.material.opacity = (1 - progress) * 0.8;
    });
    this.controls.update();
    this.updateNorthUpAndCompass(dtSec);
    this.renderer.render(this.scene, this.camera);
    this.r3s2Layer.updateOverlays();
  };
}

function createBundledPingArcMaterial(
  colorHex: number,
  phase: number,
  speed: number,
): THREE.ShaderMaterial {
  return new THREE.ShaderMaterial({
    transparent: true,
    depthWrite: false,
    blending: THREE.AdditiveBlending,
    uniforms: {
      uTime: { value: 0 },
      uPhase: { value: phase },
      uSpeed: { value: speed },
      uColor: { value: new THREE.Color(colorHex) },
      uFocusGain: { value: 1.0 },
    },
    vertexShader: /* glsl */ `
      attribute float aProgress;
      varying float vProgress;
      void main() {
        vProgress = aProgress;
        gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0);
      }
    `,
    fragmentShader: /* glsl */ `
      uniform float uTime;
      uniform float uPhase;
      uniform float uSpeed;
      uniform vec3 uColor;
      uniform float uFocusGain;
      varying float vProgress;

      void main() {
        float envelope = sin(clamp(vProgress, 0.0, 1.0) * 3.14159265);
        envelope = pow(max(envelope, 0.0), 0.7);

        float headFwd = fract(uTime * uSpeed + uPhase);
        float distFwd = mod(headFwd - vProgress + 1.0, 1.0);
        float pingFwd = exp(-distFwd * 8.0);

        float headBack = fract(uTime * uSpeed * 0.85 + uPhase + 0.5);
        float distBack = mod(vProgress - headBack + 1.0, 1.0);
        float pingBack = 0.55 * exp(-distBack * 10.5);

        float strand = 0.16 * envelope;
        float pulse = (pingFwd + pingBack) * envelope;
        float alpha = clamp((strand + pulse * 0.92) * uFocusGain, 0.0, 0.95);

        vec3 col = mix(uColor, vec3(1.0), clamp(pingFwd * 0.65, 0.0, 0.7));
        gl_FragColor = vec4(col, alpha);
      }
    `,
  });
}

function latLngToVector(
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

const WORLD_UP = new THREE.Vector3(0, 1, 0);

/**
 * Extracts the pure Y-axis (longitude) rotation component of a quaternion,
 * stripping any X/Z polar tilt so the Earth's North Pole stays aligned with +Y.
 */
export function extractUprightYawQuaternion(
  q: THREE.Quaternion,
): THREE.Quaternion {
  const euler = new THREE.Euler().setFromQuaternion(q, "YXZ");
  return new THREE.Quaternion().setFromAxisAngle(WORLD_UP, euler.y);
}

/**
 * Clamps a unit camera direction to `[-maxLatDeg, +maxLatDeg]` so orbiting
 * near the poles stays North-Up without flipping upside down.
 */
export function clampNorthUpDirection(
  dir: THREE.Vector3,
  maxLatDeg = 78,
): THREE.Vector3 {
  const unit = dir.clone();
  if (unit.lengthSq() < 1e-8) {
    return new THREE.Vector3(0, 0, 1);
  }
  unit.normalize();
  const maxY = Math.sin(maxLatDeg * DEG_TO_RAD);
  const clampedY = THREE.MathUtils.clamp(unit.y, -maxY, maxY);
  const horizLen = Math.hypot(unit.x, unit.z);
  const targetHoriz = Math.sqrt(Math.max(0, 1 - clampedY * clampedY));
  if (horizLen < 1e-5) {
    return new THREE.Vector3(0, clampedY, targetHoriz).normalize();
  }
  const scale = targetHoriz / horizLen;
  return new THREE.Vector3(unit.x * scale, clampedY, unit.z * scale).normalize();
}

/**
 * Computes clockwise screen-space angle (radians in [-pi, pi]) from screen-up
 * to Geographic North (0 = North-Up).
 */
export function computeNorthScreenHeadingRad(
  northWorld: THREE.Vector3,
  camera: THREE.Camera,
): number {
  camera.updateMatrixWorld();
  const camRight = new THREE.Vector3().setFromMatrixColumn(camera.matrixWorld, 0).normalize();
  const camUp = new THREE.Vector3().setFromMatrixColumn(camera.matrixWorld, 1).normalize();
  const nx = northWorld.dot(camRight);
  const ny = northWorld.dot(camUp);
  if (Math.hypot(nx, ny) < 1e-4) {
    return 0;
  }
  return Math.atan2(nx, ny);
}

function createCompassOverlay(onReset: () => void): {
  button: HTMLButtonElement;
  dial: SVGElement;
  label: HTMLSpanElement;
} {
  const button = document.createElement("button");
  button.type = "button";
  button.className = "globe-compass-btn";
  button.setAttribute("aria-label", "Compass, North Up. Click to orient North Up.");
  button.title = "Orient North Up";
  button.dataset.northAligned = "true";
  Object.assign(button.style, {
    position: "absolute",
    top: "12px",
    right: "12px",
    zIndex: "6",
    display: "flex",
    flexDirection: "column",
    alignItems: "center",
    gap: "3px",
    padding: "0",
    background: "transparent",
    border: "none",
    cursor: "pointer",
    userSelect: "none",
  });

  const svgNS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(svgNS, "svg");
  svg.setAttribute("viewBox", "0 0 48 48");
  svg.setAttribute("width", "48");
  svg.setAttribute("height", "48");
  Object.assign(svg.style, {
    display: "block",
    borderRadius: "9999px",
    background: "color-mix(in srgb, var(--bg, #111111) 82%, transparent)",
    border: "1.4px solid var(--border, rgba(255,255,255,0.22))",
    boxShadow: "0 2px 10px rgba(0,0,0,0.28)",
    backdropFilter: "blur(6px)",
  });

  const dial = document.createElementNS(svgNS, "g");
  dial.style.transformOrigin = "24px 24px";
  dial.style.transition = "transform 80ms linear";
  dial.innerHTML = [
    '<line x1="24" y1="3" x2="24" y2="8" stroke="#ff4d4d" stroke-width="2" stroke-linecap="round"/>',
    '<line x1="45" y1="24" x2="41" y2="24" stroke="currentColor" stroke-opacity="0.45" stroke-width="1.2"/>',
    '<line x1="24" y1="45" x2="24" y2="41" stroke="currentColor" stroke-opacity="0.45" stroke-width="1.2"/>',
    '<line x1="3" y1="24" x2="7" y2="24" stroke="currentColor" stroke-opacity="0.45" stroke-width="1.2"/>',
    '<polygon points="24,10 28.5,24 19.5,24" fill="#ff4d4d"/>',
    '<polygon points="24,38 28.5,24 19.5,24" fill="currentColor" fill-opacity="0.42"/>',
    '<circle cx="24" cy="24" r="2.2" fill="currentColor"/>',
    '<text x="24" y="13.5" text-anchor="middle" font-family="ui-monospace, monospace" font-size="7.5" font-weight="800" fill="#ff4d4d">N</text>',
  ].join("");
  svg.appendChild(dial);
  svg.style.color = "var(--fg, #f0f0f0)";

  const label = document.createElement("span");
  label.textContent = "N-UP";
  Object.assign(label.style, {
    fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace",
    fontSize: "9px",
    fontWeight: "700",
    letterSpacing: "0.06em",
    color: "var(--muted, #a8a8a8)",
    background: "color-mix(in srgb, var(--bg, #111111) 78%, transparent)",
    padding: "1px 5px",
    borderRadius: "4px",
    lineHeight: "1.3",
  });

  button.appendChild(svg);
  button.appendChild(label);
  button.addEventListener("click", (ev) => {
    ev.stopPropagation();
    onReset();
  });

  return { button, dial, label };
}

function createGraticuleGeometry(radius: number): THREE.BufferGeometry {
  const positions: number[] = [];
  for (let lat = -75; lat <= 75; lat += 15) {
    for (let lng = -180; lng < 180; lng += 4) {
      const a = latLngToVector(lat, lng, radius);
      const b = latLngToVector(lat, lng + 4, radius);
      positions.push(a.x, a.y, a.z, b.x, b.y, b.z);
    }
  }
  for (let lng = -180; lng < 180; lng += 15) {
    for (let lat = -75; lat < 75; lat += 4) {
      const a = latLngToVector(lat, lng, radius);
      const b = latLngToVector(Math.min(75, lat + 4), lng, radius);
      positions.push(a.x, a.y, a.z, b.x, b.y, b.z);
    }
  }
  const geometry = new THREE.BufferGeometry();
  geometry.setAttribute(
    "position",
    new THREE.Float32BufferAttribute(positions, 3),
  );
  return geometry;
}

function circlePoints(radius: number, segments: number): THREE.Vector3[] {
  const points: THREE.Vector3[] = [];
  for (let index = 0; index < segments; index += 1) {
    const angle = (index / segments) * Math.PI * 2;
    points.push(
      new THREE.Vector3(
        Math.cos(angle) * radius,
        Math.sin(angle) * radius,
        0,
      ),
    );
  }
  return points;
}

function easeInOutCubic(value: number): number {
  return value < 0.5
    ? 4 * value * value * value
    : 1 - Math.pow(-2 * value + 2, 3) / 2;
}
