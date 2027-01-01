import { useEffect, useRef, useState } from "react";
import * as THREE from "three";
import { OrbitControls } from "three/examples/jsm/controls/OrbitControls.js";
import { RoomEnvironment } from "three/examples/jsm/environments/RoomEnvironment.js";
import { Maximize2, Minimize2, Pause, Play, RotateCcw, SlidersHorizontal } from "lucide-react";

export interface NeuralNodeInfo {
  id: string;
  labelAr: string;
  labelEn: string;
  role: string;
  statusText: string;
  targetSection: "network" | "code" | "knowledge" | "local" | "command";
}

export const NEURAL_NODES: NeuralNodeInfo[] = [
  {
    id: "scope",
    labelAr: "فاحص النطاق",
    labelEn: "SCOPE YAML",
    role: "بوابة الحماية المستقلة خارج تحكم النموذج اللغوي.",
    statusText: "IMPLEMENTED · Fail-Closed",
    targetSection: "network",
  },
  {
    id: "nmap",
    labelAr: "ذكاء الشبكة",
    labelEn: "NETWORK",
    role: "محلل Nmap XML والنص العادي مع تصنيف المخاطر.",
    statusText: "INTEGRATED",
    targetSection: "network",
  },
  {
    id: "artex",
    labelAr: "قلب ARTEX",
    labelEn: "ARTEX GRAPH",
    role: "خريطة الأصول والاستكشاف المزدوجة وبوابات الموافقة.",
    statusText: "INTEGRATED",
    targetSection: "network",
  },
  {
    id: "code",
    labelAr: "مراجع الكود",
    labelEn: "CODE INTEL",
    role: "مراجعة أمنية لـ 13 لغة مع ربط الأسطر وإخفاء الأسرار.",
    statusText: "IMPLEMENTED",
    targetSection: "code",
  },
  {
    id: "threat",
    labelAr: "مركز التهديدات",
    labelEn: "THREAT LAB",
    role: "استخراج IOCs وربط MITRE ATT&CK وتقييم الثقة.",
    statusText: "IMPLEMENTED",
    targetSection: "code",
  },
  {
    id: "forensics",
    labelAr: "الجنائيات والحيازة",
    labelEn: "FORENSICS",
    role: "خط زمني للسجلات وبصمة SHA-256 حقيقية داخل المتصفح.",
    statusText: "IMPLEMENTED",
    targetSection: "code",
  },
  {
    id: "local",
    labelAr: "النواة المحلية V4",
    labelEn: "V4 DEEP",
    role: "حزمة Ollama لـ conquer-v4-deep.Q4_K_M.gguf.",
    statusText: "VERIFIED SHA-256",
    targetSection: "local",
  },
];

interface NeuralCore3DProps {
  onNavigateSection: (section: NeuralNodeInfo["targetSection"]) => void;
  stats: {
    assets: number;
    nmapHosts: number;
    codeReviews: number;
    custodyItems: number;
    auditEntries: number;
  };
}

export function NeuralCore3D({ onNavigateSection, stats }: NeuralCore3DProps) {
  const mountRef = useRef<HTMLDivElement | null>(null);
  const pausedRef = useRef(false);
  const speedRef = useRef(1);
  const onSelectRef = useRef<(node: NeuralNodeInfo) => void>(() => {});
  const resetCamRef = useRef<() => void>(() => {});

  const [paused, setPaused] = useState(false);
  const [speed, setSpeed] = useState(1);
  const [dockOpen, setDockOpen] = useState(false);
  const [zenMode, setZenMode] = useState(false);
  const [selectedNode, setSelectedNode] = useState<NeuralNodeInfo>(NEURAL_NODES[0]);

  useEffect(() => {
    pausedRef.current = paused;
  }, [paused]);

  useEffect(() => {
    speedRef.current = speed;
  }, [speed]);

  useEffect(() => {
    onSelectRef.current = (node) => setSelectedNode(node);
  }, []);

  useEffect(() => {
    const container = mountRef.current;
    if (!container) return;

    const width = Math.max(container.clientWidth, 320);
    const height = Math.max(container.clientHeight, 360);

    // Detect software WebGL renderer to keep frame pacing responsive
    let isSoftwareGl = false;
    try {
      const probeCanvas = document.createElement("canvas");
      const probeGl =
        probeCanvas.getContext("webgl2") || probeCanvas.getContext("webgl");
      if (probeGl) {
        const dbg = probeGl.getExtension("WEBGL_debug_renderer_info");
        if (dbg) {
          const rendererStr = String(
            probeGl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) ?? ""
          );
          isSoftwareGl =
            /SwiftShader|llvmpipe|softpipe|Software|Basic Render/i.test(
              rendererStr
            );
        }
      }
    } catch {
      isSoftwareGl = false;
    }

    const scene = new THREE.Scene();
    scene.background = new THREE.Color("#050608");
    scene.fog = new THREE.FogExp2("#050608", 0.048);

    const camera = new THREE.PerspectiveCamera(44, width / height, 0.1, 100);
    camera.position.set(0, 2.2, 8.6);

    const renderer = new THREE.WebGLRenderer({
      antialias: !isSoftwareGl,
      powerPreference: "high-performance",
      alpha: false,
    });
    renderer.setPixelRatio(
      isSoftwareGl ? 1 : Math.min(window.devicePixelRatio || 1, 2)
    );
    renderer.setSize(width, height);
    renderer.outputColorSpace = THREE.SRGBColorSpace;
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.15;
    container.appendChild(renderer.domElement);

    // PBR Environment for realistic brushed dark-titanium and glass reflections
    const pmrem = new THREE.PMREMGenerator(renderer);
    const envTarget = pmrem.fromScene(new RoomEnvironment(), 0.04);
    scene.environment = envTarget.texture;

    const controls = new OrbitControls(camera, renderer.domElement);
    controls.enableDamping = true;
    controls.dampingFactor = 0.06;
    controls.minDistance = 4.6;
    controls.maxDistance = 15;
    controls.enablePan = false;
    controls.target.set(0, 0, 0);

    resetCamRef.current = () => {
      camera.position.set(0, 2.2, 8.6);
      controls.target.set(0, 0, 0);
      controls.update();
    };

    // Lighting rig: warm crimson key, cool steel rim, soft hemisphere fill
    const hemi = new THREE.HemisphereLight("#283044", "#0a0405", 0.55);
    scene.add(hemi);

    const keyLight = new THREE.DirectionalLight("#ff4d4d", 2.4);
    keyLight.position.set(5, 6, 5);
    scene.add(keyLight);

    const rimLight = new THREE.DirectionalLight("#94a3b8", 1.3);
    rimLight.position.set(-6, -2, -5);
    scene.add(rimLight);

    const coreLight = new THREE.PointLight("#dc2626", 8, 12, 2);
    coreLight.position.set(0, 0, 0);
    scene.add(coreLight);

    // Disposable resource registry
    const disposables: Array<{ dispose: () => void }> = [];
    const track = <T extends { dispose: () => void }>(res: T): T => {
      disposables.push(res);
      return res;
    };

    // Composite Hero Group
    const coreGroup = new THREE.Group();
    scene.add(coreGroup);

    // 1. Inner faceted crimson intelligence core
    const innerGeo = track(new THREE.IcosahedronGeometry(1.05, 1));
    const innerMat = track(
      new THREE.MeshStandardMaterial({
        color: "#7f1d1d",
        emissive: "#dc2626",
        emissiveIntensity: 1.45,
        metalness: 0.72,
        roughness: 0.22,
        flatShading: true,
      })
    );
    const innerCore = new THREE.Mesh(innerGeo, innerMat);
    coreGroup.add(innerCore);

    // 2. Crisp wire lattice cage around core
    const cageGeo = track(new THREE.IcosahedronGeometry(1.32, 1));
    const cageEdges = track(new THREE.EdgesGeometry(cageGeo));
    const cageMat = track(
      new THREE.LineBasicMaterial({
        color: "#ef4444",
        transparent: true,
        opacity: 0.7,
      })
    );
    const cageLines = new THREE.LineSegments(cageEdges, cageMat);
    coreGroup.add(cageLines);

    // 3. Outer smoked crystal shell
    const shellGeo = track(new THREE.OctahedronGeometry(1.58, 2));
    const shellMat = track(
      new THREE.MeshPhysicalMaterial({
        color: "#1a0a0c",
        metalness: 0.15,
        roughness: 0.08,
        transmission: 0.65,
        transparent: true,
        opacity: 0.36,
        ior: 1.45,
      })
    );
    const shellMesh = new THREE.Mesh(shellGeo, shellMat);
    coreGroup.add(shellMesh);

    // 4. Three brushed dark-titanium gimbal rings
    const ringMat = track(
      new THREE.MeshStandardMaterial({
        color: "#272e3b",
        metalness: 0.88,
        roughness: 0.28,
      })
    );
    const accentTrimMat = track(
      new THREE.MeshStandardMaterial({
        color: "#dc2626",
        emissive: "#991b1b",
        emissiveIntensity: 0.9,
        metalness: 0.7,
        roughness: 0.3,
      })
    );

    const ring1 = new THREE.Group();
    const r1Mesh = new THREE.Mesh(track(new THREE.TorusGeometry(2.3, 0.055, 16, 80)), ringMat);
    const r1Trim = new THREE.Mesh(track(new THREE.TorusGeometry(2.38, 0.014, 8, 80)), accentTrimMat);
    ring1.add(r1Mesh, r1Trim);
    ring1.rotation.set(Math.PI / 2.6, 0.2, 0);
    coreGroup.add(ring1);

    const ring2 = new THREE.Group();
    const r2Mesh = new THREE.Mesh(track(new THREE.TorusGeometry(2.75, 0.045, 16, 90)), ringMat);
    ring2.add(r2Mesh);
    ring2.rotation.set(-0.55, Math.PI / 3, 0.3);
    coreGroup.add(ring2);

    const ring3 = new THREE.Group();
    const r3Mesh = new THREE.Mesh(track(new THREE.TorusGeometry(3.25, 0.025, 12, 96)), ringMat);
    ring3.add(r3Mesh);
    ring3.rotation.set(Math.PI / 2, 0, 0);
    coreGroup.add(ring3);

    // 5. Orbiting Engine Nodes + Filament Links
    const nodeGroup = new THREE.Group();
    coreGroup.add(nodeGroup);

    const nodeGeo = track(new THREE.OctahedronGeometry(0.22, 0));
    const nodeCollarGeo = track(new THREE.TorusGeometry(0.32, 0.022, 8, 24));
    const activeNodeMat = track(
      new THREE.MeshStandardMaterial({
        color: "#ef4444",
        emissive: "#dc2626",
        emissiveIntensity: 1.6,
        metalness: 0.5,
        roughness: 0.2,
      })
    );
    const baseNodeMat = track(
      new THREE.MeshStandardMaterial({
        color: "#94a3b8",
        emissive: "#7f1d1d",
        emissiveIntensity: 0.65,
        metalness: 0.8,
        roughness: 0.25,
      })
    );

    const clickableMeshes: THREE.Mesh[] = [];
    const nodePivots: THREE.Vector3[] = [];
    const lineMat = track(
      new THREE.LineBasicMaterial({
        color: "#dc2626",
        transparent: true,
        opacity: 0.42,
      })
    );

    const radius = 3.55;
    NEURAL_NODES.forEach((info, i) => {
      const angle = (i / NEURAL_NODES.length) * Math.PI * 2;
      const y = Math.sin(angle * 2) * 0.95;
      const pos = new THREE.Vector3(Math.cos(angle) * radius, y, Math.sin(angle) * radius);
      nodePivots.push(pos);

      const nMesh = new THREE.Mesh(
        nodeGeo,
        i === 0 ? activeNodeMat : baseNodeMat
      );
      nMesh.position.copy(pos);
      nMesh.userData = { nodeInfo: info, index: i };
      nodeGroup.add(nMesh);
      clickableMeshes.push(nMesh);

      const collar = new THREE.Mesh(nodeCollarGeo, ringMat);
      collar.position.copy(pos);
      collar.lookAt(0, 0, 0);
      nodeGroup.add(collar);

      // Filament to core
      const lineGeo = track(
        new THREE.BufferGeometry().setFromPoints([new THREE.Vector3(0, 0, 0), pos])
      );
      nodeGroup.add(new THREE.Line(lineGeo, lineMat));
    });

    // Ring filament connecting adjacent engine nodes
    const perimeterPts = [...nodePivots, nodePivots[0]];
    const perimGeo = track(new THREE.BufferGeometry().setFromPoints(perimeterPts));
    const perimMat = track(
      new THREE.LineBasicMaterial({
        color: "#475569",
        transparent: true,
        opacity: 0.45,
      })
    );
    nodeGroup.add(new THREE.Line(perimGeo, perimMat));

    // 6. Subtle dust field particles
    const starCount = 260;
    const starPos = new Float32Array(starCount * 3);
    for (let i = 0; i < starCount; i++) {
      const r = 6 + Math.random() * 14;
      const theta = Math.random() * Math.PI * 2;
      const phi = Math.acos(2 * Math.random() - 1);
      starPos[i * 3] = r * Math.sin(phi) * Math.cos(theta);
      starPos[i * 3 + 1] = r * Math.sin(phi) * Math.sin(theta);
      starPos[i * 3 + 2] = r * Math.cos(phi);
    }
    const starGeo = track(new THREE.BufferGeometry());
    starGeo.setAttribute("position", new THREE.BufferAttribute(starPos, 3));
    const starMat = track(
      new THREE.PointsMaterial({
        color: "#991b1b",
        size: 0.06,
        transparent: true,
        opacity: 0.65,
      })
    );
    const stars = new THREE.Points(starGeo, starMat);
    scene.add(stars);

    // Pre-allocated picking helpers
    const raycaster = new THREE.Raycaster();
    const pointer = new THREE.Vector2();

    const handlePointerDown = (ev: PointerEvent) => {
      const rect = renderer.domElement.getBoundingClientRect();
      pointer.x = ((ev.clientX - rect.left) / rect.width) * 2 - 1;
      pointer.y = -((ev.clientY - rect.top) / rect.height) * 2 + 1;
      raycaster.setFromCamera(pointer, camera);
      const hits = raycaster.intersectObjects(clickableMeshes, false);
      if (hits.length > 0) {
        const hitMesh = hits[0].object as THREE.Mesh;
        const info = hitMesh.userData.nodeInfo as NeuralNodeInfo | undefined;
        if (info) {
          clickableMeshes.forEach((m) => {
            m.material = m === hitMesh ? activeNodeMat : baseNodeMat;
          });
          onSelectRef.current(info);
        }
      }
    };
    renderer.domElement.addEventListener("pointerdown", handlePointerDown);

    // Resize observer
    const onResize = () => {
      if (!container) return;
      const w = Math.max(container.clientWidth, 320);
      const h = Math.max(container.clientHeight, 360);
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h);
    };
    const ro = new ResizeObserver(onResize);
    ro.observe(container);

    // Software WebGL GPU fence pacing helper
    const gl = renderer.getContext() as WebGL2RenderingContext;
    let disposed = false;
    let rafId = 0;
    let lastTime = performance.now();

    const afterDraw = (cb: () => void) => {
      if (disposed) return;
      if (isSoftwareGl && typeof gl.fenceSync === "function") {
        const sync = gl.fenceSync(gl.SYNC_GPU_COMMANDS_COMPLETE, 0);
        gl.flush();
        const poll = () => {
          if (disposed) return;
          if (!sync) {
            setTimeout(cb, 80);
            return;
          }
          const state = gl.clientWaitSync(sync, 0, 0);
          if (state === gl.TIMEOUT_EXPIRED) {
            setTimeout(poll, 16);
          } else {
            gl.deleteSync(sync);
            setTimeout(cb, 80);
          }
        };
        setTimeout(poll, 16);
      } else {
        rafId = requestAnimationFrame(cb);
      }
    };

    const tick = () => {
      if (disposed) return;
      const now = performance.now();
      const dt = Math.min((now - lastTime) / 1000, 0.05);
      lastTime = now;

      if (!pausedRef.current) {
        const s = speedRef.current;
        innerCore.rotation.y += dt * 0.42 * s;
        innerCore.rotation.x += dt * 0.16 * s;
        cageLines.rotation.y -= dt * 0.25 * s;
        shellMesh.rotation.z += dt * 0.12 * s;
        ring1.rotation.z += dt * 0.32 * s;
        ring2.rotation.y -= dt * 0.24 * s;
        ring3.rotation.z += dt * 0.11 * s;
        nodeGroup.rotation.y += dt * 0.18 * s;
        stars.rotation.y -= dt * 0.03 * s;

        // Subtle breathing luminance on crimson core
        coreLight.intensity = 7.4 + Math.sin(now * 0.0022) * 1.6;
      }

      controls.update();
      renderer.render(scene, camera);
      afterDraw(tick);
    };

    tick();

    return () => {
      disposed = true;
      if (rafId) cancelAnimationFrame(rafId);
      ro.disconnect();
      renderer.domElement.removeEventListener("pointerdown", handlePointerDown);
      controls.dispose();
      envTarget.dispose();
      pmrem.dispose();
      disposables.forEach((d) => d.dispose());
      renderer.dispose();
      if (renderer.domElement.parentNode === container) {
        container.removeChild(renderer.domElement);
      }
    };
  }, []);

  return (
    <div className="relative w-full h-[460px] sm:h-[520px] rounded-xl overflow-hidden border border-[#232834] bg-[#050608]">
      {/* Empty isolated WebGL mount container */}
      <div ref={mountRef} className="w-full h-full cursor-grab active:cursor-grabbing" />

      {/* Top minimal identity overlay (zero blur over WebGL) */}
      {!zenMode && (
        <div className="pointer-events-none absolute top-4 right-4 left-4 flex items-start justify-between gap-4">
          <div className="bg-[#0A0C10]/90 border border-[#232834] rounded-lg px-3.5 py-2.5 max-w-sm">
            <div className="font-cyber text-[11px] tracking-widest text-red-400" dir="ltr">
              CONQUER4 · V4 DEEP CORE
            </div>
            <div className="text-xs text-slate-300 mt-1 leading-relaxed">
              انقر على أي عقدة حول النواة لاستعراض حالة المحرك والانتقال السريع إليه.
            </div>
          </div>

          <div className="hidden sm:flex items-center gap-4 bg-[#0A0C10]/90 border border-[#232834] rounded-lg px-4 py-2 text-[11px] font-mono tabular-nums text-slate-300">
            <span>الأصول {stats.assets}</span>
            <span className="text-slate-600">·</span>
            <span>Nmap {stats.nmapHosts}</span>
            <span className="text-slate-600">·</span>
            <span>كود {stats.codeReviews}</span>
            <span className="text-slate-600">·</span>
            <span>حيازة {stats.custodyItems}</span>
            <span className="text-slate-600">·</span>
            <span>تدقيق {stats.auditEntries}</span>
          </div>
        </div>
      )}

      {/* Selected Engine Node Inspector */}
      {!zenMode && (
        <div className="absolute bottom-14 right-4 bg-[#0A0C10]/92 border border-[#232834] rounded-lg p-3.5 w-72 max-w-[calc(100%-2rem)]">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-semibold text-white">
              {selectedNode.labelAr}
            </span>
            <span className="font-cyber text-[10px] text-red-400" dir="ltr">
              {selectedNode.labelEn}
            </span>
          </div>
          <p className="text-[11px] text-slate-400 mt-1.5 leading-relaxed">
            {selectedNode.role}
          </p>
          <div className="flex items-center justify-between mt-3 pt-2.5 border-t border-[#232834]">
            <span className="text-[10px] font-mono text-slate-500" dir="ltr">
              {selectedNode.statusText}
            </span>
            {selectedNode.targetSection !== "command" && (
              <button
                type="button"
                onClick={() => onNavigateSection(selectedNode.targetSection)}
                className="text-[11px] font-medium text-red-400 hover:text-red-300 cursor-pointer"
              >
                فتح المحرك ←
              </button>
            )}
          </div>
        </div>
      )}

      {/* Collapsible Bottom Control Dock (no backdrop-filter over WebGL) */}
      <div className="absolute bottom-3 left-3 flex items-center gap-2">
        <button
          type="button"
          onClick={() => setZenMode((v) => !v)}
          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-[#0A0C10]/92 border border-[#232834] hover:border-red-500/50 text-[11px] text-slate-300 cursor-pointer"
        >
          {zenMode ? (
            <Minimize2 className="w-3.5 h-3.5 text-red-400" />
          ) : (
            <Maximize2 className="w-3.5 h-3.5" />
          )}
          <span>{zenMode ? "إظهار اللوحات" : "وضع التركيز"}</span>
        </button>

        <button
          type="button"
          onClick={() => setDockOpen((v) => !v)}
          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-[#0A0C10]/92 border border-[#232834] hover:border-red-500/50 text-[11px] text-slate-300 cursor-pointer"
        >
          <SlidersHorizontal className="w-3.5 h-3.5 text-red-400" />
          <span>تحكم النواة</span>
        </button>

        {dockOpen && (
          <div className="flex items-center gap-2.5 px-3 py-1.5 rounded-md bg-[#0A0C10]/95 border border-[#232834] text-[11px] text-slate-300">
            <button
              type="button"
              onClick={() => setPaused((v) => !v)}
              className="inline-flex items-center gap-1 hover:text-white cursor-pointer"
            >
              {paused ? (
                <Play className="w-3.5 h-3.5 text-red-400" />
              ) : (
                <Pause className="w-3.5 h-3.5 text-red-400" />
              )}
              <span>{paused ? "تشغيل" : "إيقاف"}</span>
            </button>

            <span className="text-slate-600">·</span>

            <label className="flex items-center gap-1.5">
              <span className="text-slate-400">السرعة</span>
              <input
                type="range"
                min={0.3}
                max={2.4}
                step={0.1}
                value={speed}
                onChange={(e) => setSpeed(Number(e.target.value))}
                className="w-16 accent-red-600"
              />
            </label>

            <span className="text-slate-600">·</span>

            <button
              type="button"
              onClick={() => resetCamRef.current()}
              className="inline-flex items-center gap-1 hover:text-white cursor-pointer"
              title="إعادة ضبط زاوية الكاميرا"
            >
              <RotateCcw className="w-3.5 h-3.5" />
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
