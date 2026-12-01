import { useEffect, useRef } from "react";

const FRAGMENT = `
precision highp float;
uniform vec2 uRes; uniform float uTime;
float hash(vec2 p) { return fract(sin(dot(p, vec2(127.1, 311.7))) * 43758.5453); }
float noise(vec2 p) { vec2 i = floor(p), f = fract(p); f = f * f * (3.0 - 2.0 * f);
  return mix(mix(hash(i), hash(i + vec2(1, 0)), f.x), mix(hash(i + vec2(0, 1)), hash(i + vec2(1, 1)), f.x), f.y); }
float fbm(vec2 p) { float v = 0.0, a = 0.5; for (int i = 0; i < 5; i++) { v += a * noise(p); p = p * 2.03 + 7.1; a *= 0.5; } return v; }
void main() {
  vec2 uv = gl_FragCoord.xy / uRes;
  vec2 p = (uv - 0.5) * vec2(uRes.x / uRes.y, 1.0);
  vec2 q = p * 1.25 + vec2(uTime * 0.018, 0.0);
  float w = fbm(q + 1.6 * vec2(fbm(q * 1.4 + uTime * 0.03), fbm(q * 1.4 - uTime * 0.025 + 4.0)));
  float v = fbm(q * 0.7 + 9.0 + uTime * 0.012);
  vec3 col = vec3(0.024, 0.031, 0.059);
  col += vec3(0.10, 0.62, 0.85) * pow(w, 3.2) * 0.62;
  col += vec3(0.33, 0.30, 0.95) * pow(v, 3.0) * 0.46;
  col *= 1.0 - 0.55 * dot(p, p);
  col += (hash(gl_FragCoord.xy + fract(uTime) * 91.0) - 0.5) * 0.028;
  gl_FragColor = vec4(max(col, 0.0), 1.0);
}`;

/**
 * The slow fog behind the website, behind the wallet too. It is drawn at half resolution
 * and about 30 frames a second (the phone asks for fewer, to go easy on the battery), stops
 * while the window is hidden, and holds still for people who ask for less motion. Without WebGL the plain dark ground shows instead.
 */
export default function Fog({ fps = 30 }: { fps?: number } = {}) {
  const gap = 1000 / Math.max(1, fps) - 0.5;
  const ref = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    const canvas = ref.current;
    if (!canvas) return;
    const gl = canvas.getContext("webgl", { antialias: false, alpha: false, powerPreference: "low-power" });
    if (!gl) {
      canvas.style.display = "none";
      return;
    }
    const shader = (type: number, src: string) => {
      const s = gl.createShader(type)!;
      gl.shaderSource(s, src);
      gl.compileShader(s);
      return s;
    };
    const program = gl.createProgram()!;
    gl.attachShader(program, shader(gl.VERTEX_SHADER, "attribute vec2 aP; void main() { gl_Position = vec4(aP, 0.0, 1.0); }"));
    gl.attachShader(program, shader(gl.FRAGMENT_SHADER, FRAGMENT));
    gl.linkProgram(program);
    if (!gl.getProgramParameter(program, gl.LINK_STATUS)) {
      canvas.style.display = "none";
      return;
    }
    gl.useProgram(program);
    gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer());
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
    const at = gl.getAttribLocation(program, "aP");
    gl.enableVertexAttribArray(at);
    gl.vertexAttribPointer(at, 2, gl.FLOAT, false, 0, 0);
    const uRes = gl.getUniformLocation(program, "uRes");
    const uTime = gl.getUniformLocation(program, "uTime");

    const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
    const resize = () => {
      canvas.width = Math.max(1, Math.round(canvas.clientWidth * 0.5));
      canvas.height = Math.max(1, Math.round(canvas.clientHeight * 0.5));
      gl.viewport(0, 0, canvas.width, canvas.height);
    };
    const draw = (seconds: number) => {
      gl.uniform2f(uRes, canvas.width, canvas.height);
      gl.uniform1f(uTime, seconds);
      gl.drawArrays(gl.TRIANGLES, 0, 3);
    };
    const t0 = performance.now();
    let raf = 0;
    let last = 0;
    const frame = (now: number) => {
      raf = requestAnimationFrame(frame);
      if (document.hidden || now - last < gap) return;
      last = now;
      draw((now - t0) / 1000);
    };
    const onResize = () => {
      resize();
      if (still) draw(0);
    };
    addEventListener("resize", onResize);
    onResize();
    if (!still) raf = requestAnimationFrame(frame);
    return () => {
      cancelAnimationFrame(raf);
      removeEventListener("resize", onResize);
    };
  }, [gap]);
  return <canvas ref={ref} className="fog" aria-hidden="true" />;
}
